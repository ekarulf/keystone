//! Hardware-backed P-256 signing through the Linux TPM resource manager.
#![cfg(target_os = "linux")]

use std::fmt;
use std::fs::OpenOptions;

use keystone_core::config::KeyAccessibility;
use keystone_core::error::{KeystoneError, Result};
use keystone_core::identity::{IdentityMetadata, KeyId, KeyType};
use keystone_core::signer::{DerEcdsaSignature, KeystoneSigningIdentity, PrehashedSigner};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::{tss::*, SessionType};
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::{
    algorithm::{HashingAlgorithm, PublicAlgorithm},
    ecc::EccCurve,
    resource_handles::Hierarchy,
    session_handles::AuthSession,
};
use tss_esapi::structures::{
    EccPoint, EccScheme, HashScheme, Private, Public, PublicBuilder, PublicEccParametersBuilder,
    Signature, SignatureScheme, SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;
use tss_esapi::{utils::create_unrestricted_signing_ecc_public, Context};

const DEVICE: &str = "/dev/tpmrm0";
const CIPHER: SymmetricDefinitionObject = SymmetricDefinitionObject::AES_128_CFB;

#[derive(Debug, Default, Clone, Copy)]
pub struct TpmPolicy(KeyAccessibility);

impl TpmPolicy {
    pub fn new(accessibility: KeyAccessibility) -> Self {
        Self(accessibility)
    }

    pub fn accessibility(self) -> KeyAccessibility {
        self.0
    }

    pub fn describe(self) -> String {
        format!(
            "TPM-bound key with unattended signing. Linux access depends on file and device \
             permissions. The configured accessibility ({}) applies only on macOS.",
            self.0.describe()
        )
    }
}

/// The encrypted TPM object is usable only under the same TPM's owner primary.
/// Neither creation nor signing allocates a persistent handle.
pub struct TpmIdentity {
    key_id: KeyId,
    public: Public,
    private: Private,
    public_key: [u8; 65],
}

impl fmt::Debug for TpmIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmIdentity")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

pub struct GeneratedIdentity {
    pub identity: TpmIdentity,
    pub metadata: IdentityMetadata,
}

impl TpmIdentity {
    pub fn generate(
        key_id: KeyId,
        _policy: TpmPolicy,
        now: OffsetDateTime,
    ) -> Result<GeneratedIdentity> {
        let (mut context, parent) = open_tpm()?;
        let key = tpm_result(
            "create P-256 signing key",
            context.create(parent, signing_template()?, None, None, None, None),
        )?;
        let reference = encode_reference(&key.out_public, &key.out_private)?;
        let public_key = public_key(&key.out_public)?;
        let identity = Self {
            key_id: key_id.clone(),
            public: key.out_public,
            private: key.out_private,
            public_key,
        };
        let metadata = IdentityMetadata::with_key_type(
            key_id,
            KeyType::LinuxTpmP256Signing,
            &public_key,
            &reference,
            now,
        );
        Ok(GeneratedIdentity { identity, metadata })
    }

    pub fn restore(metadata: &IdentityMetadata, _policy: TpmPolicy) -> Result<Self> {
        metadata.validate()?;
        if metadata.key_type != KeyType::LinuxTpmP256Signing {
            return Err(KeystoneError::InvalidConfiguration(format!(
                "identity {} is a {} key, which cannot be used on Linux",
                metadata.key_id,
                metadata.key_type.platform()
            )));
        }
        let (public, private) = decode_reference(&metadata.opaque_key_reference_bytes()?)?;
        let public_key = public_key(&public)?;
        if metadata.public_key_sec1_bytes()? != public_key {
            return Err(KeystoneError::KeyUnavailable);
        }
        let identity = Self {
            key_id: metadata.key_id.clone(),
            public,
            private,
            public_key,
        };
        // TPM2_Load checks that this TPM can unwrap the object and that the
        // protected private blob belongs to this exact public area.
        let (mut context, parent) = open_tpm()?;
        identity.load(&mut context, parent)?;
        Ok(identity)
    }

    fn load(&self, context: &mut Context, parent: KeyHandle) -> Result<KeyHandle> {
        tpm_result(
            "load wrapped P-256 key",
            context.load(parent, self.private.clone(), self.public.clone()),
        )
    }

    pub fn self_test(&self) -> Result<()> {
        let message = b"keystone linux tpm signing self-test";
        let signature = self.sign_message_ecdsa_sha256(message)?;
        keystone_pki::verify_der_signature(&self.public_key, message, signature.as_bytes())
    }
}

impl KeystoneSigningIdentity for TpmIdentity {
    fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    fn public_key_sec1(&self) -> Result<[u8; 65]> {
        Ok(self.public_key)
    }

    fn sign_message_ecdsa_sha256(&self, message: &[u8]) -> Result<DerEcdsaSignature> {
        self.sign_prehashed_sha256(&Sha256::digest(message).into())
    }
}

impl PrehashedSigner for TpmIdentity {
    fn sign_prehashed_sha256(&self, digest: &[u8; 32]) -> Result<DerEcdsaSignature> {
        let digest = tpm_result("encode SHA-256 digest", digest.as_slice().try_into())?;
        let (mut context, parent) = open_tpm()?;
        let key = self.load(&mut context, parent)?;
        // An unrestricted signing key accepts a software-computed digest
        // without a TPM hash-validation ticket.
        let validation = TPMT_TK_HASHCHECK {
            tag: TPM2_ST_HASHCHECK,
            hierarchy: TPM2_RH_NULL,
            digest: Default::default(),
        };
        let validation = tpm_result("encode empty hash-validation ticket", validation.try_into())?;
        let signature = tpm_result(
            "sign with P-256 key",
            context.sign(key, digest, SignatureScheme::Null, validation),
        )?;
        let Signature::EcDsa(signature) = signature else {
            return Err(KeystoneError::SecureEnclave(
                "TPM returned a non-ECDSA signature".into(),
            ));
        };
        let mut raw = [0; 64];
        write_p256_component(signature.signature_r().value(), &mut raw[..32])?;
        write_p256_component(signature.signature_s().value(), &mut raw[32..])?;
        keystone_pki::raw_to_der(&raw)
    }
}

pub fn check_available() -> Result<()> {
    open_tpm().map(drop)
}

fn open_tpm() -> Result<(Context, KeyHandle)> {
    // Pin the local kernel device so TCTI variables cannot redirect operations
    // to a simulator. Open explicitly to report permissions without ESAPI logs.
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(DEVICE)
        .map_err(|err| KeystoneError::io(format!("open TPM device {DEVICE}"), err))?;
    let device = tpm_result("parse TPM device path", DEVICE.parse())?;
    let mut context = tpm_result(
        "open TPM 2.0 resource manager",
        Context::new(TctiNameConf::Device(device)),
    )?;
    let template = storage_template()?;
    let parent = tpm_result(
        "create TPM owner storage primary",
        context.execute_with_session(Some(AuthSession::Password), |context| {
            context.create_primary(Hierarchy::Owner, template, None, None, None, None)
        }),
    )?
    .key_handle;
    // Salt the HMAC session with the TPM's storage primary. The context
    // manages cleanup of the session and its transient keys, including on error.
    let session = tpm_result(
        "start salted TPM session",
        context.start_auth_session(
            Some(parent),
            None,
            None,
            SessionType::Hmac,
            CIPHER.into(),
            HashingAlgorithm::Sha256,
        ),
    )?
    .ok_or_else(|| KeystoneError::SecureEnclave("TPM returned no HMAC session".into()))?;
    let (attributes, mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .build();
    tpm_result(
        "configure TPM session",
        context.tr_sess_set_attributes(session, attributes, mask),
    )?;
    context.set_sessions((Some(session), None, None));
    Ok((context, parent))
}

fn storage_template() -> Result<Public> {
    // Keep this template stable: changing it would derive a different primary
    // from the same owner seed, making existing wrapped keys unusable.
    let attributes = tpm_result(
        "build storage key attributes",
        ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_decrypt(true)
            .with_restricted(true)
            .build(),
    )?;
    let parameters = tpm_result(
        "build storage key parameters",
        PublicEccParametersBuilder::new_restricted_decryption_key(CIPHER, EccCurve::NistP256)
            .build(),
    )?;
    tpm_result(
        "build TPM storage key template",
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(parameters)
            .with_ecc_unique_identifier(EccPoint::default())
            .build(),
    )
}

fn signing_template() -> Result<Public> {
    tpm_result(
        "build P-256 signing key template",
        create_unrestricted_signing_ecc_public(
            EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
            EccCurve::NistP256,
        ),
    )
}

fn encode_reference(public: &Public, private: &Private) -> Result<Vec<u8>> {
    let public = tpm_result("marshal TPM public area", public.marshall())?;
    let public_len = u16::try_from(public.len()).map_err(|_| KeystoneError::KeyUnavailable)?;
    let mut bytes = public_len.to_be_bytes().to_vec();
    bytes.extend_from_slice(&public);
    bytes.extend_from_slice(private.value());
    Ok(bytes)
}

fn decode_reference(bytes: &[u8]) -> Result<(Public, Private)> {
    let (length, payload) = bytes
        .split_first_chunk::<2>()
        .ok_or(KeystoneError::KeyUnavailable)?;
    let (public_bytes, private_bytes) = payload
        .split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or(KeystoneError::KeyUnavailable)?;
    if private_bytes.is_empty() {
        return Err(KeystoneError::KeyUnavailable);
    }
    let private = Private::try_from(private_bytes).map_err(|_| KeystoneError::KeyUnavailable)?;
    let public = Public::unmarshall(public_bytes).map_err(|_| KeystoneError::KeyUnavailable)?;
    if encode_reference(&public, &private)? != bytes {
        return Err(KeystoneError::KeyUnavailable);
    }
    Ok((public, private))
}

fn public_key(public: &Public) -> Result<[u8; 65]> {
    let Public::Ecc { unique, .. } = public else {
        return Err(KeystoneError::KeyUnavailable);
    };
    // Check the complete public template (including non-migratable and
    // TPM-generated attributes), allowing only the coordinates to vary.
    let mut expected = signing_template()?;
    if let Public::Ecc {
        unique: expected, ..
    } = &mut expected
    {
        *expected = unique.clone();
    }
    if *public != expected {
        return Err(KeystoneError::KeyUnavailable);
    }
    let mut sec1 = [0; 65];
    sec1[0] = 4;
    write_p256_component(unique.x().value(), &mut sec1[1..33])?;
    write_p256_component(unique.y().value(), &mut sec1[33..])?;
    Ok(sec1)
}

fn write_p256_component(component: &[u8], dest: &mut [u8]) -> Result<()> {
    if component.is_empty() || component.len() > dest.len() {
        return Err(KeystoneError::SecureEnclave(
            "TPM returned an invalid P-256 component".into(),
        ));
    }
    let offset = dest.len() - component.len();
    dest[offset..].copy_from_slice(component);
    Ok(())
}

fn tpm_result<T>(operation: &str, result: tss_esapi::Result<T>) -> Result<T> {
    result.map_err(|err| KeystoneError::SecureEnclave(format!("{operation}: {err}")))
}
