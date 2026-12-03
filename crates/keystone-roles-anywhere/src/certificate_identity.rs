//! Pair a hardware signer with its validated X.509 certificate.

use crate::AwsX509Identity;
use keystone_core::error::{KeystoneError, Result};
use keystone_core::identity::KeyId;
use keystone_core::signer::{DerEcdsaSignature, KeystoneSigningIdentity};
use keystone_pki::validate::{validate_device_certificate, ValidationContext};
use keystone_pki::ParsedCertificate;
use time::OffsetDateTime;

/// A hardware-backed key together with the certificate that names it.
///
/// This is what `keystone credential-process` hands to the Roles Anywhere client.
#[derive(Debug)]
pub struct CertificateIdentity<K> {
    identity: K,
    certificate: ParsedCertificate,
    /// Intermediates to present, leaf-to-root, excluding the leaf and the anchor.
    ///
    /// Empty for an ephemeral-CA bootstrap, where the issuing CA *is* the trust
    /// anchor and AWS already holds it.
    chain: Vec<Vec<u8>>,
}

impl<K: KeystoneSigningIdentity> CertificateIdentity<K> {
    /// Pair a key with its certificate, verifying they belong together.
    ///
    /// Runs the full device-certificate validation — version, end-entity,
    /// `digitalSignature`, validity window, public-key match, and URI SAN — so a
    /// certificate that AWS would reject, or that names another key or device,
    /// fails before any request is built.
    pub fn new(
        identity: K,
        certificate: ParsedCertificate,
        chain: Vec<Vec<u8>>,
        now: OffsetDateTime,
    ) -> Result<Self> {
        let context = ValidationContext::new(now)
            .expecting_key(identity.public_key_sec1()?)
            .expecting_key_id(identity.key_id().clone());
        validate_device_certificate(&certificate, &context)?;

        for (index, der) in chain.iter().enumerate() {
            // Parsing is the check: a chain entry that is not a certificate would
            // otherwise be base64-encoded into a header and rejected remotely.
            ParsedCertificate::from_der(der).map_err(|error| {
                KeystoneError::InvalidCertificateChain(format!(
                    "chain entry {index} is not a usable certificate: {error}"
                ))
            })?;
        }

        Ok(Self {
            identity,
            certificate,
            chain,
        })
    }

    pub fn key_id(&self) -> &KeyId {
        self.identity.key_id()
    }

    pub fn certificate(&self) -> &ParsedCertificate {
        &self.certificate
    }

    pub fn identity(&self) -> &K {
        &self.identity
    }

    /// Recover the key and leaf certificate from this pairing.
    pub fn into_parts(self) -> (K, ParsedCertificate) {
        (self.identity, self.certificate)
    }

    /// Confirm the hardware key can still sign for this certificate.
    ///
    /// What `keystone doctor` and `keystone test` run before reporting the profile
    /// healthy — it needs no network and no AWS credentials.
    pub fn verify_signing_path(&self, message: &[u8]) -> Result<()> {
        let signature = self.identity.sign_message_ecdsa_sha256(message)?;
        keystone_pki::ephemeral_ca::verify_device_signature(&self.certificate, message, &signature)
    }
}

impl<K: KeystoneSigningIdentity> AwsX509Identity for CertificateIdentity<K> {
    fn certificate_serial_decimal(&self) -> Result<String> {
        Ok(self.certificate.serial_decimal.clone())
    }

    fn leaf_certificate_der(&self) -> &[u8] {
        self.certificate.der()
    }

    fn certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// Sign the Roles Anywhere string-to-sign.
    ///
    /// Pass the original message so the backend applies SHA-256 exactly once.
    fn sign_string_to_sign(&self, string_to_sign: &[u8]) -> Result<Vec<u8>> {
        self.identity
            .sign_message_ecdsa_sha256(string_to_sign)
            .map(DerEcdsaSignature::into_bytes)
    }
}
