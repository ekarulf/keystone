#![cfg(target_os = "linux")]

use keystone_core::error::KeystoneError;
use keystone_core::identity::{IdentityMetadata, KeyId, KeyType};
use keystone_core::signer::{KeystoneSigningIdentity, PrehashedSigner};
use keystone_linux::{TpmIdentity, TpmPolicy};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

#[test]
#[ignore = "requires a physical TPM 2.0 and access to /dev/tpmrm0"]
fn generates_restores_and_signs_with_the_same_tpm_key() {
    let policy = TpmPolicy::default();
    let generated = TpmIdentity::generate(KeyId::generate(), policy, OffsetDateTime::UNIX_EPOCH)
        .expect("create a hardware-backed key");
    assert_eq!(generated.metadata.key_type, KeyType::LinuxTpmP256Signing);
    let public = generated.identity.public_key_sec1().unwrap();
    let persisted = serde_json::to_vec(&generated.metadata).unwrap();
    drop(generated);

    let metadata: IdentityMetadata = serde_json::from_slice(&persisted).unwrap();
    let restored = TpmIdentity::restore(&metadata, policy).expect("reopen the wrapped key");
    assert_eq!(restored.key_id(), &metadata.key_id);
    assert_eq!(restored.public_key_sec1().unwrap(), public);
    let message = b"verify the TPM signs the SHA-256 digest exactly once";
    let signature = restored.sign_message_ecdsa_sha256(message).unwrap();
    keystone_pki::verify_der_signature(&public, message, signature.as_bytes()).unwrap();
    assert!(keystone_pki::verify_der_signature(&public, b"wrong", signature.as_bytes()).is_err());
    let signature = restored
        .sign_prehashed_sha256(&Sha256::digest(message).into())
        .unwrap();
    keystone_pki::verify_der_signature(&public, message, signature.as_bytes()).unwrap();

    let other =
        TpmIdentity::generate(KeyId::generate(), policy, OffsetDateTime::UNIX_EPOCH).unwrap();
    let mut mismatched = metadata.clone();
    mismatched.opaque_key_reference = other.metadata.opaque_key_reference;
    assert!(matches!(
        TpmIdentity::restore(&mismatched, policy),
        Err(KeystoneError::KeyUnavailable)
    ));

    let mut reference = metadata.opaque_key_reference_bytes().unwrap();
    // Keep the same public area but corrupt the integrity-protected TPM blob.
    *reference.last_mut().unwrap() ^= 1;
    let corrupt = IdentityMetadata::with_key_type(
        metadata.key_id,
        metadata.key_type,
        &public,
        &reference,
        metadata.created_at,
    );
    assert!(TpmIdentity::restore(&corrupt, policy).is_err());
}
