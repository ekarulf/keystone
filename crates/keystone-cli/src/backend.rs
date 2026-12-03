//! Which hardware key store this build uses.
//!
//! Keystone has Secure Enclave and TPM backends with the
//! same shape and the same guarantees. Selecting between them in one module means
//! the commands are written once: they refer to [`DeviceKey`], [`KeyPolicy`], and
//! [`CertificateIdentity`] without knowing which platform supplies them.
//!
//! The choice is made at compile time, by target, and there is no runtime
//! selection and no configuration for it. A machine has the key store its hardware
//! has; offering a choice would only offer a way to pick the weaker one.
//!
//! A target that is neither macOS, Linux, nor Windows gets the Secure Enclave backend,
//! whose non-macOS build is a fail-closed stub. That is deliberate: an unsupported
//! platform must produce "no hardware-backed key store is available", not a
//! working software key.

#[cfg(not(any(windows, target_os = "linux")))]
mod selected {
    pub use keystone_macos::aws::CertificateIdentity;
    pub use keystone_macos::enclave::SecureEnclaveIdentity as DeviceKey;
    pub use keystone_macos::AccessPolicy as KeyPolicy;

    /// The name to print for this key store.
    pub const KEY_STORE: &str = "Secure Enclave";

    pub fn report() -> super::KeyStoreReport {
        let report = keystone_macos::enclave::report();
        super::KeyStoreReport {
            available: report.available,
            detail: report.detail,
        }
    }
}

#[cfg(target_os = "linux")]
mod selected {
    pub use keystone_linux::{TpmIdentity as DeviceKey, TpmPolicy as KeyPolicy};

    pub type CertificateIdentity = keystone_roles_anywhere::CertificateIdentity<DeviceKey>;

    pub const KEY_STORE: &str = "TPM 2.0";

    pub fn report() -> super::KeyStoreReport {
        let detail = keystone_linux::check_available()
            .err()
            .map(|error| error.to_string());
        super::KeyStoreReport {
            available: detail.is_none(),
            detail,
        }
    }
}

#[cfg(windows)]
mod selected {
    pub use keystone_windows::aws::CertificateIdentity;
    pub use keystone_windows::tpm::TpmIdentity as DeviceKey;
    pub use keystone_windows::TpmPolicy as KeyPolicy;

    /// The name to print for this key store.
    pub const KEY_STORE: &str = "TPM";

    pub fn report() -> super::KeyStoreReport {
        let report = keystone_windows::tpm::report();
        super::KeyStoreReport {
            available: report.available,
            detail: report.detail,
        }
    }
}

pub use selected::{report, CertificateIdentity, DeviceKey, KeyPolicy, KEY_STORE};

/// What the key store reports about this machine, for `keystone doctor`.
///
/// The backends' report types are structurally identical but distinct, so they
/// are normalized here rather than making every caller cfg on the platform.
/// `supported_platform` is dropped: it only ever distinguishes "wrong build" from
/// "no hardware", and both are already spelled out in `detail`.
pub struct KeyStoreReport {
    pub available: bool,
    pub detail: Option<String>,
}
