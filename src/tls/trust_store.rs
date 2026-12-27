// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{Certificate, pem::invalid_input};
use std::{fmt, io, path::Path};

/// The roots that peer certificates are verified against: explicit certificates, the system's, or both. A store always has at least one source.
///
/// The system's certificates are read when a provider is built, not when the store is. The default provider reads them once. On every platform, when the `SSL_CERT_FILE` or `SSL_CERT_DIR` environment variable is set, it reads the files they name instead of the platform's store; otherwise it reads the platform's store, which on Unix other than macOS means the usual certificate file and directory locations.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TrustStore {
    certificates: Box<[Certificate]>,
    system: bool,
}

impl TrustStore {
    /// Trust exactly `certificates`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `certificates` is empty.
    pub fn new(certificates: Vec<Certificate>) -> io::Result<Self> {
        if certificates.is_empty() {
            return Err(invalid_input(
                "a trust store needs at least one certificate",
            ));
        }
        Ok(Self {
            certificates: certificates.into(),
            system: false,
        })
    }

    /// Trust the system's certificates.
    ///
    /// For a server that verifies clients, this trusts any client certificate a public authority issued, and a server's certificate request names every trusted root, which for a system store is tens of kilobytes. Servers usually trust their own client authority instead.
    pub fn system() -> Self {
        Self {
            certificates: Box::default(),
            system: true,
        }
    }

    /// Trust every `CERTIFICATE` section of a PEM bundle.
    ///
    /// # Errors
    ///
    /// The errors of [`Certificate::parse_pem`].
    pub fn parse_pem(pem: &[u8]) -> io::Result<Self> {
        Self::new(Certificate::parse_pem(pem)?)
    }

    /// Read and parse a PEM bundle as [`parse_pem`](Self::parse_pem) does.
    ///
    /// # Errors
    ///
    /// The file system's errors, such as `NotFound`, and the errors of [`parse_pem`](Self::parse_pem).
    pub fn load(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::parse_pem(&std::fs::read(path)?)
    }

    /// Also trust the system's certificates, or stop trusting them.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if this would leave the store with no source.
    pub fn with_system(self, system: bool) -> io::Result<Self> {
        if !system && self.certificates.is_empty() {
            return Err(invalid_input(
                "a trust store needs at least one certificate",
            ));
        }
        Ok(Self { system, ..self })
    }

    /// The explicit certificates, which may be empty when the system's are included.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Whether the system's certificates are trusted too.
    pub fn includes_system(&self) -> bool {
        self.system
    }
}

impl fmt::Debug for TrustStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustStore")
            .field("certificates", &self.certificates.len())
            .field("system", &self.system)
            .finish()
    }
}
