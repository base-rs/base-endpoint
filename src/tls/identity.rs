// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{Certificate, PrivateKey, pem::invalid_input};
use std::{
    fmt,
    fs::File,
    io::{self, Read},
    path::Path,
};
use zeroize::Zeroizing;

/// The local identity: a leaf certificate, then any intermediates, and the leaf's private key. A server presents it to clients; a client presents it when a server asks for a client certificate.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Identity {
    chain: Box<[Certificate]>,
    key: PrivateKey,
}

impl Identity {
    /// Pair a certificate chain, leaf first, with the leaf's key. Whether the key matches the leaf is checked when a provider is built.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `chain` is empty.
    pub fn new(chain: Vec<Certificate>, key: PrivateKey) -> io::Result<Self> {
        if chain.is_empty() {
            return Err(invalid_input("an identity needs at least one certificate"));
        }
        Ok(Self {
            chain: chain.into(),
            key,
        })
    }

    /// Parse the chain's `CERTIFICATE` sections and the key's first private key section, as [`Certificate::parse_pem`] and [`PrivateKey::parse_pem`] do.
    ///
    /// # Errors
    ///
    /// `InvalidData` if either PEM is malformed or lacks the sections it needs.
    pub fn parse_pem(chain: &[u8], key: &[u8]) -> io::Result<Self> {
        Self::new(Certificate::parse_pem(chain)?, PrivateKey::parse_pem(key)?)
    }

    /// Read and parse PEM files as [`parse_pem`](Self::parse_pem) does. Both files are read into buffers that are zeroed afterwards, since a chain file can hold the key too.
    ///
    /// # Errors
    ///
    /// The file system's errors, such as `NotFound`, and the errors of [`parse_pem`](Self::parse_pem).
    pub fn load(chain: impl AsRef<Path>, key: impl AsRef<Path>) -> io::Result<Self> {
        let chain = read_zeroized(chain.as_ref())?;
        let key = read_zeroized(key.as_ref())?;
        Self::parse_pem(&chain, &key)
    }

    /// The certificate chain, leaf first; never empty.
    pub fn chain(&self) -> &[Certificate] {
        &self.chain
    }

    /// The leaf certificate's private key.
    pub fn key(&self) -> &PrivateKey {
        &self.key
    }
}

/// Read a whole file into a buffer that is zeroed when dropped. It reserves the file's size first, so that reading does not leave unzeroed copies behind as the buffer grows.
fn read_zeroized(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut file = File::open(path)?;
    let size = file.metadata().map_or(0, |metadata| metadata.len());
    let mut contents = Zeroizing::new(Vec::with_capacity(usize::try_from(size).unwrap_or(0)));
    // Return the read's result directly: whether a directory fails to open or to read depends on the platform, so a separate error branch here would be covered on some platforms only.
    file.read_to_end(&mut contents).map(|_| contents)
}

impl fmt::Debug for Identity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Identity")
            .field("certificates", &self.chain.len())
            .field("key", &self.key)
            .finish()
    }
}
