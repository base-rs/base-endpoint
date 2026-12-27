// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::pem::{invalid_data, sections};
use rustls_pki_types::pem::SectionKind;
use std::{
    fmt,
    hash::{Hash, Hasher},
    io,
};
use zeroize::Zeroizing;

/// The encoding of a private key's DER.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum KeyFormat {
    /// PKCS#8 `PrivateKeyInfo`, from a `PRIVATE KEY` PEM section.
    Pkcs8,
    /// PKCS#1 `RSAPrivateKey`, from an `RSA PRIVATE KEY` PEM section.
    Pkcs1,
    /// SEC1 `ECPrivateKey`, from an `EC PRIVATE KEY` PEM section.
    Sec1,
}

/// A private key in PKCS#8, PKCS#1 (RSA) or SEC1 (EC) DER. Its buffer is zeroed on drop.
///
/// Zeroing is best effort: it covers this value's buffer and the buffers decoded while parsing PEM. Copies a caller passes in, copies a provider makes, and the PEM decoder's internal scratch buffer are not zeroed by this type. Equality compares the key in constant time, as a best effort, and hashing uses only its length and format, so neither reveals the key's contents through timing or hash values.
#[derive(Clone)]
pub struct PrivateKey {
    der: Zeroizing<Box<[u8]>>,
    format: KeyFormat,
}

impl PrivateKey {
    /// The first `PRIVATE KEY`, `RSA PRIVATE KEY` or `EC PRIVATE KEY` section of `pem`.
    ///
    /// # Errors
    ///
    /// `InvalidData` if the PEM is malformed or has no such section. Encrypted keys, in `ENCRYPTED PRIVATE KEY` sections, are not supported.
    pub fn parse_pem(pem: &[u8]) -> io::Result<Self> {
        for section in sections(pem) {
            let section = section?;
            let format = match section.kind {
                SectionKind::PrivateKey => KeyFormat::Pkcs8,
                SectionKind::RsaPrivateKey => KeyFormat::Pkcs1,
                SectionKind::EcPrivateKey => KeyFormat::Sec1,
                _ => continue,
            };
            return Ok(Self {
                der: Zeroizing::new(section.der.as_slice().into()),
                format,
            });
        }
        Err(invalid_data(
            "no PRIVATE KEY, RSA PRIVATE KEY or EC PRIVATE KEY section in PEM; encrypted keys are not supported".into(),
        ))
    }

    /// Take a DER-encoded key in `format`. A `Vec` whose capacity exceeds its length is reallocated by the conversion, and the old allocation is not zeroed.
    pub fn from_der(format: KeyFormat, der: impl Into<Box<[u8]>>) -> Self {
        Self {
            der: Zeroizing::new(der.into()),
            format,
        }
    }

    /// The key's DER encoding, borrowed so that no unzeroed copy is made here.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The encoding of [`as_der`](Self::as_der).
    pub fn format(&self) -> KeyFormat {
        self.format
    }
}

/// Compare without stopping at the first difference, as far as the compiler can be kept from adding a shortcut: each step's result passes through `black_box`, so the loop cannot end once a difference is seen. Lengths are not secret.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).fold(0, |difference, (left, right)| {
            std::hint::black_box(difference | (left ^ right))
        }) == 0
}

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.format == other.format && constant_time_eq(&self.der, &other.der)
    }
}

impl Eq for PrivateKey {}

impl Hash for PrivateKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.format.hash(state);
        self.der.len().hash(state);
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateKey")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}
