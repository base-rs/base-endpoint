// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::pem::{invalid_data, sections};
use rustls_pki_types::pem::SectionKind;
use std::{fmt, io};

/// A DER-encoded X.509 certificate. Its contents are checked when a provider is built from it, not here.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Certificate(Box<[u8]>);

impl Certificate {
    /// Wrap a DER-encoded certificate.
    pub fn from_der(der: impl Into<Box<[u8]>>) -> Self {
        Self(der.into())
    }

    /// Every `CERTIFICATE` section of a PEM bundle, in order. Other sections are skipped.
    ///
    /// # Errors
    ///
    /// `InvalidData` if the PEM is malformed or has no `CERTIFICATE` section.
    pub fn parse_pem(pem: &[u8]) -> io::Result<Vec<Self>> {
        let mut certificates = Vec::new();
        for section in sections(pem) {
            let section = section?;
            if section.kind == SectionKind::Certificate {
                certificates.push(Self::from_der(section.der.as_slice()));
            }
        }
        if certificates.is_empty() {
            return Err(invalid_data("no CERTIFICATE section in PEM".into()));
        }
        Ok(certificates)
    }

    /// The certificate's DER encoding.
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Certificate")
            .field("length", &self.0.len())
            .finish()
    }
}
