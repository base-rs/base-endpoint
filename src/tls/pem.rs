// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use rustls_pki_types::pem::{PemObject, SectionKind};
use std::io;
use zeroize::Zeroizing;

/// One recognised PEM section. Its decoded bytes are zeroed on drop, so key sections that are read past or discarded leave no copy here.
pub(super) struct Section {
    pub(super) kind: SectionKind,
    pub(super) der: Zeroizing<Vec<u8>>,
}

impl PemObject for Section {
    fn from_pem(kind: SectionKind, der: Vec<u8>) -> Option<Self> {
        Some(Self {
            kind,
            der: Zeroizing::new(der),
        })
    }
}

/// The recognised sections of `pem`, in order. Unrecognised sections, such as encrypted keys, are skipped. Errors become messages, so no parser type is reachable as an error source.
pub(super) fn sections(pem: &[u8]) -> impl Iterator<Item = io::Result<Section>> + '_ {
    Section::pem_slice_iter(pem)
        .map(|section| section.map_err(|error| invalid_data(format!("invalid PEM: {error}"))))
}

pub(super) fn invalid_data(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn invalid_input(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
