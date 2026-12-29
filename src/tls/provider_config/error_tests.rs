// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

// These need no crypto library, so they run with the `tls` feature alone too.

use super::no_provider;
use std::io;

#[test]
fn the_missing_provider_error_names_the_remedies() {
    let error = no_provider();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let message = error.to_string();
    for remedy in ["`aws-lc-rs`", "`ring`", "`CryptoProvider::install_default`"] {
        assert!(message.contains(remedy), "{message}");
    }
}
