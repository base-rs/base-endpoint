// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

#![cfg(all(feature = "tls", not(any(feature = "aws-lc-rs", feature = "ring"))))]

// Without the `aws-lc-rs` or `ring` feature, building a connector or an acceptor from a configuration needs a process-wide crypto provider. No test in this process installs one.

use base_endpoint::tls::{Acceptor, Configuration, Connector};
use std::io;

fn assert_names_the_remedies(error: io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let message = error.to_string();
    for remedy in ["`aws-lc-rs`", "`ring`", "`CryptoProvider::install_default`"] {
        assert!(message.contains(remedy), "{message}");
    }
}

#[test]
fn connectors_and_acceptors_without_a_crypto_provider_are_unsupported() {
    assert_names_the_remedies(Connector::new(&Configuration::new()).err().unwrap());
    assert_names_the_remedies(Acceptor::new(&Configuration::new()).err().unwrap());
}
