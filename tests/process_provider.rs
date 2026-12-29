// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

#![cfg(all(feature = "rustls", any(feature = "aws-lc-rs", feature = "ring")))]

// The process-wide crypto provider is global, so this test has a process of its own.

use base_endpoint::tls::{
    Acceptor, Configuration, Connector, Identity, Verification, rustls::crypto::CryptoProvider,
};

mod crypto;

#[test]
fn providers_built_from_a_configuration_use_the_installed_process_default() {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let identity = Identity::parse_pem(
        generated.cert.pem().as_bytes(),
        generated.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let client = Configuration::new().with_verification(Verification::None);
    let server = Configuration::new().with_identity(identity);
    Connector::new(&client).unwrap();
    Acceptor::new(&server).unwrap();
    // Building did not install the built-in provider, so the application still can.
    assert!(CryptoProvider::get_default().is_none());

    // A default that supports no protocol version makes building fail, which shows that it was used.
    CryptoProvider {
        cipher_suites: Vec::new(),
        ..crypto::provider()
    }
    .install_default()
    .unwrap();
    assert_eq!(
        Connector::new(&client).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        Acceptor::new(&server).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}
