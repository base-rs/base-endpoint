// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

// The crypto library that these tests name: aws-lc-rs if its feature is on, otherwise ring, as `Connector::new` would choose. Configurations name their provider: the workspace build also enables rustls's ring feature, through the task tooling, and with two provider features rustls cannot choose a default.

use base_endpoint::tls::rustls::crypto::CryptoProvider;

/// The library's default rustls provider.
#[cfg(feature = "aws-lc-rs")]
pub fn provider() -> CryptoProvider {
    base_endpoint::tls::rustls::crypto::aws_lc_rs::default_provider()
}

/// The library's default rustls provider.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
#[expect(
    deprecated,
    reason = "rustls deprecates ring's provider for lacking post-quantum key exchange; these tests use it as an application that chose it would"
)]
pub fn provider() -> CryptoProvider {
    base_endpoint::tls::rustls::crypto::ring::default_provider()
}
