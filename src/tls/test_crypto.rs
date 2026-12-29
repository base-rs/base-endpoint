// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

// The crypto library that this crate's own tests name: aws-lc-rs if its feature is on, otherwise ring, as `Connector::new` would choose.

#[cfg(feature = "aws-lc-rs")]
pub(crate) use ::rustls::crypto::aws_lc_rs::cipher_suite;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub(crate) use ::rustls::crypto::ring::cipher_suite;

/// The library's default rustls provider.
#[cfg(feature = "aws-lc-rs")]
pub(crate) fn provider() -> ::rustls::crypto::CryptoProvider {
    ::rustls::crypto::aws_lc_rs::default_provider()
}

/// The library's default rustls provider.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
#[expect(
    deprecated,
    reason = "rustls deprecates ring's provider for lacking post-quantum key exchange; these tests use it as an application that chose it would"
)]
pub(crate) fn provider() -> ::rustls::crypto::CryptoProvider {
    ::rustls::crypto::ring::default_provider()
}
