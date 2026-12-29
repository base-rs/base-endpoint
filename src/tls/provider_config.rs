// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

// Compiles a neutral `Configuration` into rustls configurations. `tls::rustls` re-exports the compilers with the `rustls` feature.

use super::{
    Certificate, Configuration, Identity, KeyFormat, PrivateKey, TrustStore, Verification,
};
use ::rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
    },
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
        ServerName, UnixTime,
    },
    server::WebPkiClientVerifier,
};
use rustls_native_certs::CertificateResult;
use std::{io, sync::Arc};

/// The crypto provider that [`Connector::new`](super::Connector::new) and [`Acceptor::new`](super::Acceptor::new) use: the process default if the application installed one, otherwise the one this crate's features build in. Unlike `ClientConfig::builder`, this installs nothing and never panics, even when another crate turns on a second provider feature of rustls.
pub(super) fn default_provider() -> io::Result<Arc<CryptoProvider>> {
    CryptoProvider::get_default()
        .cloned()
        .or_else(built_in_provider)
        .ok_or_else(no_provider)
}

/// rustls's aws-lc-rs provider, which the `aws-lc-rs` feature builds in.
#[cfg(feature = "aws-lc-rs")]
fn built_in_provider() -> Option<Arc<CryptoProvider>> {
    Some(Arc::new(::rustls::crypto::aws_lc_rs::default_provider()))
}

/// rustls's ring provider, which the `ring` feature builds in.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
#[expect(
    deprecated,
    reason = "rustls deprecates ring's provider for lacking post-quantum key exchange, but the application chose it by turning on `ring` without `aws-lc-rs`"
)]
fn built_in_provider() -> Option<Arc<CryptoProvider>> {
    Some(Arc::new(::rustls::crypto::ring::default_provider()))
}

/// No provider is built in.
#[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
fn built_in_provider() -> Option<Arc<CryptoProvider>> {
    None
}

/// The error when no provider is built in and the application installed none. It is compiled with every feature, so that its test runs where coverage is measured.
fn no_provider() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "no TLS crypto provider: turn on base-endpoint's `aws-lc-rs` or `ring` feature, or install one with rustls's `CryptoProvider::install_default` before building a connector or acceptor",
    )
}

/// Compile `configuration` into a rustls client configuration using `provider`, with TLS 1.2 and 1.3 and no ALPN protocols. The system's certificates are read now, if the trust store includes them.
///
/// # Errors
///
/// `InvalidInput` without a trust store, unless verification is [`Verification::None`]; `InvalidInput` when `provider` supports neither TLS version, or the identity's certificate or key is unusable or they do not match; `InvalidData` for a trusted certificate that does not parse; `NotFound` when the system's store gives no certificates and none were given explicitly. Errors from rustls or rustls-native-certs are the source; the others have none.
pub fn client_config(
    configuration: &Configuration,
    provider: Arc<CryptoProvider>,
) -> io::Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(configuration_error)?;
    let builder = match configuration.verification() {
        Some(Verification::None) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerification(
                provider.signature_verification_algorithms,
            ))),
        Some(Verification::Peer | Verification::Required) => {
            let trust_store = configuration
                .trust_store()
                .ok_or_else(|| invalid_input("server verification needs a trust store"))?;
            let roots = root_store(trust_store, rustls_native_certs::load_native_certs)?;
            builder.with_webpki_verifier(
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                    .build()
                    // `root_store` never returns an empty store, and no revocation lists are given, so no error that rustls 0.23.49 defines can occur.
                    .expect("a verifier builds from a nonempty root store"),
            )
        }
        None => {
            return Err(invalid_input(
                "a client needs a trust store, or `Verification::None`",
            ));
        }
    };
    match configuration.identity() {
        Some(identity) => builder
            .with_client_auth_cert(chain(identity), key(identity.key()))
            .map_err(configuration_error),
        None => Ok(builder.with_no_client_auth()),
    }
}

/// Compile `configuration` into a rustls server configuration using `provider`, with TLS 1.2 and 1.3 and no ALPN protocols. With a trust store and `Peer` or `Required` verification, client certificates are requested and verified; the system's certificates are read now, if the trust store includes them.
///
/// # Errors
///
/// `InvalidInput` without an identity, for `Peer` or `Required` verification without a trust store, when `provider` supports neither TLS version, or when the identity's certificate or key is unusable or they do not match; `InvalidData` for a trusted certificate that does not parse; `NotFound` when the system's store gives no certificates and none were given explicitly. Errors from rustls or rustls-native-certs are the source; the others have none.
pub fn server_config(
    configuration: &Configuration,
    provider: Arc<CryptoProvider>,
) -> io::Result<ServerConfig> {
    let identity = configuration
        .identity()
        .ok_or_else(|| invalid_input("a server needs an identity"))?;
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(configuration_error)?;
    let builder = match configuration.verification() {
        None | Some(Verification::None) => builder.with_no_client_auth(),
        Some(verification) => {
            let trust_store = configuration
                .trust_store()
                .ok_or_else(|| invalid_input("client verification needs a trust store"))?;
            let roots = root_store(trust_store, rustls_native_certs::load_native_certs)?;
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            let verifier = match verification {
                Verification::Peer => verifier.allow_unauthenticated(),
                _ => verifier,
            };
            builder.with_client_cert_verifier(
                verifier
                    .build()
                    // `root_store` never returns an empty store, and no revocation lists are given, so no error that rustls 0.23.49 defines can occur.
                    .expect("a verifier builds from a nonempty root store"),
            )
        }
    };
    builder
        .with_single_cert(chain(identity), key(identity.key()))
        .map_err(configuration_error)
}

/// The longest ALPN list accepted, counting a length byte before each identifier. RFC 7301 allows 65535 bytes, but a client hello carries the list among its other extensions, which share one 65535-byte block, so a list near that size cannot be sent.
const ALPN_LIST_LIMIT: usize = 8192;

/// Copy ALPN identifiers, refusing those that cannot be sent: each is 1 to 255 bytes, and the list, with a length byte before each, is at most [`ALPN_LIST_LIMIT`] bytes.
pub(super) fn alpn_protocols(protocols: &[&[u8]]) -> io::Result<Vec<Vec<u8>>> {
    let mut encoded = 0;
    for protocol in protocols {
        if !(1..=255).contains(&protocol.len()) {
            return Err(invalid_input(
                "an ALPN protocol identifier must be 1 to 255 bytes long",
            ));
        }
        encoded += 1 + protocol.len();
    }
    if encoded > ALPN_LIST_LIMIT {
        return Err(invalid_input("the ALPN protocol list is too long"));
    }
    Ok(protocols.iter().map(|protocol| protocol.to_vec()).collect())
}

fn invalid_input(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn configuration_error(error: ::rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

fn certificate(certificate: &Certificate) -> CertificateDer<'static> {
    CertificateDer::from(certificate.as_der().to_vec())
}

fn chain(identity: &Identity) -> Vec<CertificateDer<'static>> {
    identity.chain().iter().map(certificate).collect()
}

// The copy belongs to rustls from here. rustls's own key providers zero it once they have parsed it; a key provider that an application installs might not.
fn key(key: &PrivateKey) -> PrivateKeyDer<'static> {
    let der = key.as_der().to_vec();
    match key.format() {
        KeyFormat::Pkcs8 => PrivatePkcs8KeyDer::from(der).into(),
        KeyFormat::Pkcs1 => PrivatePkcs1KeyDer::from(der).into(),
        KeyFormat::Sec1 => PrivateSec1KeyDer::from(der).into(),
    }
}

/// The explicit certificates, plus the system's from `system` when the store includes them. Certificates the system gives that do not parse are skipped, as are its loading errors, unless no certificate is left; then the first loading error is the source.
fn root_store(
    trust_store: &TrustStore,
    system: impl FnOnce() -> CertificateResult,
) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for trusted in trust_store.certificates() {
        roots
            .add(certificate(trusted))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    }
    if trust_store.includes_system() {
        let loaded = system();
        roots.add_parsable_certificates(loaded.certs);
        if roots.is_empty() {
            return Err(match loaded.errors.into_iter().next() {
                Some(error) => io::Error::new(io::ErrorKind::NotFound, error),
                None => io::Error::new(
                    io::ErrorKind::NotFound,
                    "the system's store has no trusted certificates",
                ),
            });
        }
    }
    Ok(roots)
}

/// Accept any server certificate for any name, as [`Verification::None`] asks, but still check the handshake's signatures with the provider's algorithms.
#[derive(Debug)]
struct NoVerification(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, ::rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, ::rustls::Error> {
        verify_tls12_signature(message, certificate, signature, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, ::rustls::Error> {
        verify_tls13_signature(message, certificate, signature, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(test)]
mod error_tests;
#[cfg(all(test, any(feature = "aws-lc-rs", feature = "ring")))]
mod tests;
