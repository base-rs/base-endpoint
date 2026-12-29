// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Provider-neutral TLS: configuration, handshakes, stream and duplex I/O, and endpoint composition. Applications configure TLS without naming the implementation that provides it.
//!
//! [`Configuration`] holds what an endpoint needs: a [`TrustStore`] to verify peers against, an optional [`Identity`] to present, and a [`Verification`] policy. Certificates and keys are parsed from PEM and checked when they are built; whether a configuration suits a client or a server, and whether a key matches its certificate, is checked when a provider is built from it. ALPN is not part of the configuration: HTTP and other protocols set it on the provider with [`TlsAlpn`].
//!
//! The `tls` Cargo feature supplies the default provider: `Connector::new(&configuration)` and `Acceptor::new(&configuration)` build a client and a server, and their handshakes produce a `Connection`. Its cryptography is the application's choice: the process-wide crypto provider, if the application installed one, and otherwise the library that the `aws-lc-rs` or `ring` feature builds in, aws-lc-rs if both are on. Each of those features turns on `tls`; with `tls` alone and no installed provider, `new` returns `Unsupported`. A library should depend on `tls` alone and leave the choice to the application: a library that turns on `aws-lc-rs` overrides an application that chose `ring`. Other providers implement the same traits:
//!
//! - [`TlsConnect`] and [`TlsAccept`] complete client and server handshakes over an owned transport. Client connectors authenticate the peer's certificate and requested server identity, unless the configuration explicitly disables verification. Server acceptors apply their configured certificate and client-authentication policy. Providers own TLS I/O, shutdown and failed-handshake cleanup, and never fall back to plaintext.
//! - [`TlsSession`] reports the negotiated ALPN protocol and the peer's certificate chain.
//! - [`TlsStream<S>`](TlsStream) supplies sequential reads, buffered writes, flushing, TLS shutdown and transport closure.
//! - [`TlsDuplex<S>`](TlsDuplex) runs an application with concurrent plaintext input and output.
//! - [`TlsTransport`] borrows the transport, for example to read its addresses.
//! - [`quic`] carries a handshake in QUIC's CRYPTO frames instead of TLS records, and yields the packet and header protection keys of [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html), as the provider's own types.
//!
//! [`TlsClientEndpoint::new(endpoint, connector, server_name)`](TlsClientEndpoint::new) implements the same connection contract as other endpoints and returns the provider's TLS connection. [`TlsServerEndpoint::new(endpoint, acceptor)`](TlsServerEndpoint::new) implements binding and returns [`TlsListener`] values; their `accept` method accepts and handshakes one native scheduler connection. A failed handshake leaves the listener available for another accept. Custom listener types can access the underlying listener and provider directly. Wrap composite binding inside the TLS server endpoint.
//!
//! The server name used for authentication is independent of the address used for routing. HTTP protocol names and engine selection remain owned by HTTP, outside endpoint/TLS.
//!
//! For example, with the `tls` feature, a client verifies servers against the system's certificates and a server presents a certificate loaded from PEM files:
//!
//! ```rust
//! # #[cfg(feature = "tls")]
//! # fn example() -> std::io::Result<()> {
//! use base_endpoint::{AddressEndpoint, HostEndpoint, tls::{Acceptor, Configuration, Connector,
//!     Identity, TlsAlpn, TlsClientEndpoint, TlsServerEndpoint, TrustStore}};
//!
//! let client = Configuration::new().with_trust_store(TrustStore::system());
//! let client = TlsClientEndpoint::new(
//!     HostEndpoint::new("example.com", 443),
//!     Connector::new(&client)?.with_alpn_protocols(&[b"h2", b"http/1.1"])?,
//!     "example.com",
//! );
//! let server = Configuration::new().with_identity(Identity::load("certificate.pem", "key.pem")?);
//! let server = TlsServerEndpoint::new(
//!     AddressEndpoint::new("127.0.0.1:8443".parse().unwrap()),
//!     Acceptor::new(&server)?,
//! );
//! // Use the same connect/bind traits as plain endpoints.
//! # Ok(())
//! # }
//! ```
//!
//! Application code can also take a provider configured elsewhere and compose it without naming a TLS implementation:
//!
//! ```rust
//! use base_endpoint::{ConnectEndpoint, tls::{TlsClientEndpoint, TlsConnect}};
//! use base_scheduler::{Cancellation, OperationResult};
//!
//! async fn secure_connection<S, E, T>(
//!     scheduler: &S,
//!     endpoint: E,
//!     connector: T,
//!     server_name: &str,
//!     cancellation: &Cancellation,
//! ) -> OperationResult<T::Connection>
//! where
//!     S: Sync,
//!     E: ConnectEndpoint<S>,
//!     T: TlsConnect<S, E::Connection>,
//! {
//!     TlsClientEndpoint::new(endpoint, connector, server_name)
//!         .connect(scheduler, cancellation).await
//! }
//! ```
#![cfg_attr(
    feature = "rustls",
    doc = "\n# Rustls\n\nThe default provider is implemented with rustls. The `rustls` feature exposes that implementation for settings only rustls has: [`rustls`] compiles a [`Configuration`] into rustls configurations, `Connector::from_rustls` and `Acceptor::from_rustls` take rustls configurations, and `Connection::rustls` borrows the connection's state. Without the feature, no public item names a rustls type."
)]

mod certificate;
mod configuration;
mod identity;
mod pem;
mod private_key;
mod trust_store;
mod verification;

pub use certificate::Certificate;
pub use configuration::Configuration;
pub use identity::Identity;
pub use private_key::{KeyFormat, PrivateKey};
pub use trust_store::TrustStore;
pub use verification::Verification;

mod tls_accept;
mod tls_alpn;
mod tls_client_endpoint;
mod tls_connect;
mod tls_duplex;
mod tls_listener;
mod tls_server_endpoint;
mod tls_session;
mod tls_stream;
mod tls_transport;

pub use tls_accept::TlsAccept;
pub use tls_alpn::TlsAlpn;
pub use tls_client_endpoint::TlsClientEndpoint;
pub use tls_connect::TlsConnect;
pub use tls_duplex::TlsDuplex;
pub use tls_listener::TlsListener;
pub use tls_server_endpoint::TlsServerEndpoint;
pub use tls_session::TlsSession;
pub use tls_stream::TlsStream;
pub use tls_transport::TlsTransport;

pub mod quic;

#[cfg(feature = "tls")]
mod acceptor;
#[cfg(feature = "tls")]
mod connection;
#[cfg(feature = "tls")]
mod connector;
#[cfg(feature = "tls")]
mod provider_config;
#[cfg(all(test, any(feature = "aws-lc-rs", feature = "ring")))]
mod test_crypto;

#[cfg(feature = "tls")]
#[cfg_attr(docsrs, doc(cfg(feature = "tls")))]
pub use acceptor::Acceptor;
#[cfg(feature = "tls")]
#[cfg_attr(docsrs, doc(cfg(feature = "tls")))]
pub use connection::{Connection, EncryptedSocketStreamReader, EncryptedSocketStreamWriter};
#[cfg(feature = "tls")]
#[cfg_attr(docsrs, doc(cfg(feature = "tls")))]
pub use connector::Connector;

#[cfg(feature = "rustls")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
pub mod rustls;
