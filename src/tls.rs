// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Provider-neutral TLS handshakes, stream I/O and endpoint composition. The `tls` feature supplies the default provider: [`Connector`], [`Acceptor`] and [`Connection`]. Applications select trust stores and credentials through provider configuration.
//!
//! Client connectors authenticate the peer's certificate and requested server identity. Server acceptors apply their configured certificate and client-authentication policy. Providers own TLS configuration, trust roots, credentials, protocol versions, ALPN offers and selection, TLS I/O, shutdown and failed-handshake cleanup; application code can retain concrete configuration types without erasing them into a shared options map.
//!
//! [`TlsClientEndpoint::new(endpoint, connector, server_name)`](TlsClientEndpoint::new) implements the same connection contract as other endpoints and returns the provider's TLS connection. [`TlsServerEndpoint::new(endpoint, acceptor)`](TlsServerEndpoint::new) implements binding and returns [`TlsListener`] values; their `accept` method accepts and handshakes one native scheduler connection. A failed handshake leaves the listener available for another accept. Custom listener types can access the underlying listener and provider directly. Wrap composite binding inside the TLS server endpoint.
//!
//! The server name used for authentication is independent of the address used for routing. Client providers must verify certificate trust and server identity. [`TlsSession::negotiated_protocol`] exposes the selected ALPN bytes. [`TlsStream<S>`](TlsStream) supplies sequential reads, buffered writes, flushing, TLS shutdown and transport closure without naming a provider. There is no plaintext fallback. HTTP protocol names and engine selection remain owned by HTTP, outside endpoint/TLS.
//!
//! For example, application code can configure a provider elsewhere and compose it without naming a TLS backend:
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

#[cfg(feature = "tls")]
mod acceptor;
#[cfg(feature = "tls")]
mod connection;
#[cfg(feature = "tls")]
mod connector;
#[cfg(feature = "tls")]
mod rustls_config;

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
