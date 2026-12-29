// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    Configuration, Connection, TlsAccept, TlsAlpn,
    connection::{Protocol, establish, tls_error},
    provider_config,
};
use ::rustls::{ServerConfig, ServerConnection};
use base_scheduler::{
    Cancellation, OperationResult, SocketClose, SocketStreamReading, SocketStreamWriting,
};
use std::{fmt, io, sync::Arc};

/// The default TLS server provider, applying its configured identity, client-authentication policy and ALPN selection. Build it from a [`Configuration`] with [`new`](Self::new), and set ALPN with [`TlsAlpn`](super::TlsAlpn).
#[derive(Clone)]
pub struct Acceptor {
    pub(in crate::tls) config: Arc<ServerConfig>,
}

impl Acceptor {
    /// Build a server from a neutral configuration, presenting its identity and, with a trust store and `Peer` or `Required` verification, verifying client certificates against it. It accepts TLS 1.2 and 1.3 and selects no ALPN protocol.
    ///
    /// The system's certificates, if the trust store includes them, are read now, once. The crypto implementation is the process-wide default if the application installed one before this call, and otherwise the one that this crate's `aws-lc-rs` or `ring` feature builds in, aws-lc-rs if both are on; so two equal configurations can build acceptors that use different cryptography.
    #[cfg_attr(
        feature = "rustls",
        doc = "\n\nThe default is rustls's process-wide `CryptoProvider`, which an application installs with `CryptoProvider::install_default`. To use a provider for one acceptor only, build it with [`tls::rustls::server_config`](crate::tls::rustls::server_config) and [`from_rustls`](Self::from_rustls)."
    )]
    ///
    /// # Errors
    ///
    /// `InvalidInput` without an identity, for `Peer` or `Required` verification without a trust store, when the identity's certificate or key is unusable or they do not match, or when an installed process-wide provider supports neither TLS 1.2 nor 1.3; `Unsupported` when the application installed no process-wide provider and neither the `aws-lc-rs` nor the `ring` feature is on; `InvalidData` for a trusted certificate that does not parse; `NotFound` when the system's store gives no certificates and none were given explicitly. The type of any error source is unspecified.
    pub fn new(configuration: &Configuration) -> io::Result<Self> {
        provider_config::default_provider()
            .and_then(|provider| provider_config::server_config(configuration, provider))
            .map(|config| Self {
                config: Arc::new(config),
            })
    }

    /// Share an explicitly configured rustls server configuration, which may use any rustls crypto provider.
    #[cfg(feature = "rustls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
    pub fn from_rustls(config: Arc<ServerConfig>) -> Self {
        Self { config }
    }
}

impl<S> TlsAccept<S, S::Socket> for Acceptor
where
    S: SocketStreamReading + SocketStreamWriting + SocketClose + ?Sized,
    S::Socket: 'static,
{
    type Connection = Connection<S::Socket>;

    async fn accept(
        &self,
        scheduler: &S,
        connection: S::Socket,
        cancellation: &Cancellation,
    ) -> OperationResult<Self::Connection> {
        let state = (|| {
            cancellation.check()?;
            Ok(ServerConnection::new(self.config.clone())
                .map_err(tls_error)?
                .into())
        })();
        establish(scheduler, connection, state, cancellation).await
    }
}

impl TlsAlpn for Acceptor {
    fn with_alpn_protocols(&self, protocols: &[&[u8]]) -> io::Result<Self> {
        let mut config = ServerConfig::clone(&self.config);
        config.alpn_protocols = provider_config::alpn_protocols(protocols)?;
        Ok(Self {
            config: Arc::new(config),
        })
    }
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocols = self
            .config
            .alpn_protocols
            .iter()
            .map(|protocol| Protocol(protocol));
        formatter
            .debug_struct("Acceptor")
            .field("alpn_protocols", &protocols.collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}
