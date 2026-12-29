// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    Configuration, Connection, TlsAlpn, TlsConnect,
    connection::{Protocol, establish, tls_error},
    provider_config,
};
use ::rustls::{ClientConfig, ClientConnection, pki_types::ServerName};
use base_scheduler::{
    Cancellation, OperationResult, SocketClose, SocketStreamReading, SocketStreamWriting,
};
use std::{fmt, io, sync::Arc};

/// The default TLS client provider. Build it from a [`Configuration`] with [`new`](Self::new), and set ALPN with [`TlsAlpn`](super::TlsAlpn). DNS names and IP literals are verified against the server's certificate, unless the configuration disables verification. The system's trust roots are used only when the trust store includes them.
#[derive(Clone)]
pub struct Connector {
    pub(in crate::tls) config: Arc<ClientConfig>,
}

impl Connector {
    /// Build a client from a neutral configuration, verifying servers against its trust store, or not at all with [`Verification::None`](super::Verification::None), and presenting its identity, if any, as a client certificate. It offers TLS 1.2 and 1.3 and no ALPN protocols.
    ///
    /// The system's certificates, if the trust store includes them, are read now, once. The crypto implementation is the process-wide default if the application installed one before this call, and otherwise the one that this crate's `aws-lc-rs` or `ring` feature builds in, aws-lc-rs if both are on; so two equal configurations can build connectors that use different cryptography.
    #[cfg_attr(
        feature = "rustls",
        doc = "\n\nThe default is rustls's process-wide `CryptoProvider`, which an application installs with `CryptoProvider::install_default`. To use a provider for one connector only, build it with [`tls::rustls::client_config`](crate::tls::rustls::client_config) and [`from_rustls`](Self::from_rustls)."
    )]
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the configuration has no trust store and does not disable verification, when the identity's certificate or key is unusable or they do not match, or when an installed process-wide provider supports neither TLS 1.2 nor 1.3; `Unsupported` when the application installed no process-wide provider and neither the `aws-lc-rs` nor the `ring` feature is on; `InvalidData` for a trusted certificate that does not parse; `NotFound` when the system's store gives no certificates and none were given explicitly. The type of any error source is unspecified.
    pub fn new(configuration: &Configuration) -> io::Result<Self> {
        provider_config::default_provider()
            .and_then(|provider| provider_config::client_config(configuration, provider))
            .map(|config| Self {
                config: Arc::new(config),
            })
    }

    /// Share an explicitly configured rustls client configuration, which may use any rustls crypto provider.
    #[cfg(feature = "rustls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
    pub fn from_rustls(config: Arc<ClientConfig>) -> Self {
        Self { config }
    }
}

impl<S> TlsConnect<S, S::Socket> for Connector
where
    S: SocketStreamReading + SocketStreamWriting + SocketClose + ?Sized,
    S::Socket: 'static,
{
    type Connection = Connection<S::Socket>;

    async fn connect(
        &self,
        scheduler: &S,
        connection: S::Socket,
        server_name: &str,
        cancellation: &Cancellation,
    ) -> OperationResult<Self::Connection> {
        let state = (|| {
            cancellation.check()?;
            let name = ServerName::try_from(server_name.to_owned())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid server name"))?;
            Ok(ClientConnection::new(self.config.clone(), name)
                .map_err(tls_error)?
                .into())
        })();
        establish(scheduler, connection, state, cancellation).await
    }
}

impl TlsAlpn for Connector {
    fn with_alpn_protocols(&self, protocols: &[&[u8]]) -> io::Result<Self> {
        let mut config = ClientConfig::clone(&self.config);
        config.alpn_protocols = provider_config::alpn_protocols(protocols)?;
        Ok(Self {
            config: Arc::new(config),
        })
    }
}

impl fmt::Debug for Connector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocols = self
            .config
            .alpn_protocols
            .iter()
            .map(|protocol| Protocol(protocol));
        formatter
            .debug_struct("Connector")
            .field("alpn_protocols", &protocols.collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}
