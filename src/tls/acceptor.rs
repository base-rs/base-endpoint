// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    Configuration, Connection, TlsAccept,
    connection::{establish, tls_error},
    rustls_config,
};
use ::rustls::{ServerConfig, ServerConnection};
use base_scheduler::{
    Cancellation, OperationResult, SocketClose, SocketStreamReading, SocketStreamWriting,
};
use std::{io, sync::Arc};

/// The default TLS server provider, applying its configured identity, client-authentication policy and ALPN selection.
#[derive(Clone, Debug)]
pub struct Acceptor {
    config: Arc<ServerConfig>,
}

impl Acceptor {
    /// Build a server from a neutral configuration, presenting its identity and, with a trust store and `Peer` or `Required` verification, verifying client certificates against it. It accepts TLS 1.2 and 1.3 and selects no ALPN protocol.
    ///
    /// The system's certificates, if the trust store includes them, are read now, once. The crypto implementation is the process-wide default if the application installed one before this call, and otherwise the built-in one; so two equal configurations can build acceptors that use different cryptography.
    ///
    /// # Errors
    ///
    /// `InvalidInput` without an identity, for `Peer` or `Required` verification without a trust store, or when the identity's key is unusable or does not match its certificate; `InvalidData` for a trusted certificate that does not parse; `NotFound` when the system's store gives no certificates and none were given explicitly. The type of any error source is unspecified.
    pub fn new(configuration: &Configuration) -> io::Result<Self> {
        Ok(Self {
            config: Arc::new(rustls_config::server_config(
                configuration,
                rustls_config::default_provider(),
            )?),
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
