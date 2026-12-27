// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    Connection, TlsAccept,
    connection::{establish, tls_error},
};
use ::rustls::{ServerConfig, ServerConnection};
use base_scheduler::{
    Cancellation, OperationResult, SocketClose, SocketStreamReading, SocketStreamWriting,
};
use std::sync::Arc;

/// The default TLS server provider, applying its configured identity, client-authentication policy and ALPN selection.
#[derive(Clone, Debug)]
pub struct Acceptor {
    config: Arc<ServerConfig>,
}

impl Acceptor {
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
