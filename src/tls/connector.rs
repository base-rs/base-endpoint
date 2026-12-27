// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    Connection, TlsConnect,
    connection::{establish, tls_error},
};
use ::rustls::{ClientConfig, ClientConnection, pki_types::ServerName};
use base_scheduler::{
    Cancellation, OperationResult, SocketClose, SocketStreamReading, SocketStreamWriting,
};
use std::{io, sync::Arc};

/// The default TLS client provider. DNS names and IP literals are verified by the configured certificate verifier. No system trust roots are loaded implicitly.
#[derive(Clone, Debug)]
pub struct Connector {
    config: Arc<ClientConfig>,
}

impl Connector {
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
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            Ok(ClientConnection::new(self.config.clone(), name)
                .map_err(tls_error)?
                .into())
        })();
        establish(scheduler, connection, state, cancellation).await
    }
}
