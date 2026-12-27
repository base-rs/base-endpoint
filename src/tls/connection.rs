// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use crate::tls::{TlsSession, TlsStream, TlsTransport};
use base_scheduler::{
    Cancellation, OperationError, OperationResult, SocketClose, SocketStreamReader,
    SocketStreamReading, SocketStreamWriter, SocketStreamWriting,
};
use std::{
    fmt,
    io::{self, BufRead, Read, Write},
};

const BUFFER_SIZE: usize = 16 * 1024;

pub(super) fn tls_error(error: ::rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// A failed plaintext read's error, with the implementation's message for a missing close notification, which names rustls and links to its manual, replaced by a neutral one.
#[cold]
#[inline(never)]
pub(super) fn plaintext_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed the connection without sending a TLS close notification",
        )
    } else {
        error
    }
}

// Complete a handshake on `socket`, closing it when `state` could not be created or the handshake fails.
pub(super) async fn establish<S>(
    scheduler: &S,
    socket: S::Socket,
    state: OperationResult<::rustls::Connection>,
    cancellation: &Cancellation,
) -> OperationResult<Connection<S::Socket>>
where
    S: SocketStreamReading + SocketStreamWriting + SocketClose + ?Sized,
    S::Socket: 'static,
{
    let state = match state {
        Ok(state) => state,
        Err(error) => {
            let _ = scheduler.socket_close(socket).await;
            return Err(error);
        }
    };
    let mut connection = Connection::new(socket, state);
    match connection.handshake(scheduler, cancellation).await {
        Ok(()) => Ok(connection),
        Err(error) => {
            let _ = connection.abort(scheduler).await;
            Err(error)
        }
    }
}

mod duplex;
pub use duplex::{EncryptedSocketStreamReader, EncryptedSocketStreamWriter};

/// An established TLS connection owning its scheduler socket and TLS buffers. Sequential operations take the compatible scheduler explicitly; `with_duplex` additionally supervises concurrent plaintext directions. Await operations after cooperative cancellation before closing; dropping an operation provides no asynchronous retirement guarantee.
///
/// `write` reports the plaintext bytes accepted into TLS buffering. Follow it with `flush` to send the final buffered data. Cancellation while flushing preserves the exact unsent ciphertext for a later flush; never replay already accepted plaintext. A TLS protocol error is fatal, and a transport error may also make continued use impossible.
///
/// TLS protocol errors are `InvalidData` I/O errors, and a missing close notification is `UnexpectedEof`. The type of an error's source is unspecified.
pub struct Connection<C> {
    socket: C,
    state: ::rustls::Connection,
    incoming: Vec<u8>,
    incoming_start: usize,
    incoming_end: usize,
    outgoing: Vec<u8>,
    outgoing_start: usize,
    write_closed: bool,
}

impl<C> Connection<C> {
    fn new(socket: C, mut state: ::rustls::Connection) -> Self {
        state.set_buffer_limit(Some(BUFFER_SIZE));
        Self {
            socket,
            state,
            incoming: vec![0; BUFFER_SIZE],
            incoming_start: 0,
            incoming_end: 0,
            outgoing: Vec::with_capacity(BUFFER_SIZE),
            outgoing_start: 0,
            write_closed: false,
        }
    }

    /// Borrow the underlying transport, for example to inspect its addresses. Application data must pass through the TLS connection. [`TlsTransport`] provides the same for generic code.
    pub fn transport(&self) -> &C {
        &self.socket
    }

    /// The rustls connection state, for what only rustls reports, such as the negotiated protocol version or cipher suite. With the `rustls` feature, the source of a TLS protocol error is a `rustls::Error`.
    #[cfg(feature = "rustls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
    pub fn rustls(&self) -> &::rustls::Connection {
        &self.state
    }

    async fn handshake<S>(
        &mut self,
        scheduler: &S,
        cancellation: &Cancellation,
    ) -> OperationResult<()>
    where
        S: SocketStreamReading<Socket = C> + SocketStreamWriting + ?Sized,
        C: 'static,
    {
        let mut reader = scheduler.socket_stream_reader(&self.socket)?;
        let mut writer = match scheduler.socket_stream_writer(&self.socket) {
            Ok(writer) => writer,
            Err(error) => {
                let _ = reader.close().await;
                return Err(error.into());
            }
        };
        let result: OperationResult<()> = async {
            loop {
                self.send(&mut writer, cancellation).await?;
                if !self.state.is_handshaking() {
                    return Ok(());
                }
                if self.receive(&mut reader, cancellation).await? == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed during TLS handshake",
                    )
                    .into());
                }
            }
        }
        .await;
        self.send_alert_on_error(&result, &mut writer, cancellation)
            .await;
        let read_closed = reader.close().await;
        let write_closed = writer.close().await;
        result?;
        read_closed?;
        write_closed?;
        Ok(())
    }

    /// Read decrypted bytes, driving pending TLS control output as needed. A nonempty buffer returns zero only after an authenticated TLS close notification. Transport EOF without that notification reports `UnexpectedEof` once buffered plaintext is consumed. An empty buffer returns zero after checking cancellation.
    pub async fn read<S>(
        &mut self,
        scheduler: &S,
        buffer: &mut [u8],
        cancellation: &Cancellation,
    ) -> OperationResult<usize>
    where
        S: SocketStreamReading<Socket = C> + SocketStreamWriting + ?Sized,
        C: 'static,
    {
        cancellation.check()?;
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut reader = scheduler.socket_stream_reader(&self.socket)?;
        let mut writer = match scheduler.socket_stream_writer(&self.socket) {
            Ok(writer) => writer,
            Err(error) => {
                let _ = reader.close().await;
                return Err(error.into());
            }
        };
        let result: OperationResult<()> = async {
            loop {
                self.send(&mut writer, cancellation).await?;
                // Keep plaintext in rustls until both lanes have retired, so a cleanup error cannot hide an already consumed application-data prefix.
                match self.state.reader().fill_buf() {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        self.receive(&mut reader, cancellation).await?;
                    }
                    Ok(_) => return Ok(()),
                    Err(error) => return Err(plaintext_error(error).into()),
                }
            }
        }
        .await;
        self.send_alert_on_error(&result, &mut writer, cancellation)
            .await;
        let read_closed = reader.close().await;
        let write_closed = writer.close().await;
        result?;
        read_closed?;
        write_closed?;
        // `fill_buf` succeeded above, so plaintext or a close notification is waiting and this read cannot report truncation.
        self.state.reader().read(buffer).map_err(Into::into)
    }

    /// Flush prior output, then accept a possibly short plaintext prefix into TLS buffering. The accepted prefix is reported without any subsequent asynchronous wait. Call `flush` to send it; later writes and reads also drive queued output.
    pub async fn write<S>(
        &mut self,
        scheduler: &S,
        buffer: &[u8],
        cancellation: &Cancellation,
    ) -> OperationResult<usize>
    where
        S: SocketStreamWriting<Socket = C> + ?Sized,
        C: 'static,
    {
        cancellation.check()?;
        if self.write_closed {
            return Err(
                io::Error::new(io::ErrorKind::BrokenPipe, "TLS output is shut down").into(),
            );
        }
        self.flush(scheduler, cancellation).await?;
        cancellation.check()?;
        self.state.writer().write(buffer).map_err(Into::into)
    }

    /// Send all queued TLS records, including pending ciphertext from a cancelled flush. Cancellation does not discard or duplicate bytes already accepted by TLS.
    pub async fn flush<S>(
        &mut self,
        scheduler: &S,
        cancellation: &Cancellation,
    ) -> OperationResult<()>
    where
        S: SocketStreamWriting<Socket = C> + ?Sized,
        C: 'static,
    {
        cancellation.check()?;
        let mut writer = scheduler.socket_stream_writer(&self.socket)?;
        let result = self.send(&mut writer, cancellation).await;
        let closed = writer.close().await;
        result?;
        closed?;
        Ok(())
    }

    /// Send a TLS close notification and stop accepting plaintext writes. Reads remain available. This does not wait for the peer's close notification or close the socket. Retry after cancellation to finish sending the same notification.
    pub async fn shutdown<S>(
        &mut self,
        scheduler: &S,
        cancellation: &Cancellation,
    ) -> OperationResult<()>
    where
        S: SocketStreamWriting<Socket = C> + ?Sized,
        C: 'static,
    {
        cancellation.check()?;
        if !self.write_closed {
            self.state.send_close_notify();
            self.write_closed = true;
        }
        self.flush(scheduler, cancellation).await
    }

    /// Attempt TLS shutdown, then consume and close the socket even if shutdown failed or was cancelled. Preserve the shutdown error if socket closure also fails.
    pub async fn close<S>(
        mut self,
        scheduler: &S,
        cancellation: &Cancellation,
    ) -> OperationResult<()>
    where
        S: SocketStreamWriting<Socket = C> + SocketClose + ?Sized,
        C: 'static,
    {
        let result = self.shutdown(scheduler, cancellation).await;
        let closed = scheduler.socket_close(self.socket).await;
        result?;
        closed?;
        Ok(())
    }

    /// Consume and close the socket without sending a TLS close notification. Use after fatal errors or when graceful output is not required.
    pub async fn abort<S>(self, scheduler: &S) -> io::Result<()>
    where
        S: SocketClose<Socket = C> + ?Sized,
    {
        scheduler.socket_close(self.socket).await
    }

    async fn send<W: SocketStreamWriter>(
        &mut self,
        writer: &mut W,
        cancellation: &Cancellation,
    ) -> OperationResult<()> {
        loop {
            if self.outgoing_start == self.outgoing.len() {
                self.outgoing.clear();
                self.outgoing_start = 0;
                if !self.state.wants_write() {
                    break;
                }
                self.outgoing.resize(BUFFER_SIZE, 0);
                // Rustls reports only destination errors; a memory cursor has none.
                let count = self
                    .state
                    .write_tls(&mut io::Cursor::new(self.outgoing.as_mut_slice()))
                    .expect("writing TLS records to memory cannot fail");
                self.outgoing.truncate(count);
            }
            let count = writer
                .write(&self.outgoing[self.outgoing_start..], cancellation)
                .await?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TLS transport made no write progress",
                )
                .into());
            }
            self.outgoing_start += count;
        }
        writer.flush(cancellation).await
    }

    // Rustls queues a fatal alert when packet processing fails. Try to deliver it using the caller's cancellation signal, preserving the original TLS error if alert output fails or is cancelled.
    async fn send_alert_on_error<W: SocketStreamWriter>(
        &mut self,
        result: &OperationResult<()>,
        writer: &mut W,
        cancellation: &Cancellation,
    ) {
        if matches!(result, Err(OperationError::Io(error)) if error.get_ref().is_some_and(|source| source.is::<::rustls::Error>()))
        {
            let _ = self.send(writer, cancellation).await;
        }
    }

    async fn receive<R: SocketStreamReader>(
        &mut self,
        reader: &mut R,
        cancellation: &Cancellation,
    ) -> OperationResult<usize> {
        if self.incoming_start == self.incoming_end {
            self.incoming_start = 0;
            self.incoming_end = reader.read_into(&mut self.incoming, cancellation).await?;
        }
        let mut input = &self.incoming[self.incoming_start..self.incoming_end];
        let count = self.state.read_tls(&mut input)?;
        self.incoming_start += count;
        self.state.process_new_packets().map_err(tls_error)?;
        Ok(count)
    }
}

impl<C> TlsTransport for Connection<C> {
    type Transport = C;

    fn transport(&self) -> &C {
        Connection::transport(self)
    }
}

impl<C: Send> TlsSession for Connection<C> {
    fn negotiated_protocol(&self) -> Option<&[u8]> {
        self.state.alpn_protocol()
    }

    fn peer_certificates(&self) -> impl ExactSizeIterator<Item = &[u8]> + Send {
        self.state
            .peer_certificates()
            .unwrap_or_default()
            .iter()
            .map(|certificate| certificate.as_ref())
    }
}

/// An ALPN identifier, shown as an escaped byte string.
pub(super) struct Protocol<'a>(pub(super) &'a [u8]);

impl fmt::Debug for Protocol<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "\"{}\"", self.0.escape_ascii())
    }
}

impl<C: fmt::Debug> fmt::Debug for Connection<C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Connection")
            .field("transport", &self.socket)
            .field(
                "negotiated_protocol",
                &self.state.alpn_protocol().map(Protocol),
            )
            .field("output_shut_down", &self.write_closed)
            .finish_non_exhaustive()
    }
}

impl<S> TlsStream<S> for Connection<S::Socket>
where
    S: SocketStreamReading + SocketStreamWriting + SocketClose + ?Sized,
    S::Socket: 'static,
{
    async fn read(
        &mut self,
        scheduler: &S,
        buffer: &mut [u8],
        cancellation: &Cancellation,
    ) -> OperationResult<usize> {
        Self::read(self, scheduler, buffer, cancellation).await
    }

    async fn write(
        &mut self,
        scheduler: &S,
        buffer: &[u8],
        cancellation: &Cancellation,
    ) -> OperationResult<usize> {
        Self::write(self, scheduler, buffer, cancellation).await
    }

    async fn flush(&mut self, scheduler: &S, cancellation: &Cancellation) -> OperationResult<()> {
        Self::flush(self, scheduler, cancellation).await
    }

    async fn shutdown(
        &mut self,
        scheduler: &S,
        cancellation: &Cancellation,
    ) -> OperationResult<()> {
        Self::shutdown(self, scheduler, cancellation).await
    }

    async fn close(self, scheduler: &S, cancellation: &Cancellation) -> OperationResult<()> {
        Self::close(self, scheduler, cancellation).await
    }

    async fn abort(self, scheduler: &S) -> io::Result<()> {
        Self::abort(self, scheduler).await
    }
}

#[cfg(test)]
mod tests;
