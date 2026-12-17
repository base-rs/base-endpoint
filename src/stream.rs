// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Plaintext byte-stream capabilities for established transports.
//!
//! These contracts describe one direction, independently of whether the transport encrypts its bytes. Scheduler stream handles forward directly into them. Packet transports keep their message boundaries and datagram metadata in separate packet capabilities rather than flattening packets into this interface, so not every endpoint connection is a stream.

use base_scheduler::{Cancellation, OperationResult, SocketStreamReader, SocketStreamWriter};
use std::{
    future::Future,
    io::{self, IoSlice},
};

/// A sequential input direction. A nonempty read returns zero at EOF.
/// Independent input and output directions must be able to make progress.
pub trait ReadableStream: Send {
    /// Read a possibly short prefix. Empty storage does not establish EOF.
    fn read_into(
        &mut self,
        buffer: &mut [u8],
        cancellation: &Cancellation,
    ) -> impl Future<Output = OperationResult<usize>> + Send;

    /// Attempt one read now, without waiting. Unlike polling [`read_into`](Self::read_into) once, this reaches the transport, so it observes input, EOF and errors already queued there. `WouldBlock` means no input is available now; zero with nonempty storage is EOF, and empty storage returns zero. Other errors are as for [`read_into`](Self::read_into), except that a cancelled transport reports `ConnectionAborted`, since there is no operation cancellation to report and the input cannot resume. Wrappers must forward this rather than polling a read.
    fn try_read_into(&mut self, buffer: &mut [u8]) -> io::Result<usize>;

    /// Retire this direction. Transport ownership and final closure are separate.
    fn close(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

/// An ordered output direction. Accepted bytes must not be replayed after a
/// cancelled flush; flush establishes delivery to the underlying transport.
pub trait WritableStream: Send {
    /// Accept a possibly short prefix, reporting progress before another wait.
    fn write(
        &mut self,
        buffer: &[u8],
        cancellation: &Cancellation,
    ) -> impl Future<Output = OperationResult<usize>> + Send;

    /// Accept a possibly short prefix of the slices' bytes, taken in order as
    /// one transfer where the transport can, as `writev` does, reporting
    /// progress before another wait. The slices are not advanced: a short
    /// count leaves them as they were, and the caller resumes after the bytes
    /// accepted. A socket may take only some of many slices in one transfer,
    /// currently 1024, leaving the rest as a short count does. Zero means
    /// every slice is empty, returned after any wait for output accepted
    /// before it. Wrappers must forward this; the default writes the first nonempty
    /// slice, which is correct but sends the others apart.
    fn write_vectored(
        &mut self,
        buffers: &[IoSlice<'_>],
        cancellation: &Cancellation,
    ) -> impl Future<Output = OperationResult<usize>> + Send {
        let buffer = buffers
            .iter()
            .find(|buffer| !buffer.is_empty())
            .map_or(&[][..], |buffer| &**buffer);
        self.write(buffer, cancellation)
    }

    /// Deliver all previously accepted bytes, without closing the direction.
    fn flush(
        &mut self,
        cancellation: &Cancellation,
    ) -> impl Future<Output = OperationResult<()>> + Send;

    /// Deliver all previously accepted bytes, then tell the peer that no more
    /// follow, while the transport's input keeps working: a half-close. A TCP
    /// stream shuts down its write direction; TLS sends `close_notify` and then
    /// does the same. Later writes fail. A call that is already cancelled, or
    /// whose wait for delivery fails, tells the peer nothing. A transport that
    /// has begun telling the peer may finish doing so after a later
    /// cancellation, which then stops only the wait; a later call reports the
    /// outcome. Wrappers must forward this; the default reports `Unsupported`.
    ///
    /// A server lingering before it closes, so that unread input cannot reset
    /// the connection and discard its last response, finishes its output first.
    fn finish(
        &mut self,
        cancellation: &Cancellation,
    ) -> impl Future<Output = OperationResult<()>> + Send {
        let _ = cancellation;
        async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this stream cannot end its output alone",
            )
            .into())
        }
    }

    /// Retire this direction. Flush first when delivery is required.
    fn close(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

impl<R: SocketStreamReader> ReadableStream for R {
    async fn read_into(
        &mut self,
        buffer: &mut [u8],
        cancellation: &Cancellation,
    ) -> OperationResult<usize> {
        SocketStreamReader::read_into(self, buffer, cancellation).await
    }
    fn try_read_into(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        SocketStreamReader::try_read_into(self, buffer)
    }
    async fn close(&mut self) -> io::Result<()> {
        SocketStreamReader::close(self).await
    }
}

// The most slices a socket takes in one vectored transfer, `IOV_MAX` on Linux
// and macOS, beyond which `sendmsg` fails rather than sending less.
const SLICE_COUNT_LIMIT: usize = 1024;

impl<W: SocketStreamWriter> WritableStream for W {
    async fn write(
        &mut self,
        buffer: &[u8],
        cancellation: &Cancellation,
    ) -> OperationResult<usize> {
        SocketStreamWriter::write(self, buffer, cancellation).await
    }
    async fn write_vectored(
        &mut self,
        buffers: &[IoSlice<'_>],
        cancellation: &Cancellation,
    ) -> OperationResult<usize> {
        // Empty slices first take none of the cap, so a transfer of any
        // nonempty input makes progress.
        let start = buffers
            .iter()
            .position(|buffer| !buffer.is_empty())
            .unwrap_or(buffers.len());
        let buffers = &buffers[start..];
        let buffers = &buffers[..buffers.len().min(SLICE_COUNT_LIMIT)];
        SocketStreamWriter::write_vectored(self, buffers, cancellation).await
    }
    async fn flush(&mut self, cancellation: &Cancellation) -> OperationResult<()> {
        SocketStreamWriter::flush(self, cancellation).await
    }
    async fn finish(&mut self, cancellation: &Cancellation) -> OperationResult<()> {
        SocketStreamWriter::shutdown_write(self, cancellation).await
    }
    async fn close(&mut self) -> io::Result<()> {
        SocketStreamWriter::close(self).await
    }
}
