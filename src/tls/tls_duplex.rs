// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{TlsSession, TlsTransport};
use crate::stream::{ReadableStream, WritableStream};
use base_scheduler::{Cancellation, OperationError};
use std::{future::Future, io};

/// Concurrent plaintext input and output over one established TLS connection, independent of a particular TLS provider. `S` supplies the scheduler capabilities the connection's I/O needs.
///
/// [`with_duplex`](Self::with_duplex) consumes the connection, runs an application with a plaintext reader and writer, and supervises the network I/O and teardown that they need. Providers implement it directly, without an extra future layer, so a generic caller compiles to the same code as a caller of the provider's own method.
pub trait TlsDuplex<S: ?Sized>: TlsSession + TlsTransport + Sized {
    /// The plaintext input direction given to the application.
    type Reader<'scope>: ReadableStream
    where
        S: 'scope;

    /// The plaintext output direction given to the application.
    type Writer<'scope>: WritableStream
    where
        S: 'scope;

    /// Run `application` with independent plaintext directions, and supervise their I/O until it returns and teardown completes.
    ///
    /// When the application succeeds, send a TLS close notification and wait for it, and the output before it, to be delivered, bounded only by `cancellation`. If the writer has already queued the close notification with [`finish`](WritableStream::finish), teardown sends none and does not wait: a half-close the application left unfinished is abandoned, its unsent ciphertext discarded, and the result is still the application's. On failure or cancellation, pending I/O is aborted. Every path retires both directions and consumes the transport before returning; dropping the future is not a join.
    ///
    /// The returned future is `Send`. Before Rust 1.92, though, generic code whose `async` block or function awaits this method directly cannot prove that block `Send` ([rust-lang/rust#100013](https://github.com/rust-lang/rust/issues/100013)). Return this method's future from a plain function, and await that instead:
    ///
    /// ```
    /// # use base_endpoint::tls::TlsDuplex;
    /// # use base_scheduler::{Cancellation, OperationError};
    /// # use std::future::Future;
    /// fn run<'a, S: Sync + ?Sized, C: TlsDuplex<S> + 'a>(
    ///     scheduler: &'a S,
    ///     cancellation: &'a Cancellation,
    ///     connection: C,
    /// ) -> impl Future<Output = Result<(), OperationError>> + Send + 'a {
    ///     connection.with_duplex(scheduler, cancellation, |_reader, _writer| async move {
    ///         Ok(())
    ///     })
    /// }
    ///
    /// async fn serve<S: Sync + ?Sized, C: TlsDuplex<S>>(scheduler: &S, connection: C) -> Result<(), OperationError> {
    ///     let cancellation = Cancellation::never();
    ///     run(scheduler, &cancellation, connection).await
    /// }
    /// # fn assert_send<T: Send>(_: T) {}
    /// # fn check<S: Sync + ?Sized, C: TlsDuplex<S>>(scheduler: &S, connection: C) {
    /// #     assert_send(serve(scheduler, connection));
    /// # }
    /// ```
    fn with_duplex<'scope, F, Fut, T, E>(
        self,
        scheduler: &'scope S,
        cancellation: &Cancellation,
        application: F,
    ) -> impl Future<Output = Result<T, E>> + Send
    where
        // The bound implied by `&'scope S` does not satisfy the associated types' `S: 'scope`.
        S: 'scope,
        F: FnOnce(Self::Reader<'scope>, Self::Writer<'scope>) -> Fut + Send,
        Fut: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: From<OperationError> + From<io::Error> + Send;
}
