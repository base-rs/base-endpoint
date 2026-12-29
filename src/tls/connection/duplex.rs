// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::Connection;
use crate::{
    stream::{ReadableStream, WritableStream},
    tls::TlsDuplex,
};
use base_scheduler::{
    Cancellation, OperationError, OperationResult, SocketClose, SocketStreamReader,
    SocketStreamReading, SocketStreamWriter, SocketStreamWriting,
};
use event_listener::Event;
use futures_util::{future::join, task::AtomicWaker};
use std::{
    convert::Infallible,
    future::{Future, poll_fn},
    io::{self, BufRead, Read, Write},
    mem::ManuallyDrop,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Wake, Waker},
};

const CAPACITY: usize = 16 * 1024;

impl<S> TlsDuplex<S> for Connection<S::Socket>
where
    S: SocketStreamReading + SocketStreamWriting + SocketClose + ?Sized,
    S::Socket: 'static,
{
    type Reader<'scope>
        = EncryptedSocketStreamReader<'scope>
    where
        S: 'scope;
    type Writer<'scope>
        = EncryptedSocketStreamWriter<'scope>
    where
        S: 'scope;

    // Return the inherent method's future itself, adding no state machine.
    fn with_duplex<'scope, F, Fut, T, E>(
        self,
        scheduler: &'scope S,
        cancellation: &Cancellation,
        application: F,
    ) -> impl Future<Output = Result<T, E>> + Send
    where
        S: 'scope,
        F: FnOnce(Self::Reader<'scope>, Self::Writer<'scope>) -> Fut + Send,
        Fut: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: From<OperationError> + From<io::Error> + Send,
    {
        Connection::with_duplex(self, scheduler, cancellation, application)
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "ring")))]
mod tests;

/// `None` when a failed plaintext read would block, otherwise its error.
///
/// `kind` decodes an OS error through a call that could unwind, so if the error were dropped normally, an unwinding path would have to drop it; whenever other code in the crate keeps that drop out of line, the error is then stored to memory on every read. Only an OS error makes the call, and only a custom error owns anything: [`io::Error::get_ref`] is `Some` exactly for errors built from another error, the only representation that allocates. So the error is held in `ManuallyDrop` and only a custom one is dropped; if std ever added another owning representation, this would leak it, not misbehave.
#[inline(always)]
fn failed_read(error: io::Error) -> Option<io::Error> {
    let error = ManuallyDrop::new(error);
    if error.kind() != io::ErrorKind::WouldBlock {
        return Some(ManuallyDrop::into_inner(error));
    }
    if error.get_ref().is_some() {
        drop(ManuallyDrop::into_inner(error));
    }
    None
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone)]
enum Failure {
    Cancelled,
    Io(Arc<io::Error>),
}
impl Failure {
    fn from_error(error: OperationError) -> Self {
        match error {
            OperationError::Cancelled(_) => Self::Cancelled,
            OperationError::Io(error) => Self::Io(Arc::new(error)),
        }
    }
    fn error(&self) -> OperationError {
        match self {
            Self::Cancelled => base_scheduler::Cancelled.into(),
            Self::Io(error) => io::Error::new(error.kind(), error.clone()).into(),
        }
    }
}

struct State {
    tls: ::rustls::Connection,
    plaintext: usize,
    issued: u64,
    delivered: u64,
    failure: Option<Failure>,
    finished: bool,
    output_closed: bool,
    // The half-close `finish` requested, which the transmit lane performs.
    shutdown: Shutdown,
    // Incremented by each immediate read; receive retries the socket at once
    // until it has seen no input for the latest request.
    immediate: u64,
}
// A writer's half-close: requested once its close_notify, issued as the given
// ticket, is delivered, then performed by the transmit lane, which owns the
// socket writer.
enum Shutdown {
    None,
    Requested(u64),
    Done(Result<(), Failure>),
}

struct Shared {
    state: Mutex<State>,
    writable: Event,
    transmit: AtomicWaker,
}

// One retained transport future, with a stable socket waker. Application I/O
// can make immediate progress without handing off to the supervisor. A blocked
// socket wakes both possible pollers; neither can replace the other's waker.
struct ProgressWake {
    foreground: AtomicWaker,
    background: AtomicWaker,
}
impl Wake for ProgressWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.foreground.wake();
        self.background.wake();
    }
}
struct ProgressState<'scope> {
    work: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'scope>>>,
    result: Option<Result<(), Arc<io::Error>>>,
}
struct IoProgress<'scope> {
    progress: Mutex<ProgressState<'scope>>,
    wake: Arc<ProgressWake>,
    waker: Waker,
}
impl<'scope> IoProgress<'scope> {
    fn new(work: impl Future<Output = io::Result<()>> + Send + 'scope) -> Self {
        let wake = Arc::new(ProgressWake {
            foreground: AtomicWaker::new(),
            background: AtomicWaker::new(),
        });
        Self {
            progress: Mutex::new(ProgressState {
                work: Some(Box::pin(work)),
                result: None,
            }),
            waker: Waker::from(wake.clone()),
            wake,
        }
    }
    fn poll(&self, cx: &mut Context<'_>, foreground: bool) -> Poll<io::Result<()>> {
        self.advance(|| {
            if foreground {
                self.wake.foreground.register(cx.waker());
            } else {
                self.wake.background.register(cx.waker());
            }
        })
    }
    // Poll once with the stable waker, leaving registered pollers in place.
    fn poll_now(&self) -> Poll<io::Result<()>> {
        self.advance(|| {})
    }
    fn advance(&self, register: impl FnOnce()) -> Poll<io::Result<()>> {
        let mut progress = lock(&self.progress);
        if let Some(work) = &mut progress.work {
            register();
            let mut cx = Context::from_waker(&self.waker);
            if let Poll::Ready(result) = work.as_mut().poll(&mut cx) {
                progress.work = None;
                progress.result = Some(result.map_err(Arc::new));
                self.wake.wake_by_ref();
            }
        }
        Self::result(&progress)
    }
    fn result(progress: &ProgressState<'_>) -> Poll<io::Result<()>> {
        match &progress.result {
            Some(Ok(())) => Poll::Ready(Ok(())),
            Some(Err(error)) => Poll::Ready(Err(io::Error::new(error.kind(), error.clone()))),
            None => Poll::Pending,
        }
    }
}
impl Shared {
    fn notify_all(&self) {
        self.writable.notify(usize::MAX);
        self.transmit.wake();
    }
    fn fail(&self, error: OperationError) {
        lock(&self.state)
            .failure
            .get_or_insert_with(|| Failure::from_error(error));
        self.notify_all();
    }
    // Wait until the transmit lane has delivered the output issued as `ticket`.
    async fn delivered(
        &self,
        transmitter: &IoProgress<'_>,
        ticket: u64,
        cancellation: &Cancellation,
    ) -> OperationResult<()> {
        self.until(transmitter, cancellation, |state| {
            (state.delivered >= ticket).then_some(Ok(()))
        })
        .await
    }

    // Wait for the transmit lane to perform a requested half-close.
    async fn shut_down(
        &self,
        transmitter: &IoProgress<'_>,
        cancellation: &Cancellation,
    ) -> OperationResult<()> {
        self.until(transmitter, cancellation, |state| match &state.shutdown {
            Shutdown::Done(result) => Some(result.clone().map_err(|failure| failure.error())),
            _ => None,
        })
        .await
    }

    // Drive output until `outcome` reports one, a lane fails or supervision ends.
    async fn until(
        &self,
        transmitter: &IoProgress<'_>,
        cancellation: &Cancellation,
        outcome: impl Fn(&State) -> Option<OperationResult<()>>,
    ) -> OperationResult<()> {
        loop {
            event_listener::listener!(self.writable => listener);
            cancellation.check()?;
            {
                let state = lock(&self.state);
                if let Some(error) = &state.failure {
                    return Err(error.error());
                }
                if let Some(result) = outcome(&state) {
                    return result;
                }
                if state.finished {
                    return Err(closed());
                }
            }
            let mut waiting = std::pin::pin!(wait(listener, cancellation));
            poll_fn(|cx| {
                if let Poll::Ready(Err(error)) = transmitter.poll(cx, true) {
                    return Poll::Ready(Err(error.into()));
                }
                waiting.as_mut().poll(cx)
            })
            .await?;
        }
    }
}

// Immediate reads report a cancelled lane as aborted: `Interrupted` would
// invite a retry, but the lane never resumes.
fn immediate_error(error: OperationError) -> io::Error {
    match error {
        OperationError::Cancelled(cancelled) => {
            io::Error::new(io::ErrorKind::ConnectionAborted, cancelled)
        }
        OperationError::Io(error) => error,
    }
}

fn closed() -> OperationError {
    io::Error::new(io::ErrorKind::BrokenPipe, "TLS direction is closed").into()
}

// Register for cancellation wakeups, reporting a requested cancellation. Lanes
// check the signal first, so there readiness means a concurrent request.
fn poll_cancelled<T>(
    cancelled: Pin<&mut impl Future<Output = ()>>,
    cx: &mut Context<'_>,
) -> Poll<OperationResult<T>> {
    if cancelled.poll(cx).is_ready() {
        Poll::Ready(Err(base_scheduler::Cancelled.into()))
    } else {
        Poll::Pending
    }
}

async fn wait(
    listener: impl Future<Output = ()> + Send,
    cancellation: &Cancellation,
) -> OperationResult<()> {
    let mut listener = std::pin::pin!(listener);
    let mut cancelled = std::pin::pin!(cancellation.cancelled());
    std::future::poll_fn(|cx| {
        if let Poll::Ready(result) = poll_cancelled(cancelled.as_mut(), cx) {
            return Poll::Ready(result);
        }
        listener.as_mut().poll(cx).map(Ok)
    })
    .await
}

/// Plaintext input which drives its retained TLS receive future. No lock spans
/// an asynchronous wait; paused input does not prevent application output.
pub struct EncryptedSocketStreamReader<'scope> {
    shared: Arc<Shared>,
    receiver: Arc<IoProgress<'scope>>,
    closed: bool,
}
impl Shared {
    fn read(&self, buffer: &mut [u8]) -> Option<OperationResult<usize>> {
        let mut state = lock(&self.state);
        if state.finished {
            return Some(Err(closed()));
        }
        if buffer.is_empty() {
            return Some(Ok(0));
        }
        match state.tls.reader().read(buffer) {
            Ok(count) => {
                state.plaintext = state.plaintext.saturating_sub(count);
                Some(Ok(count))
            }
            Err(error) => match failed_read(error) {
                None => state.failure.as_ref().map(|failure| Err(failure.error())),
                Some(error) => Some(Err(error.into())),
            },
        }
    }
}
impl ReadableStream for EncryptedSocketStreamReader<'_> {
    async fn read_into(
        &mut self,
        buffer: &mut [u8],
        cancellation: &Cancellation,
    ) -> OperationResult<usize> {
        let mut cancelled = std::pin::pin!(cancellation.cancelled());
        poll_fn(|cx| {
            cancellation.check()?;
            if self.closed {
                return Poll::Ready(Ok(0));
            }
            if let Some(result) = self.shared.read(buffer) {
                return Poll::Ready(result);
            }
            let progress = self.receiver.poll(cx, true);
            if let Some(result) = self.shared.read(buffer) {
                return Poll::Ready(result);
            }
            if let Poll::Ready(Err(error)) = progress {
                return Poll::Ready(Err(error.into()));
            }
            poll_cancelled(cancelled.as_mut(), cx)
        })
        .await
    }
    fn try_read_into(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.closed {
            return Ok(0);
        }
        if let Some(result) = self.shared.read(buffer) {
            return result.map_err(immediate_error);
        }
        lock(&self.shared.state).immediate += 1;
        let progress = self.receiver.poll_now();
        if let Some(result) = self.shared.read(buffer) {
            return result.map_err(immediate_error);
        }
        if let Poll::Ready(Err(error)) = progress {
            return Err(error);
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
    async fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        Ok(())
    }
}

/// Ordered plaintext output. Writes accept a bounded prefix into TLS; flush
/// waits for its ciphertext to reach the socket. No transport lock spans await.
pub struct EncryptedSocketStreamWriter<'scope> {
    shared: Arc<Shared>,
    transmitter: Arc<IoProgress<'scope>>,
    closed: bool,
}
impl WritableStream for EncryptedSocketStreamWriter<'_> {
    async fn write(
        &mut self,
        buffer: &[u8],
        cancellation: &Cancellation,
    ) -> OperationResult<usize> {
        // A short count is allowed, and Windows takes a slice of at most
        // `u32::MAX` bytes.
        let buffer = &buffer[..buffer.len().min(u32::MAX as usize)];
        self.write_vectored(&[io::IoSlice::new(buffer)], cancellation)
            .await
    }
    /// The slices' bytes are encrypted into records as one write would be,
    /// copying them, and collecting the slices, as it does.
    async fn write_vectored(
        &mut self,
        buffers: &[io::IoSlice<'_>],
        cancellation: &Cancellation,
    ) -> OperationResult<usize> {
        let empty = buffers.iter().all(|buffer| buffer.is_empty());
        loop {
            event_listener::listener!(self.shared.writable => listener);
            cancellation.check()?;
            if self.closed {
                return Err(closed());
            }
            let result = {
                let mut state = lock(&self.shared.state);
                if let Some(error) = &state.failure {
                    return Err(error.error());
                }
                if state.finished || state.output_closed {
                    return Err(closed());
                }
                // A full rustls buffer accepts zero bytes. Rustls reports only
                // the connection's fatal error, never `WouldBlock`, from writes.
                match state.tls.writer().write_vectored(buffers) {
                    Ok(0) if !empty => None,
                    Ok(count) => {
                        if count != 0 {
                            state.issued += 1;
                        }
                        Some(Ok(count))
                    }
                    Err(error) => Some(Err(error.into())),
                }
            };
            if let Some(result) = result {
                poll_fn(|cx| {
                    let _ = self.transmitter.poll(cx, true);
                    Poll::Ready(())
                })
                .await;
                return result;
            }
            let mut waiting = std::pin::pin!(wait(listener, cancellation));
            poll_fn(|cx| {
                if let Poll::Ready(Err(error)) = self.transmitter.poll(cx, true) {
                    return Poll::Ready(Err(error.into()));
                }
                waiting.as_mut().poll(cx)
            })
            .await?;
        }
    }
    async fn flush(&mut self, cancellation: &Cancellation) -> OperationResult<()> {
        if self.closed {
            return Err(closed());
        }
        // Delivery checks cancellation, failure and completed output in that
        // order before waiting, so an already delivered flush needs no wait.
        let ticket = lock(&self.shared.state).issued;
        self.shared
            .delivered(&self.transmitter, ticket, cancellation)
            .await
    }
    /// Over TLS, close the plaintext output, send `close_notify`, then shut
    /// down the socket's write direction once it is delivered. A call that is
    /// already cancelled changes nothing. Once `close_notify` is queued,
    /// cancelling or dropping the call stops only the wait: output stays
    /// closed, the half-close continues in the background while the
    /// application runs, and a later call reports its outcome. A failed
    /// half-close is reported only to `finish`, not by
    /// [`with_duplex`](Connection::with_duplex), and input keeps working.
    ///
    /// This is the only wait for this `close_notify`: teardown does not wait
    /// for it again. If the application returns with the half-close unfinished,
    /// as when it abandoned this wait at a timeout, teardown discards the
    /// ciphertext the socket has not accepted, which can include the end of
    /// earlier output as well as `close_notify`, and closes. The peer then
    /// receives a prefix of the output, without `close_notify`. Await `finish`
    /// to completion before returning to have the output and `close_notify`
    /// delivered.
    async fn finish(&mut self, cancellation: &Cancellation) -> OperationResult<()> {
        cancellation.check()?;
        if self.closed {
            return Err(closed());
        }
        {
            let mut state = lock(&self.shared.state);
            if let Some(error) = &state.failure {
                return Err(error.error());
            }
            if state.finished {
                return Err(closed());
            }
            if matches!(state.shutdown, Shutdown::None) {
                // Close the plaintext output and queue close_notify behind it;
                // the transmit lane shuts the socket down once it is delivered.
                // Teardown sends close_notify only when this has not, and
                // waits only for one it sends.
                state.output_closed = true;
                state.tls.send_close_notify();
                state.issued += 1;
                state.shutdown = Shutdown::Requested(state.issued);
            }
        }
        self.shared.transmit.wake();
        self.shared.shut_down(&self.transmitter, cancellation).await
    }
    async fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        Ok(())
    }
}

impl<C: Send + 'static> Connection<C> {
    /// Run an application with independent plaintext directions. Reads and
    /// writes drive retained I/O futures directly; this future supervises
    /// control output and joins persistent scheduler lanes. No task is spawned.
    ///
    /// On successful application completion, send `close_notify` and wait for
    /// it, and the output before it, to be delivered, bounded only by
    /// `cancellation`. If the writer has already queued `close_notify` with
    /// [`finish`](WritableStream::finish), teardown sends none and does not
    /// wait: a half-close the application left unfinished is abandoned, its
    /// unsent ciphertext discarded, and the result is still the application's.
    /// On failure or cancellation, abort pending I/O. Every path joins lane
    /// retirement and consumes the socket before returning; dropping this
    /// future is not a join.
    pub async fn with_duplex<'scope, S, F, Fut, T, E>(
        self,
        scheduler: &'scope S,
        cancellation: &Cancellation,
        application: F,
    ) -> Result<T, E>
    where
        S: SocketStreamReading<Socket = C> + SocketStreamWriting + SocketClose + ?Sized,
        F: FnOnce(EncryptedSocketStreamReader<'scope>, EncryptedSocketStreamWriter<'scope>) -> Fut
            + Send,
        Fut: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: From<OperationError> + From<io::Error> + Send,
    {
        let Self {
            socket,
            mut state,
            incoming,
            incoming_start,
            incoming_end,
            outgoing,
            outgoing_start,
            ..
        } = self;
        let result = async {
            let mut reader = scheduler.socket_stream_reader(&socket)?;
            let mut writer = match scheduler.socket_stream_writer(&socket) {
                Ok(writer) => writer,
                Err(error) => {
                    let _ = SocketStreamReader::close(&mut reader).await;
                    return Err(E::from(error));
                }
            };
            state.set_buffer_limit(Some(CAPACITY));
            let plaintext = state
                .reader()
                .fill_buf()
                .map(|bytes| bytes.len())
                .unwrap_or(0);
            let shared = Arc::new(Shared {
                state: Mutex::new(State {
                    tls: state,
                    plaintext,
                    issued: 0,
                    delivered: 0,
                    failure: None,
                    finished: false,
                    output_closed: false,
                    shutdown: Shutdown::None,
                    immediate: 0,
                }),
                writable: Event::new(),
                transmit: AtomicWaker::new(),
            });
            let stop = cancellation.child();
            let transmit_shared = shared.clone();
            let transmit_stop = stop.clone();
            let transmit_lifetime = cancellation.clone();
            let transmitter = Arc::new(IoProgress::new(async move {
                // Output only stops by failing, including cancellation.
                let Err(error) = transmit(
                    &transmit_shared,
                    &mut writer,
                    outgoing,
                    outgoing_start,
                    &transmit_stop,
                )
                .await;
                if !transmit_stop.is_cancelled() || transmit_lifetime.is_cancelled() {
                    transmit_shared.fail(error);
                    transmit_stop.cancel();
                }
                SocketStreamWriter::close(&mut writer).await
            }));
            let receive_shared = shared.clone();
            let receive_stop = stop.clone();
            let receive_lifetime = cancellation.clone();
            let receiver = Arc::new(IoProgress::new(async move {
                let result = receive(
                    &receive_shared,
                    &mut reader,
                    &incoming[incoming_start..incoming_end],
                    &receive_stop,
                )
                .await;
                if let Err(error) = result
                    && (!receive_stop.is_cancelled() || receive_lifetime.is_cancelled())
                {
                    receive_shared.fail(error);
                    receive_stop.cancel();
                }
                SocketStreamReader::close(&mut reader).await
            }));
            let input = EncryptedSocketStreamReader {
                shared: shared.clone(),
                receiver: receiver.clone(),
                closed: false,
            };
            let output = EncryptedSocketStreamWriter {
                shared: shared.clone(),
                transmitter: transmitter.clone(),
                closed: false,
            };
            let operation = async {
                let mut result = application(input, output).await;
                lock(&shared.state).output_closed = true;
                if result.is_ok() && !stop.is_cancelled() {
                    let ticket = {
                        let mut state = lock(&shared.state);
                        // A writer that finished its output owns the wait for
                        // its close_notify; one that abandoned it gave up.
                        if matches!(state.shutdown, Shutdown::None) {
                            state.tls.send_close_notify();
                            state.issued += 1;
                            Some(state.issued)
                        } else {
                            None
                        }
                    };
                    if let Some(ticket) = ticket
                        && let Err(error) = shared.delivered(&transmitter, ticket, &stop).await
                    {
                        // A lane failure cancels supervision; report its cause.
                        let failure = lock(&shared.state).failure.clone();
                        result = Err(E::from(failure.map_or(error, |failure| failure.error())));
                    }
                }
                stop.cancel();
                result
            };
            let receive = async {
                // Application reads own ordinary receive progress. Teardown
                // drives cancellation and joins the persistent socket lane.
                stop.cancelled().await;
                poll_fn(|cx| receiver.poll(cx, false)).await
            };
            let transmit = poll_fn(|cx| transmitter.poll(cx, false));
            let (result, (read_closed, write_closed)) =
                join(operation, join(receive, transmit)).await;
            lock(&shared.state).finished = true;
            shared.notify_all();
            result.and_then(|value| {
                read_closed?;
                write_closed?;
                Ok(value)
            })
        }
        .await;
        let closed = scheduler.socket_close(socket).await;
        result.and_then(|value| {
            closed?;
            Ok(value)
        })
    }
}

async fn receive<R: SocketStreamReader>(
    shared: &Shared,
    reader: &mut R,
    initial: &[u8],
    cancellation: &Cancellation,
) -> OperationResult<()> {
    let mut buffer = vec![0; CAPACITY.max(initial.len())];
    buffer[..initial.len()].copy_from_slice(initial);
    let (mut position, mut end) = (0, initial.len());
    let mut immediate = 0;
    // The lane's socket reads wait on its signal for every record, so they
    // share one registration with this task rather than each registering.
    let cancellation = &cancellation.watch();
    let mut cancelled = std::pin::pin!(cancellation.cancelled());
    loop {
        // Once plaintext is available, return it to the consumer before
        // reading the socket again. The reader polls us again after consuming
        // that plaintext; teardown polls us after cancellation.
        poll_fn(|cx| {
            cancellation.check()?;
            if lock(&shared.state).plaintext == 0 {
                return Poll::Ready(Ok(()));
            }
            poll_cancelled(cancelled.as_mut(), cx)
        })
        .await?;
        if position == end {
            // A pending borrowed read has consumed nothing, so an immediate
            // read may abandon it and read the socket into the same storage.
            let ready = {
                let mut read = std::pin::pin!(reader.read_into(&mut buffer, cancellation));
                poll_fn(|cx| match read.as_mut().poll(cx) {
                    Poll::Pending if lock(&shared.state).immediate != immediate => {
                        Poll::Ready(None)
                    }
                    progress => progress.map(Some),
                })
                .await
            };
            let count = match ready {
                Some(result) => result?,
                None => match reader.try_read_into(&mut buffer) {
                    Ok(count) => count,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        immediate = lock(&shared.state).immediate;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                },
            };
            if count == 0 {
                let mut state = lock(&shared.state);
                state.tls.read_tls(&mut io::empty())?;
                drop(state);
                return Ok(());
            }
            position = 0;
            end = count;
        }
        let peer_closed = {
            let mut state = lock(&shared.state);
            let count = state.tls.read_tls(&mut &buffer[position..end])?;
            position += count;
            let progress = state
                .tls
                .process_new_packets()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            state.plaintext = progress.plaintext_bytes_to_read();
            if state.tls.wants_write() {
                shared.transmit.wake();
            }
            progress.peer_has_closed()
        };
        if peer_closed {
            return Ok(());
        }
    }
}

// The transmit lane's next step, decided under one lock.
enum Next {
    Write,
    Flush(u64),
    ShutDown,
    Idle,
}

// Whether a requested half-close's close_notify has been delivered.
fn shutdown_due(state: &State) -> bool {
    matches!(state.shutdown, Shutdown::Requested(ticket) if state.delivered >= ticket)
}

// Whether a half-close's close_notify has been delivered, after which nothing
// more may be sent.
fn output_ended(state: &State) -> bool {
    match state.shutdown {
        Shutdown::None => false,
        Shutdown::Requested(ticket) => state.delivered >= ticket,
        Shutdown::Done(_) => true,
    }
}

async fn transmit<W: SocketStreamWriter>(
    shared: &Shared,
    writer: &mut W,
    mut buffer: Vec<u8>,
    mut position: usize,
    cancellation: &Cancellation,
) -> OperationResult<Infallible> {
    let mut end = buffer.len();
    let mut dirty = position != end;
    // Keep initialized storage between records. The valid ciphertext range is
    // tracked separately so small writes do not zero the full capacity again.
    buffer.resize(buffer.len().max(CAPACITY), 0);
    // The lane's socket writes wait on its signal for every record, so they
    // share one registration with this task rather than each registering.
    let cancellation = &cancellation.watch();
    let mut cancelled = std::pin::pin!(cancellation.cancelled());
    loop {
        cancellation.check()?;
        if position != end {
            let count = writer.write(&buffer[position..end], cancellation).await?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TLS output made no progress",
                )
                .into());
            }
            position += count;
            dirty = true;
            continue;
        }
        end = 0;
        position = 0;
        let next = {
            let mut state = lock(&shared.state);
            if state.tls.wants_write() {
                if output_ended(&state) {
                    // Nothing may follow a delivered close_notify, such as a
                    // TLS 1.2 alert answering a peer's renegotiation; it would
                    // also fail on the shut socket and end input with it.
                    state
                        .tls
                        .write_tls(&mut io::sink())
                        .expect("discarding TLS records cannot fail");
                } else {
                    // Rustls reports only destination errors; a memory cursor has none.
                    end = state
                        .tls
                        .write_tls(&mut io::Cursor::new(buffer.as_mut_slice()))
                        .expect("writing TLS records to memory cannot fail");
                }
            }
            if end != 0 {
                Next::Write
            } else if dirty || state.delivered < state.issued {
                Next::Flush(state.issued)
            } else if shutdown_due(&state) {
                Next::ShutDown
            } else {
                Next::Idle
            }
        };
        if let Next::Write = next {
            shared.writable.notify(usize::MAX);
            continue;
        }
        if let Next::Flush(ticket) = next {
            writer.flush(cancellation).await?;
            lock(&shared.state).delivered = ticket;
            dirty = false;
            shared.writable.notify(usize::MAX);
        } else if let Next::ShutDown = next {
            // A failed half-close is reported to the writer that requested it,
            // and leaves input working; the lane has nothing more to send. A
            // cancelled lane stops at the top of its loop.
            let result = writer.shutdown_write(cancellation).await;
            lock(&shared.state).shutdown = Shutdown::Done(result.map_err(Failure::from_error));
            shared.writable.notify(usize::MAX);
        } else {
            // Foreground output can poll this future while it is idle. Recheck
            // demand before waiting, so ordinary writes need no notification.
            poll_fn(|cx| {
                shared.transmit.register(cx.waker());
                cancellation.check()?;
                let state = lock(&shared.state);
                if state.tls.wants_write() || state.delivered < state.issued || shutdown_due(&state)
                {
                    return Poll::Ready(Ok(()));
                }
                drop(state);
                poll_cancelled(cancelled.as_mut(), cx)
            })
            .await?;
        }
    }
}
