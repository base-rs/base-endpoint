// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Default)]
struct Counter(AtomicUsize);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn socket_wake_reaches_both_pollers_and_completion_releases_their_wakers() {
    let ready = Arc::new(AtomicBool::new(false));
    let socket_waker = Arc::new(Mutex::new(None));
    let polls = Arc::new(AtomicUsize::new(0));
    let transmitter = {
        let ready = ready.clone();
        let socket_waker = socket_waker.clone();
        let polls = polls.clone();
        IoProgress::new(poll_fn(move |cx| {
            polls.fetch_add(1, Ordering::SeqCst);
            if ready.load(Ordering::SeqCst) {
                Poll::Ready(Ok(()))
            } else {
                *lock(&socket_waker) = Some(cx.waker().clone());
                Poll::Pending
            }
        }))
    };
    let foreground = Arc::new(Counter::default());
    let background = Arc::new(Counter::default());
    let foreground_waker = Waker::from(foreground.clone());
    let background_waker = Waker::from(background.clone());
    let mut foreground_cx = Context::from_waker(&foreground_waker);
    let mut background_cx = Context::from_waker(&background_waker);
    assert!(transmitter.poll(&mut foreground_cx, true).is_pending());
    assert!(transmitter.poll(&mut background_cx, false).is_pending());
    lock(&socket_waker).take().unwrap().wake();
    assert_eq!(foreground.0.load(Ordering::SeqCst), 1);
    assert_eq!(background.0.load(Ordering::SeqCst), 1);

    ready.store(true, Ordering::SeqCst);
    assert!(matches!(
        transmitter.poll(&mut foreground_cx, true),
        Poll::Ready(Ok(()))
    ));
    let completed_polls = polls.load(Ordering::SeqCst);
    assert!(matches!(
        transmitter.poll(&mut background_cx, false),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(polls.load(Ordering::SeqCst), completed_polls);
    assert_eq!(Arc::strong_count(&foreground), 2);
    assert_eq!(Arc::strong_count(&background), 2);
}

// Records every byte written to the socket.
#[derive(Default)]
struct Recording(Vec<u8>);

impl SocketStreamWriter for Recording {
    type Buffer = Vec<u8>;
    async fn write(&mut self, buffer: &[u8], _: &Cancellation) -> OperationResult<usize> {
        self.0.extend_from_slice(buffer);
        Ok(buffer.len())
    }
    async fn flush(&mut self, _: &Cancellation) -> OperationResult<()> {
        Ok(())
    }
    async fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
    async fn write_vectored(
        &mut self,
        _: &[io::IoSlice<'_>],
        _: &Cancellation,
    ) -> OperationResult<usize> {
        unreachable!("the lane writes borrowed records")
    }
    async fn write_vectored_with_flags(
        &mut self,
        _: &[io::IoSlice<'_>],
        _: base_scheduler::SocketSendFlags,
        _: &Cancellation,
    ) -> OperationResult<usize> {
        unreachable!("the lane writes borrowed records")
    }
    async fn write_owned_vectored<B: base_scheduler::IoBufSequence>(
        &mut self,
        _: B,
        _: base_scheduler::SocketSendFlags,
        _: &Cancellation,
    ) -> (OperationResult<usize>, B) {
        unreachable!("the lane writes borrowed records")
    }
    async fn submit(
        &mut self,
        _: Vec<u8>,
        _: &Cancellation,
    ) -> Result<(), (OperationError, Vec<u8>)> {
        unreachable!("the lane writes borrowed records")
    }
}

#[test]
fn output_rustls_queues_after_a_half_close_is_discarded() {
    let config = ::rustls::ClientConfig::builder()
        .with_root_certificates(::rustls::RootCertStore::empty())
        .with_no_client_auth();
    // A fresh client wants to write its hello, standing in for any record
    // rustls queues after close_notify, such as an alert answering a peer.
    let tls: ::rustls::Connection = ::rustls::ClientConnection::new(
        Arc::new(config),
        ::rustls::pki_types::ServerName::try_from("localhost").unwrap(),
    )
    .unwrap()
    .into();
    assert!(tls.wants_write());
    let shared = Shared {
        state: Mutex::new(State {
            tls,
            plaintext: 0,
            issued: 0,
            delivered: 0,
            failure: None,
            finished: false,
            output_closed: true,
            shutdown: Shutdown::Done(Ok(())),
            immediate: 0,
        }),
        writable: Event::new(),
        transmit: AtomicWaker::new(),
    };
    let mut writer = Recording::default();
    let cancellation = Cancellation::new();
    {
        let lane = std::pin::pin!(transmit(&shared, &mut writer, Vec::new(), 0, &cancellation));
        // The lane discards the record and waits for more work.
        assert!(futures_lite::future::block_on(futures_lite::future::poll_once(lane)).is_none());
    }
    assert!(writer.0.is_empty());
    assert!(!lock(&shared.state).tls.wants_write());
}
