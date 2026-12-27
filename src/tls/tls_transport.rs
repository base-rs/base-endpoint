// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

/// The transport a TLS connection runs over, for inspecting its addresses or options. Application data must pass through the TLS connection, not the transport.
///
/// This has no scheduler parameter, so calling [`transport`](Self::transport) on a concrete connection is never ambiguous. It is a supertrait of [`TlsDuplex`](super::TlsDuplex), so generic code can fix the transport type in the same bound, as in `C: TlsDuplex<S, Transport = S::Socket>`.
pub trait TlsTransport {
    /// The owned transport, such as a scheduler socket.
    type Transport;

    /// Borrow the transport.
    fn transport(&self) -> &Self::Transport;
}
