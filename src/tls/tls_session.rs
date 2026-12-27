// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

/// Metadata available after a successful TLS handshake. Stream providers can also implement [`TlsStream`](super::TlsStream) for provider-neutral application I/O and orderly shutdown. Retire those operations and send any required TLS close notification before closing the underlying transport.
pub trait TlsSession: Send {
    /// The protocol selected by ALPN, or `None` if no protocol was negotiated. Protocol identifiers are opaque bytes; callers must decide whether the selected protocol is acceptable.
    fn negotiated_protocol(&self) -> Option<&[u8]>;

    /// The peer's certificate chain in DER, leaf first; empty if the peer presented none. A client always has its server's chain. A server has a client's chain only when it asked for one and the client sent it.
    fn peer_certificates(&self) -> impl ExactSizeIterator<Item = &[u8]> + Send;
}
