// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use std::io;

/// A TLS provider whose ALPN protocols can be replaced: those a client offers, or those a server selects from, in preference order. Set them once, before making connections, as HTTP does for the protocol versions it supports.
pub trait TlsAlpn: Sized {
    /// A copy of this provider that offers or selects `protocols`, replacing any it had. An empty list disables ALPN.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for an identifier that ALPN cannot carry: an empty one, one longer than 255 bytes, or a list too long for the provider to send. The default `Connector` and `Acceptor` accept lists of up to 8192 bytes, counting a length byte before each identifier.
    fn with_alpn_protocols(&self, protocols: &[&[u8]]) -> io::Result<Self>;
}
