// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

/// How a peer's certificate is verified.
///
/// A TLS server always presents a certificate, so for a client `Peer` and `Required` mean the same: the server's chain must lead to a trusted root and identify the requested server name.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Verification {
    /// Do not verify the peer's certificate. A client accepts any server for any name, so anyone on the network path can read and change its traffic: use this only for testing. Handshake signatures are still checked. A server does not request client certificates.
    None,
    /// Verify a certificate if the peer presents one. A server requests a client certificate, verifies it against the trust store if one is sent, and accepts clients that send none.
    Peer,
    /// Require a certificate and verify it. A server refuses clients without a certificate trusted by the trust store.
    Required,
}
