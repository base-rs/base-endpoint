// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! TLS for QUIC ([RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)): a handshake that carries its messages in QUIC's CRYPTO frames rather than in TLS records, and the packet and header protection keys it yields.
//!
//! A QUIC transport drives a [`QuicSession`] from a [`QuicConnect`] or [`QuicAccept`] provider: it passes received handshake data to [`read_handshake`](QuicSession::read_handshake), then, each time, sends what [`write_handshake`](QuicSession::write_handshake) produces ([RFC 9001 §4.1.3](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1.3)), and moves to the next encryption level on each [`KeyChange`]. Initial keys come from the provider, before any session exists, since a server must read a client's first packet to decide whether to accept it; so do the integrity tags of Retry packets, which a server writes before any session exists and a client verifies.
//!
//! The keys are the provider's own types, [`QuicSession::PacketKey`] and [`QuicSession::HeaderKey`], so a transport generic over the provider calls them directly, without dynamic dispatch of its own. They seal and open in place, where the packet is assembled or was received; [`PacketKey::seal`] also seals from a separate source, which a provider that can encrypt while copying may implement without the copy that its default makes.
//!
//! This module depends on no TLS implementation. With the `tls` feature, the default `Connector` and `Acceptor` implement [`QuicConnect`] and [`QuicAccept`], from the same [`Configuration`](super::Configuration) and ALPN protocols as their stream connections.

use super::TlsSession;
use std::{fmt, io};

#[cfg(feature = "tls")]
mod ghash;
#[cfg(feature = "tls")]
mod provider;

#[cfg(feature = "tls")]
#[cfg_attr(docsrs, doc(cfg(feature = "tls")))]
pub use provider::{QuicConnection, QuicHeaderKey, QuicPacketKey};

/// The size of an AEAD authentication tag, in bytes: 16 for every AEAD that QUIC uses ([RFC 9001 §5.3](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.3)).
pub const TAG_SIZE: usize = 16;

/// The largest payload, with its tag, that a [`PacketKey`] seals, in bytes: the largest UDP length, more than any datagram carries, so that no AEAD's own limit is reached.
pub const PAYLOAD_SIZE_LIMIT: usize = 65_535;

/// The size of the ciphertext sample that header protection takes, in bytes ([RFC 9001 §5.4.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.2)).
pub const SAMPLE_SIZE: usize = 16;

/// The QUIC versions whose key derivation a provider knows: their Initial salts, labels and Retry keys differ.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum Version {
    /// QUIC version 1 ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)).
    V1,
    /// QUIC version 2 ([RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html)).
    V2,
}

/// An encryption level that carries handshake data in CRYPTO frames ([RFC 9001 §4.1.3](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1.3)); 0-RTT carries none.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Level {
    /// Initial packets.
    Initial,
    /// Handshake packets.
    Handshake,
    /// 1-RTT packets, which carry handshake messages after the handshake, such as session tickets.
    OneRtt,
}

/// Protects the payload of packets in one direction, with an AEAD keyed for one encryption level ([RFC 9001 §5.3](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.3)).
pub trait PacketKey: Send + Sync {
    /// Encrypts `payload` in place, whose last [`TAG_SIZE`] bytes receive the tag, with the nonce of `packet_number` and `header`, the packet's header up to and including its packet number, as associated data.
    ///
    /// # Errors
    ///
    /// [`CryptoError`] if `payload` is shorter than the tag or longer than [`PAYLOAD_SIZE_LIMIT`].
    fn seal_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// Encrypts `plaintext` into `payload`, which is [`TAG_SIZE`] bytes longer, as [`seal_in_place`](Self::seal_in_place) does after copying it there; a provider that encrypts while it copies overrides this.
    ///
    /// # Errors
    ///
    /// [`CryptoError`] if `payload` is not [`TAG_SIZE`] bytes longer than `plaintext`, or as for `seal_in_place`.
    fn seal(
        &self,
        packet_number: u64,
        header: &[u8],
        plaintext: &[u8],
        payload: &mut [u8],
    ) -> Result<(), CryptoError> {
        if payload.len() != plaintext.len() + TAG_SIZE {
            return Err(CryptoError);
        }
        payload[..plaintext.len()].copy_from_slice(plaintext);
        self.seal_in_place(packet_number, header, payload)
    }

    /// Decrypts and authenticates `payload` in place, returning the plaintext, the payload without its tag.
    ///
    /// # Errors
    ///
    /// [`CryptoError`] if the packet does not authenticate, which a receiver drops it for, or is shorter than its tag. The contents of `payload` are then unspecified.
    fn open_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError>;

    /// The count of packets this key may seal before the connection must update it or close ([RFC 9001 §6.6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6.6)).
    fn confidentiality_limit(&self) -> u64;

    /// The count of packets that may fail to open under this key before the connection must close ([RFC 9001 §6.6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6.6)).
    fn integrity_limit(&self) -> u64;
}

/// Protects packet headers in one direction ([RFC 9001 §5.4](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4)).
pub trait HeaderKey: Send + Sync {
    /// The mask for a packet whose ciphertext sample is `sample`: five bytes, the first for the first octet and the other four for the packet number's bytes, of which a packet uses as many as it has. Of the first byte, only the five low bits, those a short header masks, are given, and a long header masks only the four lowest; the first byte's three high bits are zero. Applying the mask protects a header, and applying it again removes the protection.
    fn mask(&self, sample: &[u8; SAMPLE_SIZE]) -> [u8; 5];
}

/// The keys for one direction at one encryption level.
#[derive(Clone, Debug)]
pub struct DirectionalKeys<P, H> {
    /// The payload key.
    pub packet: P,
    /// The header key.
    pub header: H,
}

/// The keys for both directions at one encryption level.
#[derive(Clone, Debug)]
pub struct Keys<P, H> {
    /// The keys that protect what this endpoint sends.
    pub local: DirectionalKeys<P, H>,
    /// The keys that remove the protection from what the peer sends.
    pub remote: DirectionalKeys<P, H>,
}

/// The payload keys of the next 1-RTT key phase ([RFC 9001 §6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6)), whose header keys stay the same.
#[derive(Clone, Debug)]
pub struct PacketKeys<P> {
    /// The key that protects what this endpoint sends.
    pub local: P,
    /// The key that removes the protection from what the peer sends.
    pub remote: P,
}

/// The encryption level that a handshake moved to, with its keys. Handshake data written before the change belongs to the level before it.
#[derive(Clone, Debug)]
pub enum KeyChange<P, H> {
    /// Handshake keys: data written after this goes in Handshake packets.
    Handshake(Keys<P, H>),
    /// 1-RTT keys: data written after this goes in 1-RTT packets.
    OneRtt(Keys<P, H>),
}

/// The keys a session's handshake yields.
pub type SessionKeys<S> = Keys<<S as QuicSession>::PacketKey, <S as QuicSession>::HeaderKey>;

/// A QUIC handshake in progress or complete, and its keys after the Initial level. The [`TlsSession`] metadata is available once the handshake completes.
pub trait QuicSession: TlsSession {
    /// The payload key type.
    type PacketKey: PacketKey;
    /// The header key type.
    type HeaderKey: HeaderKey;

    /// Takes handshake data the peer sent in CRYPTO frames at `level`, contiguous and in order within that level.
    ///
    /// # Errors
    ///
    /// `InvalidData` if the handshake fails, including when a handshake message spans a change of level; [`alert`](Self::alert) then gives the TLS alert to close the connection with, as a `CRYPTO_ERROR`. The source's type is unspecified.
    fn read_handshake(&mut self, level: Level, data: &[u8]) -> io::Result<()>;

    /// Appends to `output` handshake data to send in CRYPTO frames at the level the session writes, and returns the change of level that follows it, if any. Each call appends data of one level. Call it after starting the session and after each [`read_handshake`](Self::read_handshake), until it returns `None`: data written before a change of level belongs to the level before it.
    fn write_handshake(
        &mut self,
        output: &mut Vec<u8>,
    ) -> Option<KeyChange<Self::PacketKey, Self::HeaderKey>>;

    /// Whether the handshake has yet to complete.
    fn is_handshaking(&self) -> bool;

    /// The TLS alert that a failed handshake sends to the peer, as the low byte of a `CRYPTO_ERROR` code. Without one, the transport closes with a transport error of its own, such as `PROTOCOL_VIOLATION`.
    fn alert(&self) -> Option<u8>;

    /// The transport parameters the peer sent, once its handshake message carrying them has been read.
    fn peer_transport_parameters(&self) -> Option<&[u8]>;

    /// The payload keys of the next 1-RTT key phase, after the handshake has reached 1-RTT, or `None` before; each call moves one phase further.
    fn next_packet_keys(&mut self) -> Option<PacketKeys<Self::PacketKey>>;
}

/// A QUIC client's TLS provider.
pub trait QuicConnect: Send + Sync {
    /// The session type.
    type Session: QuicSession;

    /// The Initial keys of a connection whose client chose `connection_id` as its first destination identifier, for the client's side ([RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2)).
    ///
    /// # Errors
    ///
    /// `Unsupported` if the provider cannot run QUIC: it does not offer TLS 1.3, or has no TLS 1.3 AES-128-GCM-SHA256 suite, which Initial packets use. The source's type is unspecified.
    fn initial_keys(
        &self,
        version: Version,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<Self::Session>>;

    /// Starts a handshake with the server named `server_name`, sending `transport_parameters`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `server_name` is neither a DNS name nor an IP address, and `Unsupported` if the provider cannot run QUIC, as for [`initial_keys`](Self::initial_keys). The source's type is unspecified.
    fn connect(
        &self,
        server_name: &str,
        version: Version,
        transport_parameters: &[u8],
    ) -> io::Result<Self::Session>;

    /// The Retry Integrity Tag of a Retry packet of `version` ([RFC 9001 §5.8](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8), [RFC 9369 §3.3.3](https://www.rfc-editor.org/rfc/rfc9369.html#section-3.3.3)), which a client computes to verify a Retry it received.
    ///
    /// `pseudo_packet` is the Retry Pseudo-Packet: one byte giving the size of the original destination connection ID, the destination identifier of the client's Initial that the Retry answers; that identifier; then the Retry packet without its tag. The tag is AES-128-GCM's, under the version's fixed key and nonce, of an empty plaintext with `pseudo_packet` as associated data. A client accepts the Retry only if the tag equals the packet's last [`TAG_SIZE`] bytes, and compares them in constant time, so that the comparison's duration tells nothing to an attacker who forges Retry packets without seeing the client's Initial.
    ///
    /// # Errors
    ///
    /// `Unsupported` if the provider cannot run QUIC, as for [`initial_keys`](Self::initial_keys), or computes no Retry tags, as the default does, so that providers written before this method keep compiling. The source's type is unspecified.
    fn retry_integrity_tag(
        &self,
        version: Version,
        pseudo_packet: &[u8],
    ) -> io::Result<[u8; TAG_SIZE]> {
        let _ = (version, pseudo_packet);
        Err(no_retry_tags())
    }
}

/// The error of the default [`retry_integrity_tag`](QuicConnect::retry_integrity_tag) methods.
fn no_retry_tags() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the QUIC provider computes no Retry integrity tags",
    )
}

/// A QUIC server's TLS provider.
pub trait QuicAccept: Send + Sync {
    /// The session type.
    type Session: QuicSession;

    /// The Initial keys of a connection whose client chose `connection_id` as its first destination identifier, for the server's side ([RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2)).
    ///
    /// # Errors
    ///
    /// `Unsupported` if the provider cannot run QUIC: it does not offer TLS 1.3, has no TLS 1.3 AES-128-GCM-SHA256 suite, which Initial packets use, or accepts a bounded amount of early data, which QUIC cannot express, since it accepts none or any. The source's type is unspecified.
    fn initial_keys(
        &self,
        version: Version,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<Self::Session>>;

    /// Starts a handshake with a client, sending `transport_parameters`.
    ///
    /// # Errors
    ///
    /// `Unsupported` if the provider cannot run QUIC, as for [`initial_keys`](Self::initial_keys). The source's type is unspecified.
    fn accept(&self, version: Version, transport_parameters: &[u8]) -> io::Result<Self::Session>;

    /// The Retry Integrity Tag of a Retry packet of `version`, which a server appends to each Retry it sends, computed from `pseudo_packet` as for [`QuicConnect::retry_integrity_tag`]. A server that leaves 21 bytes before the Retry packet it assembles, room for the size and the largest identifier, 20 bytes, can write them there and pass the pseudo-packet without copying.
    ///
    /// # Errors
    ///
    /// `Unsupported` if the provider cannot run QUIC, as for [`initial_keys`](Self::initial_keys), or computes no Retry tags, as the default does, so that providers written before this method keep compiling. The source's type is unspecified.
    fn retry_integrity_tag(
        &self,
        version: Version,
        pseudo_packet: &[u8],
    ) -> io::Result<[u8; TAG_SIZE]> {
        let _ = (version, pseudo_packet);
        Err(no_retry_tags())
    }
}

/// A packet that could not be sealed or opened. It carries nothing, so that dropping an unauthentic packet costs no more than the AEAD.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct CryptoError;

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("packet protection failed")
    }
}

impl std::error::Error for CryptoError {}
