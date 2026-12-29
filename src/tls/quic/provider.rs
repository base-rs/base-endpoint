// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::ghash::{self, Fast};
use super::{
    CryptoError, DirectionalKeys, HeaderKey, KeyChange, Keys, Level, PAYLOAD_SIZE_LIMIT, PacketKey,
    PacketKeys, QuicAccept, QuicConnect, QuicSession, SAMPLE_SIZE, SessionKeys, TAG_SIZE, Version,
};
use crate::tls::{Acceptor, Connector, TlsSession};
use ::rustls::{
    Side,
    pki_types::ServerName,
    quic::{self, Secrets},
};
use std::{fmt, io};

/// GHASH's key for QUIC version 1's Retry tags: AES-128, under RFC 9001 §5.8's Retry key `be0c690b9f66575a1d766b54e368c84e`, of the zero block.
static RETRY_HASH_1: ghash::Key = ghash::Key::new(0x72956a454ffaff5485a13a1244d01d47);

/// What a version 1 Retry tag adds to its hash: AES-128, under the same key, of the first counter block, RFC 9001 §5.8's Retry nonce `461599d35d632bf2239825bb` then the 32-bit counter 1.
const RETRY_MASK_1: u128 = 0x555e4b7493556eeaaf75d35bd7fba5d8;

/// GHASH's key for QUIC version 2's Retry tags: AES-128, under RFC 9369 §3.3.3's Retry key `8fb4b01b56ac48e260fbcbcead7ccc92`, of the zero block.
static RETRY_HASH_2: ghash::Key = ghash::Key::new(0x65f6bee10d700eda919c5c6978e47a5d);

/// What a version 2 Retry tag adds to its hash: AES-128, under the same key, of RFC 9369 §3.3.3's Retry nonce `d86969bc2d7c6d9990efb04a` then the 32-bit counter 1.
const RETRY_MASK_2: u128 = 0x4e901396e3a9359f4535b65e5ad6ae51;

/// The Retry Integrity Tag of `pseudo_packet` for `version`.
///
/// It is AES-128-GCM's tag of an empty plaintext under the version's fixed key and nonce, which is GHASH of the associated data plus the key's encryption of the first counter block. Since the key is public, so are both the hash key and that block, and the tag needs no AES, and no crypto library, whatever provider the configuration names: rustls's stable interface builds AES-128-GCM keys only from secrets it derives, never from a fixed key.
fn retry_tag(version: Version, pseudo_packet: &[u8]) -> [u8; TAG_SIZE] {
    retry_tag_with(version, pseudo_packet, Fast::detect())
}

/// The Retry Integrity Tag, with the CPU's carry-less multiply if `fast` proves it has one.
fn retry_tag_with(version: Version, pseudo_packet: &[u8], fast: Option<Fast>) -> [u8; TAG_SIZE] {
    let (key, mask) = match version {
        Version::V1 => (&RETRY_HASH_1, RETRY_MASK_1),
        Version::V2 => (&RETRY_HASH_2, RETRY_MASK_2),
    };
    // SECURITY: Every Retry of a version reuses one nonce under one key, which RFC 9001 §5.8 and RFC 9369 §3.3.3 fix and publish. That is safe because the tag conceals nothing: the plaintext is empty, and the tag only proves that its sender saw the client's Initial, whose destination identifier the pseudo-packet holds.
    (key.hash(pseudo_packet, fast) ^ mask).to_be_bytes()
}

/// The default provider's payload key.
pub struct QuicPacketKey(Box<dyn quic::PacketKey>);

/// The default provider's header key.
pub struct QuicHeaderKey(Box<dyn quic::HeaderProtectionKey>);

impl PacketKey for QuicPacketKey {
    #[inline]
    fn seal_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<(), CryptoError> {
        if payload.len() > PAYLOAD_SIZE_LIMIT {
            return Err(CryptoError);
        }
        let size = payload.len().checked_sub(TAG_SIZE).ok_or(CryptoError)?;
        let (plaintext, tag) = payload.split_at_mut(size);
        // QUIC's AEADs seal plaintexts of up to gigabytes (RFC 9001 §6.6, RFC 5116), so a conforming key never refuses one within the limit; a loud failure from a defective provider is better than silently dropping every packet sent.
        let sealed = self
            .0
            .encrypt_in_place(packet_number, header, plaintext)
            .expect("QUIC's AEADs seal any payload within the limit");
        tag.copy_from_slice(sealed.as_ref());
        Ok(())
    }

    #[inline]
    fn open_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        let size = self
            .0
            .decrypt_in_place(packet_number, header, payload)
            .map_err(|_| CryptoError)?
            .len();
        Ok(&mut payload[..size])
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

impl HeaderKey for QuicHeaderKey {
    #[inline]
    fn mask(&self, sample: &[u8; SAMPLE_SIZE]) -> [u8; 5] {
        // rustls applies the mask rather than returning it, so it is applied to a short header with a packet number of four zeros: rustls masks the first octet's five low bits and all four bytes.
        const FIRST: u8 = 0x03;
        let mut first = FIRST;
        let mut packet_number = [0; 4];
        self.0
            .encrypt_in_place(sample, &mut first, &mut packet_number)
            .expect("RFC 9001 §5.4 fixes a 16-byte sample for every header protection algorithm, and four packet number bytes is the most");
        let [a, b, c, d] = packet_number;
        [first ^ FIRST, a, b, c, d]
    }
}

impl fmt::Debug for QuicPacketKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("QuicPacketKey")
    }
}

impl fmt::Debug for QuicHeaderKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("QuicHeaderKey")
    }
}

fn directional(keys: quic::DirectionalKeys) -> DirectionalKeys<QuicPacketKey, QuicHeaderKey> {
    DirectionalKeys {
        packet: QuicPacketKey(keys.packet),
        header: QuicHeaderKey(keys.header),
    }
}

fn keys(keys: quic::Keys) -> Keys<QuicPacketKey, QuicHeaderKey> {
    Keys {
        local: directional(keys.local),
        remote: directional(keys.remote),
    }
}

fn version(version: Version) -> quic::Version {
    match version {
        Version::V1 => quic::Version::V1,
        Version::V2 => quic::Version::V2,
    }
}

fn unsupported(error: ::rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, error)
}

/// The default provider's QUIC handshake.
pub struct QuicConnection {
    connection: quic::Connection,
    /// The secrets of the next 1-RTT key phase, once the handshake reaches 1-RTT.
    next: Option<Secrets>,
}

impl QuicConnection {
    fn new(connection: quic::Connection) -> Self {
        Self {
            connection,
            next: None,
        }
    }
}

impl fmt::Debug for QuicConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuicConnection")
            .field("handshaking", &self.connection.is_handshaking())
            .finish_non_exhaustive()
    }
}

impl TlsSession for QuicConnection {
    fn negotiated_protocol(&self) -> Option<&[u8]> {
        self.connection.alpn_protocol()
    }

    fn peer_certificates(&self) -> impl ExactSizeIterator<Item = &[u8]> + Send {
        self.connection
            .peer_certificates()
            .unwrap_or_default()
            .iter()
            .map(|certificate| certificate.as_ref())
    }
}

impl QuicSession for QuicConnection {
    type PacketKey = QuicPacketKey;
    type HeaderKey = QuicHeaderKey;

    fn read_handshake(&mut self, level: Level, data: &[u8]) -> io::Result<()> {
        let space = match level {
            Level::Initial => quic::Space::Initial,
            Level::Handshake => quic::Space::Handshake,
            Level::OneRtt => quic::Space::ApplicationData,
        };
        self.connection
            .read_hs_in_space(data, space)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn write_handshake(
        &mut self,
        output: &mut Vec<u8>,
    ) -> Option<KeyChange<QuicPacketKey, QuicHeaderKey>> {
        match self.connection.write_hs(output)? {
            quic::KeyChange::Handshake { keys: handshake } => {
                Some(KeyChange::Handshake(keys(handshake)))
            }
            quic::KeyChange::OneRtt {
                keys: one_rtt,
                next,
            } => {
                self.next = Some(next);
                Some(KeyChange::OneRtt(keys(one_rtt)))
            }
        }
    }

    fn is_handshaking(&self) -> bool {
        self.connection.is_handshaking()
    }

    fn alert(&self) -> Option<u8> {
        self.connection.alert().map(u8::from)
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        self.connection.quic_transport_parameters()
    }

    fn next_packet_keys(&mut self) -> Option<PacketKeys<QuicPacketKey>> {
        let keys = self.next.as_mut()?.next_packet_keys();
        Some(PacketKeys {
            local: QuicPacketKey(keys.local),
            remote: QuicPacketKey(keys.remote),
        })
    }
}

impl QuicConnect for Connector {
    type Session = QuicConnection;

    fn initial_keys(
        &self,
        version: Version,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<QuicConnection>> {
        let suite = self.config.check_quic().map_err(unsupported)?;
        Ok(keys(suite.keys(
            connection_id,
            Side::Client,
            self::version(version),
        )))
    }

    fn connect(
        &self,
        server_name: &str,
        version: Version,
        transport_parameters: &[u8],
    ) -> io::Result<QuicConnection> {
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let connection = quic::ClientConnection::new(
            self.config.clone(),
            self::version(version),
            name,
            transport_parameters.to_vec(),
        )
        .map_err(unsupported)?;
        Ok(QuicConnection::new(connection.into()))
    }

    fn retry_integrity_tag(
        &self,
        version: Version,
        pseudo_packet: &[u8],
    ) -> io::Result<[u8; TAG_SIZE]> {
        self.config.check_quic().map_err(unsupported)?;
        Ok(retry_tag(version, pseudo_packet))
    }
}

impl QuicAccept for Acceptor {
    type Session = QuicConnection;

    fn initial_keys(
        &self,
        version: Version,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<QuicConnection>> {
        let suite = self.config.quic_initial_suite().map_err(unsupported)?;
        Ok(keys(suite.keys(
            connection_id,
            Side::Server,
            self::version(version),
        )))
    }

    fn accept(&self, version: Version, transport_parameters: &[u8]) -> io::Result<QuicConnection> {
        let connection = quic::ServerConnection::new(
            self.config.clone(),
            self::version(version),
            transport_parameters.to_vec(),
        )
        .map_err(unsupported)?;
        Ok(QuicConnection::new(connection.into()))
    }

    fn retry_integrity_tag(
        &self,
        version: Version,
        pseudo_packet: &[u8],
    ) -> io::Result<[u8; TAG_SIZE]> {
        self.config.quic_initial_suite().map_err(unsupported)?;
        Ok(retry_tag(version, pseudo_packet))
    }
}

#[cfg(test)]
mod retry_tests;
#[cfg(all(test, any(feature = "aws-lc-rs", feature = "ring")))]
mod tests;
