// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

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
}

#[cfg(test)]
mod tests;
