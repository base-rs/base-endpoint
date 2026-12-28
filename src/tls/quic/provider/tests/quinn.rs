// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Handshakes between the default provider and quinn's TLS sessions, whose keys protect packets that the other side opens.

use super::{
    CONNECTION_ID, Endpoint, LONG_HEADER, LONG_NUMBER_OFFSET, NUMBER_OFFSET, Party, Peer,
    QuicConnection, SHORT_HEADER, SHORT_NUMBER_OFFSET, exchange, hex, protect, unprotect,
};
use crate::tls::{
    TlsAlpn, TlsSession,
    quic::{
        Level, PacketKey, QuicAccept, QuicConnect, QuicSession, SessionKeys, TAG_SIZE, Version,
    },
};
use ::quinn_proto::{
    ConnectionId, Side,
    crypto::{
        self, ClientConfig as _, Keys, ServerConfig as _,
        rustls::{QuicClientConfig, QuicServerConfig},
    },
    transport_parameters::TransportParameters,
};
use ::rustls::{
    RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    version::TLS13,
};
use bytes::BytesMut;
use std::{io, sync::Arc};

/// QUIC version 1, as quinn numbers it.
const VERSION_1: u32 = 1;

/// `initial_max_data` of 100 (RFC 9000 §18.2), which quinn can decode.
const CLIENT_PARAMETERS: [u8; 4] = [0x04, 0x02, 0x40, 0x64];

/// A quinn session, with the keys it has moved to.
struct Quinn {
    session: Box<dyn crypto::Session>,
    level: Level,
    handshake: Option<Keys>,
    one_rtt: Option<Keys>,
}

impl Quinn {
    fn new(session: Box<dyn crypto::Session>) -> Self {
        Self {
            session,
            level: Level::Initial,
            handshake: None,
            one_rtt: None,
        }
    }
}

impl Peer for Quinn {
    fn write(&mut self) -> Vec<(Level, Vec<u8>)> {
        let mut flights = Vec::new();
        loop {
            let mut data = Vec::new();
            let keys = self.session.write_handshake(&mut data);
            let wrote = !data.is_empty();
            if wrote {
                flights.push((self.level, data));
            }
            match keys {
                Some(keys) if self.level == Level::Initial => {
                    self.level = Level::Handshake;
                    self.handshake = Some(keys);
                }
                Some(keys) => {
                    self.level = Level::OneRtt;
                    self.one_rtt = Some(keys);
                }
                None if wrote => {}
                None => return flights,
            }
        }
    }

    /// quinn's session tracks the level itself.
    fn read(&mut self, _: Level, data: &[u8]) -> io::Result<()> {
        self.session
            .read_handshake(data)
            .map(|_| ())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))
    }
}

/// The party's certificate and key, in DER.
fn certificate(party: &Party) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let certificate = CertificateDer::from_pem_slice(party.certificate.as_bytes()).unwrap();
    let key = PrivatePkcs8KeyDer::from_pem_slice(party.key.as_bytes()).unwrap();
    (certificate, key.into())
}

fn provider() -> Arc<::rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

fn quinn_server(party: &Party) -> Arc<QuicServerConfig> {
    let (certificate, key) = certificate(party);
    let mut config = ::rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    config.alpn_protocols = vec![b"h3".to_vec()];
    Arc::new(QuicServerConfig::try_from(config).unwrap())
}

fn quinn_client(party: &Party) -> Arc<QuicClientConfig> {
    let (certificate, _) = certificate(party);
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut config = ::rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    Arc::new(QuicClientConfig::try_from(config).unwrap())
}

fn empty_parameters(side: Side) -> TransportParameters {
    TransportParameters::read(side, &mut &b""[..]).unwrap()
}

/// Whether a packet this provider protects with `ours`, quinn opens with `theirs`.
fn quinn_opens(
    ours: &SessionKeys<QuicConnection>,
    theirs: &Keys,
    (header, number_offset): (&str, usize),
    packet_number: u64,
) {
    let header = hex(header);
    let frames = vec![0x01; 64];
    let mut packet = protect(ours, packet_number, &header, &frames);
    theirs.header.remote.decrypt(number_offset, &mut packet);
    let mut payload = BytesMut::from(&packet[header.len()..]);
    theirs
        .packet
        .remote
        .decrypt(packet_number, &packet[..header.len()], &mut payload)
        .unwrap();
    assert_eq!(&packet[..header.len()], &header[..]);
    assert_eq!(&payload[..], &frames[..]);
}

/// Whether a packet quinn protects with `theirs`, this provider opens with `ours`.
fn quinn_protects(
    theirs: &Keys,
    ours: &SessionKeys<QuicConnection>,
    (header, number_offset): (&str, usize),
    packet_number: u64,
) {
    let header = hex(header);
    let frames = vec![0x02; 64];
    let mut packet = [&header[..], &frames, &[0; TAG_SIZE]].concat();
    theirs
        .packet
        .local
        .encrypt(packet_number, &mut packet, header.len());
    theirs.header.local.encrypt(number_offset, &mut packet);
    assert_eq!(
        unprotect(ours, packet_number, number_offset, packet).unwrap(),
        (header, frames)
    );
}

/// Whether packets with `header` interoperate in both directions, over enough packet numbers that the masks vary.
fn interoperate(ours: &SessionKeys<QuicConnection>, theirs: &Keys, header: (&str, usize)) {
    for packet_number in 1..=16 {
        quinn_opens(ours, theirs, header, packet_number);
        quinn_protects(theirs, ours, header, packet_number);
    }
}

/// An Initial packet's long header.
const INITIAL: (&str, usize) = ("c1000000010008f067a5502a4262b50040750001", NUMBER_OFFSET);

/// A Handshake packet's long header.
const HANDSHAKE: (&str, usize) = (LONG_HEADER, LONG_NUMBER_OFFSET);

/// A 1-RTT packet's short header, with the key phase bit set.
const ONE_RTT: (&str, usize) = (SHORT_HEADER, SHORT_NUMBER_OFFSET);

#[test]
fn a_client_completes_a_handshake_with_a_quinn_server() {
    let party = Party::new();
    let connector = party.connector().with_alpn_protocols(&[b"h3"]).unwrap();
    let server_config = quinn_server(&party);
    let initial = connector.initial_keys(Version::V1, &CONNECTION_ID).unwrap();
    let quinn_initial = server_config
        .initial_keys(VERSION_1, &ConnectionId::new(&CONNECTION_ID))
        .unwrap();
    interoperate(&initial, &quinn_initial, INITIAL);

    let mut client = Endpoint::new(
        connector
            .connect("localhost", Version::V1, &CLIENT_PARAMETERS)
            .unwrap(),
    );
    let mut server =
        Quinn::new(server_config.start_session(VERSION_1, &empty_parameters(Side::Server)));
    exchange(&mut client, &mut server).unwrap();

    assert!(!client.session.is_handshaking());
    assert!(!server.session.is_handshaking());
    assert!(server.session.transport_parameters().unwrap().is_some());
    assert_eq!(client.session.negotiated_protocol(), Some(&b"h3"[..]));
    interoperate(
        client.handshake.as_ref().unwrap(),
        server.handshake.as_ref().unwrap(),
        HANDSHAKE,
    );
    interoperate(
        client.one_rtt.as_ref().unwrap(),
        server.one_rtt.as_ref().unwrap(),
        ONE_RTT,
    );
    // Key updates stay in step with quinn's, in both directions.
    for packet_number in 3..5 {
        let ours = client.session.next_packet_keys().unwrap();
        let theirs = server.session.next_1rtt_keys().unwrap();
        let header = [0x40, 0x01];
        let mut payload = [0x03; 32 + TAG_SIZE];
        ours.local
            .seal_in_place(packet_number, &header, &mut payload)
            .unwrap();
        let mut received = BytesMut::from(&payload[..]);
        theirs
            .remote
            .decrypt(packet_number, &header, &mut received)
            .unwrap();
        assert_eq!(&received[..], &[0x03; 32]);

        let mut packet = [&header[..], &[0x04; 32], &[0; TAG_SIZE]].concat();
        theirs
            .local
            .encrypt(packet_number, &mut packet, header.len());
        let (header, payload) = packet.split_at_mut(header.len());
        assert_eq!(
            ours.remote
                .open_in_place(packet_number, header, payload)
                .unwrap(),
            &[0x04; 32]
        );
    }
}

#[test]
fn a_server_completes_a_handshake_with_a_quinn_client() {
    let party = Party::new();
    let acceptor = party.acceptor().with_alpn_protocols(&[b"h3"]).unwrap();
    let mut client = Quinn::new(
        quinn_client(&party)
            .start_session(VERSION_1, "localhost", &empty_parameters(Side::Client))
            .unwrap(),
    );
    let quinn_initial = client
        .session
        .initial_keys(&ConnectionId::new(&CONNECTION_ID), Side::Client);
    let initial = acceptor.initial_keys(Version::V1, &CONNECTION_ID).unwrap();
    interoperate(&initial, &quinn_initial, INITIAL);

    let mut server = Endpoint::new(acceptor.accept(Version::V1, b"").unwrap());
    exchange(&mut client, &mut server).unwrap();

    assert!(!client.session.is_handshaking());
    assert!(!server.session.is_handshaking());
    assert_eq!(server.session.negotiated_protocol(), Some(&b"h3"[..]));
    assert!(server.session.peer_transport_parameters().is_some());
    interoperate(
        server.handshake.as_ref().unwrap(),
        client.handshake.as_ref().unwrap(),
        HANDSHAKE,
    );
    interoperate(
        server.one_rtt.as_ref().unwrap(),
        client.one_rtt.as_ref().unwrap(),
        ONE_RTT,
    );
}
