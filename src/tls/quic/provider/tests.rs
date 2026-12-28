// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::super::{
    CryptoError, HeaderKey, KeyChange, Level, PAYLOAD_SIZE_LIMIT, PacketKey, QuicAccept,
    QuicConnect, QuicSession, SAMPLE_SIZE, SessionKeys, TAG_SIZE, Version,
};
use super::{QuicConnection, QuicHeaderKey, QuicPacketKey};
use crate::tls::{Acceptor, Configuration, Connector, Identity, TlsAlpn, TlsSession, TrustStore};
use rustls_pki_types::pem::PemObject;
use std::io;

mod quinn;
mod vectors;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The client's first destination connection identifier in both appendices.
const CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// Where the packet number starts in both appendices' Initial packets.
const NUMBER_OFFSET: usize = 18;

/// The size of the client's Initial payload, frames and PADDING (RFC 9001 Appendix A.2).
const CLIENT_FRAMES_SIZE: usize = 1162;

struct Party {
    certificate: String,
    key: String,
}

impl Party {
    fn new() -> Self {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        Self {
            certificate: generated.cert.pem(),
            key: generated.signing_key.serialize_pem(),
        }
    }

    fn acceptor(&self) -> Acceptor {
        let identity =
            Identity::parse_pem(self.certificate.as_bytes(), self.key.as_bytes()).unwrap();
        Acceptor::new(&Configuration::new().with_identity(identity)).unwrap()
    }

    fn connector(&self) -> Connector {
        let trust_store = TrustStore::parse_pem(self.certificate.as_bytes()).unwrap();
        Connector::new(&Configuration::new().with_trust_store(trust_store)).unwrap()
    }
}

/// The bits of the first octet that header protection masks: four in a long header, five in a short one (RFC 9001 §5.4.1).
fn first_octet_bits(first: u8) -> u8 {
    if first & 0x80 != 0 { 0x0f } else { 0x1f }
}

/// Protects a packet whose header ends with its packet number, as RFC 9001 §5.3 and §5.4 do.
fn protect(
    keys: &SessionKeys<QuicConnection>,
    packet_number: u64,
    header: &[u8],
    frames: &[u8],
) -> Vec<u8> {
    let number_size = usize::from(header[0] & 0x03) + 1;
    let mut payload = frames.to_vec();
    payload.resize(frames.len() + TAG_SIZE, 0);
    keys.local
        .packet
        .seal_in_place(packet_number, header, &mut payload)
        .unwrap();
    let mut packet = [header, &payload].concat();
    let sample_offset = header.len() - number_size + 4;
    let sample: [u8; SAMPLE_SIZE] = packet[sample_offset..][..SAMPLE_SIZE].try_into().unwrap();
    let mask = keys.local.header.mask(&sample);
    assert_eq!(mask[0] & 0xe0, 0);
    packet[0] ^= mask[0] & first_octet_bits(packet[0]);
    for (byte, mask) in packet[header.len() - number_size..header.len()]
        .iter_mut()
        .zip(&mask[1..])
    {
        *byte ^= mask;
    }
    packet
}

/// Removes the protection from a packet whose packet number starts at `number_offset`, returning its header and frames.
fn unprotect(
    keys: &SessionKeys<QuicConnection>,
    packet_number: u64,
    number_offset: usize,
    mut packet: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let sample: [u8; SAMPLE_SIZE] = packet[number_offset + 4..][..SAMPLE_SIZE]
        .try_into()
        .unwrap();
    let mask = keys.remote.header.mask(&sample);
    packet[0] ^= mask[0] & first_octet_bits(packet[0]);
    let header_size = number_offset + usize::from(packet[0] & 0x03) + 1;
    for (byte, mask) in packet[number_offset..header_size]
        .iter_mut()
        .zip(&mask[1..])
    {
        *byte ^= mask;
    }
    let (header, payload) = packet.split_at_mut(header_size);
    let frames = keys
        .remote
        .packet
        .open_in_place(packet_number, header, payload)?
        .to_vec();
    Ok((header.to_vec(), frames))
}

fn initial_packets(
    version: Version,
    client_header: &str,
    client_packet: &str,
    server_header: &str,
    server_packet: &str,
) {
    let party = Party::new();
    let client = party
        .connector()
        .initial_keys(version, &CONNECTION_ID)
        .unwrap();
    let server = party
        .acceptor()
        .initial_keys(version, &CONNECTION_ID)
        .unwrap();

    let mut frames = hex(vectors::CLIENT_FRAMES);
    frames.resize(CLIENT_FRAMES_SIZE, 0);
    let packet = protect(&client, 2, &hex(client_header), &frames);
    assert_eq!(packet, hex(client_packet));
    assert_eq!(
        unprotect(&server, 2, NUMBER_OFFSET, packet).unwrap(),
        (hex(client_header), frames)
    );

    let frames = hex(vectors::SERVER_FRAMES);
    let packet = protect(&server, 1, &hex(server_header), &frames);
    assert_eq!(packet, hex(server_packet));
    assert_eq!(
        unprotect(&client, 1, NUMBER_OFFSET, packet).unwrap(),
        (hex(server_header), frames)
    );
}

#[test]
fn initial_packets_of_version_1_match_rfc_9001() {
    initial_packets(
        Version::V1,
        "c300000001088394c8f03e5157080000449e00000002",
        vectors::CLIENT_PACKET_1,
        "c1000000010008f067a5502a4262b50040750001",
        vectors::SERVER_PACKET_1,
    );
}

#[test]
fn initial_packets_of_version_2_match_rfc_9369() {
    initial_packets(
        Version::V2,
        "d36b3343cf088394c8f03e5157080000449e00000002",
        vectors::CLIENT_PACKET_2,
        "d16b3343cf0008f067a5502a4262b50040750001",
        vectors::SERVER_PACKET_2,
    );
}

/// The space a server leaves before a Retry packet for the original destination connection ID and its size: one more than the largest identifier (RFC 9000 §17.2).
const RETRY_PREFIX_SIZE: usize = 21;

/// Checks the Retry Integrity Tag that ends `packet`, a Retry sent in response to the appendices' client Initial, from the connector and the acceptor.
fn retry_tags(version: Version, other: Version, packet: &str) {
    let packet = hex(packet);
    let (retry, tag) = packet.split_at(packet.len() - TAG_SIZE);
    // As a server assembles it: the identifier and its size written in the space before the packet, so that the pseudo-packet is never copied.
    let mut buffer = vec![0; RETRY_PREFIX_SIZE];
    buffer.extend_from_slice(retry);
    let start = RETRY_PREFIX_SIZE - CONNECTION_ID.len() - 1;
    buffer[start] = CONNECTION_ID.len() as u8;
    buffer[start + 1..RETRY_PREFIX_SIZE].copy_from_slice(&CONNECTION_ID);
    let pseudo_packet = &buffer[start..];
    assert_eq!(pseudo_packet.len(), 1 + CONNECTION_ID.len() + retry.len());

    let party = Party::new();
    let (connector, acceptor) = (party.connector(), party.acceptor());
    for _ in 0..2 {
        assert_eq!(
            acceptor
                .retry_integrity_tag(version, pseudo_packet)
                .unwrap(),
            tag
        );
        assert_eq!(
            connector
                .retry_integrity_tag(version, pseudo_packet)
                .unwrap(),
            tag
        );
    }
    // The other version's key, or any changed byte, such as of the identifier the packet does not carry, gives another tag.
    assert_ne!(
        connector.retry_integrity_tag(other, pseudo_packet).unwrap(),
        tag
    );
    for index in [0, 1, CONNECTION_ID.len(), pseudo_packet.len() - 1] {
        let mut changed = pseudo_packet.to_vec();
        changed[index] ^= 1;
        assert_ne!(
            connector.retry_integrity_tag(version, &changed).unwrap(),
            tag
        );
    }
}

#[test]
fn retry_tags_of_version_1_match_rfc_9001() {
    retry_tags(Version::V1, Version::V2, vectors::RETRY_PACKET_1);
}

#[test]
fn retry_tags_of_version_2_match_rfc_9369() {
    retry_tags(Version::V2, Version::V1, vectors::RETRY_PACKET_2);
}

/// A provider written before Retry tags, which implements only the required methods.
struct Earlier<T>(T);

impl QuicConnect for Earlier<Connector> {
    type Session = QuicConnection;

    fn initial_keys(
        &self,
        version: Version,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<QuicConnection>> {
        self.0.initial_keys(version, connection_id)
    }

    fn connect(
        &self,
        server_name: &str,
        version: Version,
        transport_parameters: &[u8],
    ) -> io::Result<QuicConnection> {
        self.0.connect(server_name, version, transport_parameters)
    }
}

impl QuicAccept for Earlier<Acceptor> {
    type Session = QuicConnection;

    fn initial_keys(
        &self,
        version: Version,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<QuicConnection>> {
        self.0.initial_keys(version, connection_id)
    }

    fn accept(&self, version: Version, transport_parameters: &[u8]) -> io::Result<QuicConnection> {
        self.0.accept(version, transport_parameters)
    }
}

#[test]
fn providers_without_retry_tags_are_unsupported() {
    let party = Party::new();
    let connector = Earlier(party.connector());
    let acceptor = Earlier(party.acceptor());
    connector.initial_keys(Version::V1, &CONNECTION_ID).unwrap();
    connector.connect("localhost", Version::V1, b"").unwrap();
    acceptor.initial_keys(Version::V1, &CONNECTION_ID).unwrap();
    acceptor.accept(Version::V1, b"").unwrap();

    for error in [
        connector
            .retry_integrity_tag(Version::V1, &[0])
            .unwrap_err(),
        acceptor.retry_integrity_tag(Version::V2, &[0]).unwrap_err(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            "the QUIC provider computes no Retry integrity tags"
        );
    }
}

/// One endpoint of an in-memory handshake: its session, the level it writes at, and the keys it has moved to.
struct Endpoint {
    session: QuicConnection,
    level: Level,
    handshake: Option<SessionKeys<QuicConnection>>,
    one_rtt: Option<SessionKeys<QuicConnection>>,
    /// The level and first message type of each flight sent.
    sent: Vec<(Level, u8)>,
}

impl Endpoint {
    fn new(session: QuicConnection) -> Self {
        Self {
            session,
            level: Level::Initial,
            handshake: None,
            one_rtt: None,
            sent: Vec::new(),
        }
    }
}

/// One side of an in-memory handshake.
trait Peer {
    /// Everything the session has to send, by level.
    fn write(&mut self) -> Vec<(Level, Vec<u8>)>;

    /// Takes one flight the other side sent.
    fn read(&mut self, level: Level, data: &[u8]) -> io::Result<()>;
}

/// Gives `receiver` each flight, collecting what it writes after each, as RFC 9001 §4.1.3 asks.
fn deliver(
    receiver: &mut impl Peer,
    flights: Vec<(Level, Vec<u8>)>,
) -> io::Result<Vec<(Level, Vec<u8>)>> {
    let mut replies = Vec::new();
    for (level, data) in flights {
        receiver.read(level, &data)?;
        replies.extend(receiver.write());
    }
    Ok(replies)
}

impl Peer for Endpoint {
    fn write(&mut self) -> Vec<(Level, Vec<u8>)> {
        let mut flights = Vec::new();
        loop {
            let mut data = Vec::new();
            let change = self.session.write_handshake(&mut data);
            let wrote = !data.is_empty();
            if wrote {
                self.sent.push((self.level, data[0]));
                flights.push((self.level, data));
            }
            match change {
                Some(KeyChange::Handshake(keys)) => {
                    self.level = Level::Handshake;
                    self.handshake = Some(keys);
                }
                Some(KeyChange::OneRtt(keys)) => {
                    self.level = Level::OneRtt;
                    self.one_rtt = Some(keys);
                }
                None if wrote => {}
                None => return flights,
            }
        }
    }

    fn read(&mut self, level: Level, data: &[u8]) -> io::Result<()> {
        self.session.read_handshake(level, data)
    }
}

/// Exchanges handshake data until neither endpoint has more to send, or one fails.
fn exchange(client: &mut impl Peer, server: &mut impl Peer) -> io::Result<()> {
    let mut flights = client.write();
    for _ in 0..8 {
        if flights.is_empty() {
            return Ok(());
        }
        flights = deliver(server, flights)?;
        if flights.is_empty() {
            return Ok(());
        }
        flights = deliver(client, flights)?;
    }
    panic!("the handshake did not settle");
}

fn handshake(party: &Party) -> (Endpoint, Endpoint) {
    let connector = party.connector().with_alpn_protocols(&[b"h3"]).unwrap();
    let acceptor = party.acceptor().with_alpn_protocols(&[b"h3"]).unwrap();
    let mut client = Endpoint::new(
        connector
            .connect("localhost", Version::V1, b"client parameters")
            .unwrap(),
    );
    let mut server = Endpoint::new(acceptor.accept(Version::V1, b"server parameters").unwrap());
    assert!(client.session.is_handshaking());
    exchange(&mut client, &mut server).unwrap();
    (client, server)
}

/// A Handshake packet's long header, which has no token, with a 2-byte packet number at [`LONG_NUMBER_OFFSET`].
const LONG_HEADER: &str = "e1000000010008f067a5502a4262b540750001";

/// Where the packet number starts in [`LONG_HEADER`].
const LONG_NUMBER_OFFSET: usize = 17;

/// A 1-RTT packet's short header, with the key phase bit set and a 2-byte packet number after an 8-byte identifier.
const SHORT_HEADER: &str = "458394c8f03e5157080001";

/// Where the packet number starts in [`SHORT_HEADER`].
const SHORT_NUMBER_OFFSET: usize = 9;

/// Whether what `sender` seals and protects with `header`, `receiver` opens.
fn interoperate(
    sender: &SessionKeys<QuicConnection>,
    receiver: &SessionKeys<QuicConnection>,
    header: &str,
    number_offset: usize,
) {
    let header = hex(header);
    let frames = vec![0x01; 64];
    for packet_number in 1..=16 {
        let packet = protect(sender, packet_number, &header, &frames);
        assert_eq!(
            unprotect(receiver, packet_number, number_offset, packet).unwrap(),
            (header.clone(), frames.clone())
        );
    }
}

#[test]
fn a_handshake_completes_with_keys_that_interoperate() {
    let party = Party::new();
    let (mut client, mut server) = handshake(&party);

    for endpoint in [&client, &server] {
        assert!(!endpoint.session.is_handshaking());
        assert_eq!(endpoint.session.negotiated_protocol(), Some(&b"h3"[..]));
        assert_eq!(endpoint.session.alert(), None);
    }
    assert_eq!(
        client.session.peer_transport_parameters(),
        Some(&b"server parameters"[..])
    );
    assert_eq!(
        server.session.peer_transport_parameters(),
        Some(&b"client parameters"[..])
    );
    let certificate =
        rustls_pki_types::CertificateDer::from_pem_slice(party.certificate.as_bytes()).unwrap();
    assert_eq!(
        client.session.peer_certificates().collect::<Vec<_>>(),
        [&certificate[..]]
    );
    assert_eq!(server.session.peer_certificates().len(), 0);

    // Each flight is written at the level it belongs to: the client's Finished (20) at Handshake, and the server's session ticket (4) at 1-RTT.
    assert_eq!(client.sent, [(Level::Initial, 1), (Level::Handshake, 20)]);
    assert_eq!(
        server.sent,
        [
            (Level::Initial, 2),
            (Level::Handshake, 8),
            (Level::OneRtt, 4)
        ]
    );

    for (sender, receiver) in [(&client, &server), (&server, &client)] {
        interoperate(
            sender.handshake.as_ref().unwrap(),
            receiver.handshake.as_ref().unwrap(),
            LONG_HEADER,
            LONG_NUMBER_OFFSET,
        );
        interoperate(
            sender.one_rtt.as_ref().unwrap(),
            receiver.one_rtt.as_ref().unwrap(),
            SHORT_HEADER,
            SHORT_NUMBER_OFFSET,
        );
    }

    // Each key update moves both endpoints to the same next phase, whose keys open nothing the phase before sealed.
    let mut client_previous = client.one_rtt.take().unwrap().local.packet;
    let mut server_previous = server.one_rtt.take().unwrap().remote.packet;
    for _ in 0..2 {
        let client_next = client.session.next_packet_keys().unwrap();
        let server_next = server.session.next_packet_keys().unwrap();
        seal_and_open(&client_next.local, &server_next.remote).unwrap();
        seal_and_open(&server_next.local, &client_next.remote).unwrap();
        assert_eq!(
            seal_and_open(&client_previous, &server_next.remote),
            Err(CryptoError)
        );
        assert_eq!(
            seal_and_open(&client_next.local, &server_previous),
            Err(CryptoError)
        );
        client_previous = client_next.local;
        server_previous = server_next.remote;
    }
}

/// Seals a packet with `local` and opens it with `remote`.
fn seal_and_open(local: &QuicPacketKey, remote: &QuicPacketKey) -> Result<(), CryptoError> {
    let header = [0x40, 0x01];
    let mut payload = [0x01; 64 + TAG_SIZE];
    local.seal_in_place(1, &header, &mut payload).unwrap();
    assert_eq!(remote.open_in_place(1, &header, &mut payload)?, &[0x01; 64]);
    Ok(())
}

#[test]
fn next_packet_keys_wait_for_one_rtt() {
    let party = Party::new();
    let mut session = party
        .connector()
        .connect("localhost", Version::V1, b"")
        .unwrap();
    assert!(session.next_packet_keys().is_none());
    assert!(format!("{session:?}").contains("handshaking: true"));
}

#[test]
fn sealing_from_a_source_matches_sealing_in_place() {
    let keys = Party::new()
        .connector()
        .initial_keys(Version::V1, &CONNECTION_ID)
        .unwrap();
    let key = &keys.local.packet;
    let header = [0x40, 0x07];
    let plaintext = [0x5a; 100];
    let mut sealed = [0; 100 + TAG_SIZE];
    key.seal(7, &header, &plaintext, &mut sealed).unwrap();
    let mut in_place = [0x5a; 100 + TAG_SIZE];
    key.seal_in_place(7, &header, &mut in_place).unwrap();
    assert_eq!(sealed, in_place);

    for size in [100 + TAG_SIZE - 1, 100 + TAG_SIZE + 1] {
        let mut payload = vec![0; size];
        assert_eq!(
            key.seal(7, &header, &plaintext, &mut payload),
            Err(CryptoError)
        );
    }
    assert_eq!(
        key.seal_in_place(7, &header, &mut [0; TAG_SIZE - 1]),
        Err(CryptoError)
    );
    let mut largest = vec![0; PAYLOAD_SIZE_LIMIT + 1];
    assert_eq!(
        key.seal_in_place(7, &header, &mut largest),
        Err(CryptoError)
    );
    key.seal_in_place(7, &header, &mut largest[..PAYLOAD_SIZE_LIMIT])
        .unwrap();
    // An empty plaintext seals to a tag alone.
    key.seal_in_place(7, &header, &mut [0; TAG_SIZE]).unwrap();
}

#[test]
fn opening_refuses_changed_and_short_packets() {
    let party = Party::new();
    let client = party
        .connector()
        .initial_keys(Version::V1, &CONNECTION_ID)
        .unwrap();
    let server = party
        .acceptor()
        .initial_keys(Version::V1, &CONNECTION_ID)
        .unwrap();
    let header = [0x40, 0x03];
    let mut payload = [0x01; 32 + TAG_SIZE];
    client
        .local
        .packet
        .seal_in_place(3, &header, &mut payload)
        .unwrap();
    for index in [0, 32, 32 + TAG_SIZE - 1] {
        let mut changed = payload;
        changed[index] ^= 1;
        assert_eq!(
            server.remote.packet.open_in_place(3, &header, &mut changed),
            Err(CryptoError)
        );
    }
    let mut copy = payload;
    assert_eq!(
        server.remote.packet.open_in_place(4, &header, &mut copy),
        Err(CryptoError)
    );
    let mut copy = payload;
    assert_eq!(
        server
            .remote
            .packet
            .open_in_place(3, &[0x40, 0x04], &mut copy),
        Err(CryptoError)
    );
    assert_eq!(
        server
            .remote
            .packet
            .open_in_place(3, &header, &mut [0; TAG_SIZE - 1]),
        Err(CryptoError)
    );
    assert_eq!(CryptoError.to_string(), "packet protection failed");
}

#[test]
fn keys_state_the_limits_of_rfc_9001() {
    let keys = Party::new()
        .connector()
        .initial_keys(Version::V1, &CONNECTION_ID)
        .unwrap();
    // AES-128-GCM (RFC 9001 §6.6).
    assert_eq!(keys.local.packet.confidentiality_limit(), 1 << 23);
    assert_eq!(keys.local.packet.integrity_limit(), 1 << 52);
    assert_eq!(format!("{:?}", keys.local.packet), "QuicPacketKey");
    assert_eq!(format!("{:?}", keys.local.header), "QuicHeaderKey");
}

#[test]
fn an_untrusted_server_fails_the_handshake_with_an_alert() {
    let server_party = Party::new();
    let mut client = Endpoint::new(
        Party::new()
            .connector()
            .connect("localhost", Version::V1, b"")
            .unwrap(),
    );
    let mut server = Endpoint::new(server_party.acceptor().accept(Version::V1, b"").unwrap());
    let error = exchange(&mut client, &mut server).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    // The certificate names its issuer as the trusted one does, since rcgen names both alike, but its signature does not verify: decrypt_error (RFC 8446 §6.2).
    assert_eq!(client.session.alert(), Some(51));
    assert!(client.session.is_handshaking());
}

#[test]
fn connecting_refuses_an_invalid_server_name() {
    let error = Party::new()
        .connector()
        .connect("not a name", Version::V1, b"")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

/// Providers built from rustls configurations that QUIC cannot use: TLS 1.2 alone, or a server that accepts a bounded amount of early data, which QUIC's 0-RTT cannot express.
#[cfg(feature = "rustls")]
#[test]
fn providers_that_quic_cannot_use_are_refused() {
    use ::rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
        version::{TLS12, TLS13},
    };
    use std::sync::Arc;

    let party = Party::new();
    let certificate = CertificateDer::from_pem_slice(party.certificate.as_bytes()).unwrap();
    let key = PrivatePkcs8KeyDer::from_pem_slice(party.key.as_bytes()).unwrap();
    let provider = Arc::new(aws_lc_rs::default_provider());
    let server = |versions: &[&'static ::rustls::SupportedProtocolVersion]| {
        ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key.clone_key().into())
            .unwrap()
    };
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let connector = Connector::from_rustls(Arc::new(client));
    let error = connector
        .initial_keys(Version::V1, &CONNECTION_ID)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = connector
        .connect("localhost", Version::V1, b"")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = connector
        .retry_integrity_tag(Version::V1, &[0])
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);

    let acceptor = Acceptor::from_rustls(Arc::new(server(&[&TLS12])));
    let error = acceptor
        .initial_keys(Version::V1, &CONNECTION_ID)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = acceptor.accept(Version::V1, b"").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = acceptor.retry_integrity_tag(Version::V1, &[0]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);

    let mut early = server(&[&TLS13]);
    early.max_early_data_size = 16 * 1024;
    let early = Acceptor::from_rustls(Arc::new(early));
    let error = early.initial_keys(Version::V1, &CONNECTION_ID).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = early.accept(Version::V1, b"").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = early.retry_integrity_tag(Version::V1, &[0]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
}

/// A message split across two levels fails the handshake with `unexpected_message` (10): the server's hello between Initial and Handshake, and its session ticket between Handshake and 1-RTT.
#[test]
fn a_message_spanning_a_change_of_level_fails() {
    let party = Party::new();
    let start = || {
        let connector = party.connector();
        let client = Endpoint::new(connector.connect("localhost", Version::V1, b"").unwrap());
        let server = Endpoint::new(party.acceptor().accept(Version::V1, b"").unwrap());
        (client, server)
    };
    let split = |client: &mut Endpoint, levels: [Level; 2], data: &[u8]| {
        // Within the first message's header, so that the split is never between two messages, as the server's two session tickets would allow.
        let (first, second) = data.split_at(3);
        client.session.read_handshake(levels[0], first).unwrap();
        let error = client
            .session
            .read_handshake(levels[1], second)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(client.session.alert(), Some(10));
    };

    let (mut client, mut server) = start();
    let flights = deliver(&mut server, client.write()).unwrap();
    assert_eq!(flights[0].0, Level::Initial);
    split(
        &mut client,
        [Level::Initial, Level::Handshake],
        &flights[0].1,
    );

    let (mut client, mut server) = start();
    let flights = deliver(&mut server, client.write()).unwrap();
    let flights = deliver(&mut client, flights).unwrap();
    let flights = deliver(&mut server, flights).unwrap();
    assert_eq!(flights.len(), 1);
    assert_eq!(flights[0].0, Level::OneRtt);
    split(
        &mut client,
        [Level::Handshake, Level::OneRtt],
        &flights[0].1,
    );
}

/// RFC 9001 Appendix A.5: a short-header packet under ChaCha20-Poly1305, with a 3-byte packet number.
#[test]
fn a_chacha20_short_header_packet_matches_rfc_9001() {
    use ::rustls::crypto::{
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher::{AeadKey, Iv},
    };

    let algorithm = TLS13_CHACHA20_POLY1305_SHA256
        .tls13()
        .unwrap()
        .quic
        .unwrap();
    let key: [u8; 32] = hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")
        .try_into()
        .unwrap();
    let iv = hex("e0459b3474bdd0e44a41c144");
    let header_key: [u8; 32] =
        hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
            .try_into()
            .unwrap();
    let directional = || super::super::DirectionalKeys {
        packet: QuicPacketKey(algorithm.packet_key(AeadKey::from(key), Iv::copy(&iv))),
        header: QuicHeaderKey(algorithm.header_protection_key(AeadKey::from(header_key))),
    };
    let keys = super::super::Keys {
        local: directional(),
        remote: directional(),
    };
    let packet = protect(&keys, 654_360_564, &hex("4200bff4"), &[0x01]);
    assert_eq!(packet, hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));
    assert_eq!(
        unprotect(&keys, 654_360_564, 1, packet).unwrap(),
        (hex("4200bff4"), vec![0x01])
    );
}

/// The mask gives exactly the five bits rustls masks in a short header's first octet, and the four packet number bytes, for many samples, under AES and ChaCha20.
#[test]
fn masks_agree_with_rustls_header_protection() {
    use ::rustls::crypto::aws_lc_rs::cipher_suite::{
        TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256,
    };
    use ::rustls::{Side, quic};

    for suite in [TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256] {
        let suite = suite.tls13().unwrap();
        let suite = quic::Suite {
            suite,
            quic: suite.quic.unwrap(),
        };
        let keys = || suite.keys(&CONNECTION_ID, Side::Client, quic::Version::V1);
        let ours = QuicHeaderKey(keys().local.header);
        let theirs = keys().local.header;
        let mut seen = 0u8;
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for index in 0..64u8 {
            let mut sample = [0; SAMPLE_SIZE];
            for byte in &mut sample {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *byte = (state >> 56) as u8;
            }
            let mask = ours.mask(&sample);
            assert_eq!(mask[0] & 0xe0, 0);
            seen |= mask[0];
            for first in [0x43 | (index & 0x1c), 0xc3 | (index & 0x0c)] {
                let mut expected = (first, [1, 2, 3, 4]);
                theirs
                    .encrypt_in_place(&sample, &mut expected.0, &mut expected.1)
                    .unwrap();
                let mut number = [1, 2, 3, 4];
                for (byte, mask) in number.iter_mut().zip(&mask[1..]) {
                    *byte ^= mask;
                }
                assert_eq!(
                    (first ^ (mask[0] & first_octet_bits(first)), number),
                    expected
                );
            }
        }
        assert_eq!(seen, 0x1f, "every masked bit is set by some sample");
    }
}
