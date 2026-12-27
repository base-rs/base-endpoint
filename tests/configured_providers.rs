// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

#![cfg(feature = "tls")]

// Providers built from the neutral configuration, using only the default interface. No test in this process installs a process-wide crypto provider, so these use the built-in one.

use base_endpoint::{
    AddressEndpoint, BindEndpoint, BindOptions, ConnectEndpoint,
    tls::{
        Acceptor, Certificate, Configuration, Connection, Connector, Identity, KeyFormat,
        PrivateKey, TlsAlpn, TlsClientEndpoint, TlsServerEndpoint, TlsSession, TrustStore,
        Verification,
    },
};
use base_scheduler::{Cancellation, OperationResult, SocketLocalAddress, SocketOperation};
use base_scheduler_native::{NativeOptions, NativeScheduler};
use futures_lite::future::{block_on, zip};
use std::io::ErrorKind;

type Socket = <NativeScheduler as SocketOperation>::Socket;

struct Party {
    certificate: String,
    key: String,
}

impl Party {
    /// A self-signed party whose key has the given algorithm; rcgen serializes it as PKCS#8.
    fn with_algorithm(names: &[&str], algorithm: &'static rcgen::SignatureAlgorithm) -> Self {
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let names = names
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>();
        let certificate = rcgen::CertificateParams::new(names)
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Self {
            certificate: certificate.pem(),
            key: key.serialize_pem(),
        }
    }

    fn new(names: &[&str]) -> Self {
        let generated = rcgen::generate_simple_self_signed(
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        Self {
            certificate: generated.cert.pem(),
            key: generated.signing_key.serialize_pem(),
        }
    }

    fn identity(&self) -> Identity {
        Identity::parse_pem(self.certificate.as_bytes(), self.key.as_bytes()).unwrap()
    }

    fn trust_store(&self) -> TrustStore {
        TrustStore::parse_pem(self.certificate.as_bytes()).unwrap()
    }
}

fn native() -> NativeScheduler {
    NativeScheduler::with_options(NativeOptions {
        worker_count: 1,
        ..Default::default()
    })
    .unwrap()
}

/// What one side saw of a connection whose handshake it completed.
#[derive(Debug)]
struct Session {
    peer_certificates: Vec<Vec<u8>>,
    negotiated_protocol: Option<Vec<u8>>,
    debug: String,
}

impl Session {
    fn new(connection: &Connection<Socket>) -> Self {
        Self {
            peer_certificates: connection.peer_certificates().map(<[u8]>::to_vec).collect(),
            negotiated_protocol: connection.negotiated_protocol().map(<[u8]>::to_vec),
            debug: format!("{connection:?}"),
        }
    }
}

/// Handshake `connector` with `acceptor` over loopback, exchange a byte when both succeed, and close both sides.
fn handshake(
    connector: &Connector,
    acceptor: &Acceptor,
    server_name: &str,
) -> (OperationResult<Session>, OperationResult<Session>) {
    let scheduler = native();
    let result = block_on(async {
        let never = Cancellation::never();
        let server = TlsServerEndpoint::new(
            AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
            acceptor.clone(),
        );
        let listener = server
            .bind(&scheduler, BindOptions::default(), &never)
            .await
            .unwrap()
            .remove(0);
        let address = scheduler.socket_local_address(listener.listener()).unwrap();
        let client = TlsClientEndpoint::new(
            AddressEndpoint::new(address),
            connector.clone(),
            server_name,
        );
        let (client, server) = zip(client.connect(&scheduler, &never), async {
            listener
                .accept(&scheduler, &never)
                .await
                .map(|(connection, _)| connection)
        })
        .await;
        let result = match (client, server) {
            (Ok(client), Ok(server)) => {
                zip(
                    exchange(&scheduler, client, b"c"),
                    exchange(&scheduler, server, b"s"),
                )
                .await
            }
            // A side can complete its handshake before the other refuses it, and learns of the refusal only later, so it is aborted, not used.
            (client, server) => (
                abandon(&scheduler, client).await,
                abandon(&scheduler, server).await,
            ),
        };
        listener.close(&scheduler).await.unwrap();
        result
    });
    block_on(scheduler.shutdown());
    result
}

async fn abandon(
    scheduler: &NativeScheduler,
    connection: OperationResult<Connection<Socket>>,
) -> OperationResult<Session> {
    let connection = connection?;
    let session = Session::new(&connection);
    connection.abort(scheduler).await?;
    Ok(session)
}

async fn exchange(
    scheduler: &NativeScheduler,
    mut connection: Connection<Socket>,
    byte: &[u8],
) -> OperationResult<Session> {
    let never = Cancellation::never();
    let session = Session::new(&connection);
    connection.write(scheduler, byte, &never).await?;
    connection.flush(scheduler, &never).await?;
    let mut buffer = [0; 1];
    assert_eq!(connection.read(scheduler, &mut buffer, &never).await?, 1);
    connection.close(scheduler, &never).await?;
    Ok(session)
}

/// A handshake that `result`'s side refused, for a reason in the TLS exchange rather than its transport: a TLS protocol error, whose source the provider supplies and whose text does not name it.
fn assert_refused(result: OperationResult<Session>) {
    match result {
        Err(base_scheduler::OperationError::Io(error)) => {
            assert_eq!(error.kind(), ErrorKind::InvalidData, "{error:?}");
            assert!(error.get_ref().is_some(), "{error:?}");
            let text = format!("{error} {error:?}");
            assert!(!text.contains("rustls"), "{text}");
        }
        other => panic!("expected a refused handshake, got {other:?}"),
    }
}

#[test]
fn a_client_verifies_the_server_against_its_trust_store() {
    let server = Party::new(&["localhost"]);
    let acceptor = Acceptor::new(&Configuration::new().with_identity(server.identity())).unwrap();
    let connector =
        Connector::new(&Configuration::new().with_trust_store(server.trust_store())).unwrap();
    let (client, accepted) = handshake(&connector, &acceptor, "localhost");
    let (client, accepted) = (client.unwrap(), accepted.unwrap());
    assert_eq!(
        client.peer_certificates,
        [server.identity().chain()[0].as_der()]
    );
    assert!(accepted.peer_certificates.is_empty());
    assert_eq!(client.negotiated_protocol, None);

    // The name is verified, not just the chain.
    let (client, _) = handshake(&connector, &acceptor, "example.com");
    assert_refused(client);

    // Another server's certificate is not trusted.
    let stranger = Connector::new(
        &Configuration::new().with_trust_store(Party::new(&["localhost"]).trust_store()),
    )
    .unwrap();
    let (client, _) = handshake(&stranger, &acceptor, "localhost");
    assert_refused(client);
}

#[test]
fn a_client_verifies_an_ip_literal_against_the_certificate_addresses() {
    let server = Party::new(&["127.0.0.1"]);
    let acceptor = Acceptor::new(&Configuration::new().with_identity(server.identity())).unwrap();
    let connector =
        Connector::new(&Configuration::new().with_trust_store(server.trust_store())).unwrap();
    let (client, accepted) = handshake(&connector, &acceptor, "127.0.0.1");
    client.unwrap();
    accepted.unwrap();
    let (client, _) = handshake(&connector, &acceptor, "127.0.0.2");
    assert_refused(client);
}

#[test]
fn pkcs8_keys_of_each_kind_serve_handshakes() {
    // Ed25519 and RSA keys have no SEC1 form, so these fail if a PKCS#8 key reaches the provider under another format.
    for algorithm in [
        &rcgen::PKCS_ED25519,
        &rcgen::PKCS_RSA_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
    ] {
        let server = Party::with_algorithm(&["localhost"], algorithm);
        assert_eq!(server.identity().key().format(), KeyFormat::Pkcs8);
        let acceptor =
            Acceptor::new(&Configuration::new().with_identity(server.identity())).unwrap();
        let connector =
            Connector::new(&Configuration::new().with_trust_store(server.trust_store())).unwrap();
        let (client, accepted) = handshake(&connector, &acceptor, "localhost");
        client.unwrap();
        accepted.unwrap();
    }
}

#[test]
fn disabling_verification_accepts_any_server() {
    let server = Party::new(&["localhost"]);
    let acceptor = Acceptor::new(&Configuration::new().with_identity(server.identity())).unwrap();
    let connector =
        Connector::new(&Configuration::new().with_verification(Verification::None)).unwrap();
    let (client, accepted) = handshake(&connector, &acceptor, "example.com");
    client.unwrap();
    accepted.unwrap();
}

#[test]
fn servers_verify_client_certificates_as_their_policy_asks() {
    let server = Party::new(&["localhost"]);
    let client = Party::new(&["client"]);
    let anonymous =
        Connector::new(&Configuration::new().with_trust_store(server.trust_store())).unwrap();
    let authenticated = Connector::new(
        &Configuration::new()
            .with_trust_store(server.trust_store())
            .with_identity(client.identity()),
    )
    .unwrap();
    let impostor = Connector::new(
        &Configuration::new()
            .with_trust_store(server.trust_store())
            .with_identity(Party::new(&["client"]).identity()),
    )
    .unwrap();
    let acceptor = |verification| {
        Acceptor::new(
            &Configuration::new()
                .with_identity(server.identity())
                .with_trust_store(client.trust_store())
                .with_verification(verification),
        )
        .unwrap()
    };

    let required = acceptor(Verification::Required);
    let (_, accepted) = handshake(&anonymous, &required, "localhost");
    assert_refused(accepted);
    let (_, accepted) = handshake(&impostor, &required, "localhost");
    assert_refused(accepted);
    let (connected, accepted) = handshake(&authenticated, &required, "localhost");
    connected.unwrap();
    assert_eq!(
        accepted.unwrap().peer_certificates,
        [client.identity().chain()[0].as_der()]
    );

    // `Peer`, which a trust store implies, accepts clients without a certificate but still verifies one that is sent.
    for peer in [
        acceptor(Verification::Peer),
        Acceptor::new(
            &Configuration::new()
                .with_identity(server.identity())
                .with_trust_store(client.trust_store()),
        )
        .unwrap(),
    ] {
        let (connected, accepted) = handshake(&anonymous, &peer, "localhost");
        connected.unwrap();
        accepted.unwrap();
        let (_, accepted) = handshake(&impostor, &peer, "localhost");
        assert_refused(accepted);
        let (connected, accepted) = handshake(&authenticated, &peer, "localhost");
        connected.unwrap();
        accepted.unwrap();
    }

    // `None` requests no certificate, even with a trust store.
    let (connected, accepted) = handshake(&impostor, &acceptor(Verification::None), "localhost");
    connected.unwrap();
    accepted.unwrap();
}

#[test]
fn the_system_store_does_not_trust_a_self_signed_server() {
    let server = Party::new(&["localhost"]);
    let acceptor = Acceptor::new(&Configuration::new().with_identity(server.identity())).unwrap();
    let system =
        Connector::new(&Configuration::new().with_trust_store(TrustStore::system())).unwrap();
    let (client, _) = handshake(&system, &acceptor, "localhost");
    assert_refused(client);
    // Explicit certificates are trusted alongside the system's.
    let both = Connector::new(
        &Configuration::new().with_trust_store(server.trust_store().with_system(true).unwrap()),
    )
    .unwrap();
    let (client, accepted) = handshake(&both, &acceptor, "localhost");
    client.unwrap();
    accepted.unwrap();
    // A server can verify clients against the system's store too.
    Acceptor::new(
        &Configuration::new()
            .with_identity(server.identity())
            .with_trust_store(TrustStore::system()),
    )
    .unwrap();
}

/// The contents of the DER element at the start of `der`, and what follows it. Handles only the tags and lengths an EC PKCS#8 key uses.
fn element(der: &[u8]) -> (&[u8], &[u8]) {
    let (length, start) = match der[1] {
        short @ ..=0x7f => (usize::from(short), 2),
        0x81 => (usize::from(der[2]), 3),
        long => panic!("unexpected DER length form {long:#x}"),
    };
    (&der[start..start + length], &der[start + length..])
}

/// The SEC1 `ECPrivateKey` that a PKCS#8 `PrivateKeyInfo` for an EC key wraps: its third element, an octet string.
fn sec1_of(pkcs8: &[u8]) -> Vec<u8> {
    let (info, _) = element(pkcs8);
    let (_version, rest) = element(info);
    let (_algorithm, rest) = element(rest);
    assert_eq!(rest[0], 0x04, "the private key is an octet string");
    element(rest).0.to_vec()
}

#[test]
fn a_sec1_key_serves_handshakes() {
    let party = Party::new(&["localhost"]);
    let pkcs8 = party.identity().key().as_der().to_vec();
    let sec1 = PrivateKey::from_der(KeyFormat::Sec1, sec1_of(&pkcs8));
    let identity = Identity::new(party.identity().chain().to_vec(), sec1).unwrap();
    let acceptor = Acceptor::new(&Configuration::new().with_identity(identity)).unwrap();
    let connector =
        Connector::new(&Configuration::new().with_trust_store(party.trust_store())).unwrap();
    let (client, server) = handshake(&connector, &acceptor, "localhost");
    client.unwrap();
    server.unwrap();
}

fn kind<T>(result: std::io::Result<T>) -> ErrorKind {
    result.map(drop).unwrap_err().kind()
}

#[test]
fn incomplete_or_inconsistent_configurations_fail_when_the_provider_is_built() {
    let party = Party::new(&["localhost"]);
    let other = Party::new(&["localhost"]);

    assert_eq!(
        kind(Connector::new(&Configuration::new())),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        kind(Connector::new(
            &Configuration::new().with_verification(Verification::Peer)
        )),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        kind(Acceptor::new(&Configuration::new())),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        kind(Acceptor::new(
            &Configuration::new()
                .with_identity(party.identity())
                .with_verification(Verification::Required)
        )),
        ErrorKind::InvalidInput
    );

    // A key that does not match its certificate.
    let mismatched = Identity::new(
        party.identity().chain().to_vec(),
        other.identity().key().clone(),
    )
    .unwrap();
    assert_eq!(
        kind(Acceptor::new(
            &Configuration::new().with_identity(mismatched.clone())
        )),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        kind(Connector::new(
            &Configuration::new()
                .with_verification(Verification::None)
                .with_identity(mismatched)
        )),
        ErrorKind::InvalidInput
    );

    // The key's format is passed to the provider: a PKCS#8 key read as PKCS#1 is unusable. (Read as SEC1, aws-lc-rs parses it as either, so only PKCS#1 shows this with every provider.)
    let relabelled =
        PrivateKey::from_der(KeyFormat::Pkcs1, party.identity().key().as_der().to_vec());
    let identity = Identity::new(party.identity().chain().to_vec(), relabelled).unwrap();
    assert_eq!(
        kind(Acceptor::new(&Configuration::new().with_identity(identity))),
        ErrorKind::InvalidInput
    );

    // A trusted certificate is parsed when the provider is built.
    let garbage = TrustStore::new(vec![Certificate::from_der(&b"garbage"[..])]).unwrap();
    assert_eq!(
        kind(Connector::new(
            &Configuration::new().with_trust_store(garbage.clone())
        )),
        ErrorKind::InvalidData
    );
    assert_eq!(
        kind(Acceptor::new(
            &Configuration::new()
                .with_identity(party.identity())
                .with_trust_store(garbage)
        )),
        ErrorKind::InvalidData
    );
}

#[test]
fn alpn_protocols_are_set_once_on_the_provider() {
    let server = Party::new(&["localhost"]);
    let acceptor = Acceptor::new(&Configuration::new().with_identity(server.identity()))
        .unwrap()
        .with_alpn_protocols(&[b"http/1.1", b"h2"])
        .unwrap();
    let connector = Connector::new(&Configuration::new().with_trust_store(server.trust_store()))
        .unwrap()
        .with_alpn_protocols(&[b"h2", b"http/1.1"])
        .unwrap();
    // The server's preference decides.
    let (client, accepted) = handshake(&connector, &acceptor, "localhost");
    let (client, accepted) = (client.unwrap(), accepted.unwrap());
    assert_eq!(
        client.negotiated_protocol.as_deref(),
        Some(&b"http/1.1"[..])
    );
    assert_eq!(
        accepted.negotiated_protocol.as_deref(),
        Some(&b"http/1.1"[..])
    );
    // Replacing the list with an empty one disables ALPN.
    let (client, _) = handshake(
        &connector.with_alpn_protocols(&[]).unwrap(),
        &acceptor,
        "localhost",
    );
    assert_eq!(client.unwrap().negotiated_protocol, None);

    for protocols in [&[&b""[..]][..], &[&[b'x'; 256][..]]] {
        assert_eq!(
            kind(connector.with_alpn_protocols(protocols)),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(acceptor.with_alpn_protocols(protocols)),
            ErrorKind::InvalidInput
        );
    }
    // 32 identifiers of 255 bytes, each with its length byte, encode in 8192 bytes, the longest list accepted; it still fits in a client hello and is negotiated.
    let long = [b'x'; 255];
    let mut last = long;
    last[0] = b'y';
    let mut protocols = vec![&long[..]; 31];
    protocols.push(&last[..]);
    let longest = connector.with_alpn_protocols(&protocols).unwrap();
    let (client, accepted) = handshake(
        &longest,
        &acceptor.with_alpn_protocols(&[&last[..]]).unwrap(),
        "localhost",
    );
    assert_eq!(
        client.unwrap().negotiated_protocol.as_deref(),
        Some(&last[..])
    );
    accepted.unwrap();
    protocols.push(b"z");
    assert_eq!(
        kind(connector.with_alpn_protocols(&protocols)),
        ErrorKind::InvalidInput
    );
}

#[test]
fn debug_output_names_no_implementation_type() {
    let server = Party::new(&["localhost"]);
    let configuration = Configuration::new()
        .with_identity(server.identity())
        .with_trust_store(server.trust_store());
    let acceptor = Acceptor::new(&configuration)
        .unwrap()
        .with_alpn_protocols(&[b"h2", b"\xff"])
        .unwrap();
    let connector = Connector::new(&configuration)
        .unwrap()
        .with_alpn_protocols(&[b"h2"])
        .unwrap();
    assert_eq!(
        format!("{acceptor:?}"),
        r#"Acceptor { alpn_protocols: ["h2", "\xff"], .. }"#
    );
    assert_eq!(
        format!("{connector:?}"),
        r#"Connector { alpn_protocols: ["h2"], .. }"#
    );
    let endpoint = TlsClientEndpoint::new(
        AddressEndpoint::new("127.0.0.1:1".parse().unwrap()),
        connector.clone(),
        "localhost",
    );
    let (client, accepted) = handshake(&connector, &acceptor, "localhost");
    let (client, accepted) = (client.unwrap(), accepted.unwrap());
    assert!(
        client.debug.starts_with("Connection { transport: "),
        "{}",
        client.debug
    );
    assert!(
        client
            .debug
            .ends_with(r#", negotiated_protocol: Some("h2"), output_shut_down: false, .. }"#),
        "{}",
        client.debug
    );
    for debug in [
        format!("{configuration:?}"),
        format!("{endpoint:?}"),
        client.debug,
        accepted.debug,
    ] {
        for name in [
            "rustls",
            "Rustls",
            "ClientConfig",
            "ServerConfig",
            "CertificateDer",
            "CommonState",
        ] {
            assert!(!debug.contains(name), "{debug}");
        }
    }
}
