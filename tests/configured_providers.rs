// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

#![cfg(feature = "tls")]

// Providers built from the neutral configuration, using only the default interface. No test in this process installs a process-wide crypto provider, so these use the built-in one.

use base_endpoint::{
    AddressEndpoint, BindEndpoint, BindOptions, ConnectEndpoint,
    tls::{
        Acceptor, Certificate, Configuration, Connection, Connector, Identity, KeyFormat,
        PrivateKey, TlsClientEndpoint, TlsServerEndpoint, TrustStore, Verification,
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

/// Handshake `connector` with `acceptor` over loopback, exchange a byte when both succeed, and close both sides.
fn handshake(
    connector: &Connector,
    acceptor: &Acceptor,
    server_name: &str,
) -> (OperationResult<()>, OperationResult<()>) {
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
                let (client, server) = zip(
                    exchange(&scheduler, client, b"c"),
                    exchange(&scheduler, server, b"s"),
                )
                .await;
                (client, server)
            }
            (client, server) => {
                // The side that completed its handshake first sees the other's refusal later, so it is aborted, not used.
                let client = match client {
                    Ok(client) => client.abort(&scheduler).await.map_err(Into::into),
                    Err(error) => Err(error),
                };
                let server = match server {
                    Ok(server) => server.abort(&scheduler).await.map_err(Into::into),
                    Err(error) => Err(error),
                };
                (client, server)
            }
        };
        listener.close(&scheduler).await.unwrap();
        result
    });
    block_on(scheduler.shutdown());
    result
}

async fn exchange(
    scheduler: &NativeScheduler,
    mut connection: Connection<Socket>,
    byte: &[u8],
) -> OperationResult<()> {
    let never = Cancellation::never();
    connection.write(scheduler, byte, &never).await?;
    connection.flush(scheduler, &never).await?;
    let mut buffer = [0; 1];
    assert_eq!(connection.read(scheduler, &mut buffer, &never).await?, 1);
    connection.close(scheduler, &never).await
}

#[test]
fn a_client_verifies_the_server_against_its_trust_store() {
    let server = Party::new(&["localhost"]);
    let acceptor = Acceptor::new(&Configuration::new().with_identity(server.identity())).unwrap();
    let connector =
        Connector::new(&Configuration::new().with_trust_store(server.trust_store())).unwrap();
    let (client, accepted) = handshake(&connector, &acceptor, "localhost");
    client.unwrap();
    accepted.unwrap();

    // The name is verified, not just the chain.
    let (client, _) = handshake(&connector, &acceptor, "example.com");
    assert!(client.is_err());

    // Another server's certificate is not trusted.
    let stranger = Connector::new(
        &Configuration::new().with_trust_store(Party::new(&["localhost"]).trust_store()),
    )
    .unwrap();
    let (client, _) = handshake(&stranger, &acceptor, "localhost");
    assert!(client.is_err());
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
    assert!(accepted.is_err());
    let (_, accepted) = handshake(&impostor, &required, "localhost");
    assert!(accepted.is_err());
    let (connected, accepted) = handshake(&authenticated, &required, "localhost");
    connected.unwrap();
    accepted.unwrap();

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
        assert!(accepted.is_err());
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
    assert!(client.is_err());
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

    // The key's format is passed to the provider: a PKCS#8 key read as PKCS#1 or SEC1 is unusable.
    for format in [KeyFormat::Pkcs1, KeyFormat::Sec1] {
        let relabelled = PrivateKey::from_der(format, party.identity().key().as_der().to_vec());
        let identity = Identity::new(party.identity().chain().to_vec(), relabelled).unwrap();
        assert_eq!(
            kind(Acceptor::new(&Configuration::new().with_identity(identity))),
            ErrorKind::InvalidInput
        );
    }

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
