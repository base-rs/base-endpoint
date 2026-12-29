// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

#![cfg(all(feature = "rustls", any(feature = "aws-lc-rs", feature = "ring")))]

use base_endpoint::{
    AddressEndpoint, BindEndpoint, BindOptions, ConnectEndpoint,
    tls::{
        Acceptor, Certificate, Configuration, Connector, Identity, KeyFormat, PrivateKey,
        TlsAccept, TlsClientEndpoint, TlsConnect, TlsDuplex, TlsServerEndpoint, TlsSession,
        TlsStream, Verification,
    },
};
use base_scheduler::{
    Cancellation, Clock, OperationError, SocketAccept, SocketBind, SocketClose, SocketConnect,
    SocketListen, SocketLocalAddress, SocketOpen, SocketStreamReader, SocketStreamReading,
    SocketStreamWriting,
};
use base_scheduler_native::{NativeOptions, NativeScheduler};
use base_scheduler_tokio::TokioScheduler;
use futures_lite::future::{block_on, zip};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
};
use std::{
    future::Future,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::Arc,
    time::Duration,
};

mod crypto;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(crypto::provider())
}

fn identity() -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
    let identity =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    (
        identity.cert.der().clone(),
        PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()),
    )
}

fn configs(tls12: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let (cert, key) = identity();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let versions = if tls12 {
        &[&rustls::version::TLS12][..]
    } else {
        &[&rustls::version::TLS13][..]
    };
    let mut client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    client.alpn_protocols = vec![b"test/1".to_vec()];
    server.alpn_protocols = client.alpn_protocols.clone();
    (Arc::new(client), Arc::new(server))
}

/// A missing close notification, reported with rustls's own message.
fn assert_rustls_truncation(error: &OperationError) {
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(error.to_string().contains("close_notify"), "{error}");
}

fn native() -> NativeScheduler {
    NativeScheduler::with_options(NativeOptions {
        worker_count: 2,
        blocking_operation_thread_count: 2,
        // The former capacity less the threads, as capacity counted running operations too.
        blocking_operation_queue_length_limit: 30,
        ..Default::default()
    })
    .unwrap()
}

async fn write_all<S: Sync, C: TlsStream<S>>(connection: &mut C, scheduler: &S, mut data: &[u8]) {
    while !data.is_empty() {
        let count = connection
            .write(scheduler, data, &Cancellation::never())
            .await
            .unwrap();
        assert!(count > 0);
        data = &data[count..];
    }
    connection
        .flush(scheduler, &Cancellation::never())
        .await
        .unwrap();
}

async fn read_to_end<S: Sync, C: TlsStream<S>>(connection: &mut C, scheduler: &S) -> Vec<u8> {
    let mut output = Vec::new();
    let mut buffer = [0; 997];
    loop {
        let count = connection
            .read(scheduler, &mut buffer, &Cancellation::never())
            .await
            .unwrap();
        if count == 0 {
            return output;
        }
        output.extend_from_slice(&buffer[..count]);
    }
}

async fn round_trip<S>(scheduler: &S)
where
    S: SocketOpen
        + SocketConnect
        + SocketBind
        + SocketListen
        + SocketAccept
        + SocketClose
        + SocketLocalAddress
        + SocketStreamReading
        + SocketStreamWriting
        + Clock,
    S::Socket: 'static,
{
    scheduler
        .timeout(Duration::from_secs(10), async {
            for tls12 in [false, true] {
                let (client_config, server_config) = configs(tls12);
                let server = TlsServerEndpoint::new(
                    AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
                    Acceptor::from_rustls(server_config),
                );
                let mut listeners = server
                    .bind(scheduler, BindOptions::default(), &Cancellation::never())
                    .await
                    .unwrap();
                let listener = listeners.remove(0);
                let address = scheduler.socket_local_address(listener.listener()).unwrap();
                let client = TlsClientEndpoint::new(
                    AddressEndpoint::new(address),
                    Connector::from_rustls(client_config),
                    if tls12 { "127.0.0.1" } else { "localhost" },
                );
                let payload = (0..100_003)
                    .map(|index| (index % 251) as u8)
                    .collect::<Vec<_>>();
                let server_work = async {
                    let (mut connection, _) = listener
                        .accept(scheduler, &Cancellation::never())
                        .await
                        .unwrap();
                    assert_eq!(connection.negotiated_protocol(), Some(b"test/1".as_slice()));
                    assert_eq!(connection.peer_certificates().len(), 0);
                    assert_eq!(read_to_end(&mut connection, scheduler).await, payload);
                    write_all(&mut connection, scheduler, &payload).await;
                    connection
                        .close(scheduler, &Cancellation::never())
                        .await
                        .unwrap();
                    listener.close(scheduler).await.unwrap();
                };
                let client_work = async {
                    let mut connection = client
                        .connect(scheduler, &Cancellation::never())
                        .await
                        .unwrap();
                    assert_eq!(connection.negotiated_protocol(), Some(b"test/1".as_slice()));
                    assert_eq!(connection.peer_certificates().len(), 1);
                    assert_eq!(
                        scheduler
                            .socket_local_address(connection.transport())
                            .unwrap()
                            .ip(),
                        address.ip()
                    );
                    assert_eq!(
                        connection
                            .read(scheduler, &mut [], &Cancellation::never())
                            .await
                            .unwrap(),
                        0
                    );
                    write_all(&mut connection, scheduler, &payload).await;
                    connection
                        .shutdown(scheduler, &Cancellation::never())
                        .await
                        .unwrap();
                    connection
                        .shutdown(scheduler, &Cancellation::never())
                        .await
                        .unwrap();
                    assert_eq!(
                        connection
                            .write(scheduler, b"closed", &Cancellation::never())
                            .await
                            .unwrap_err()
                            .kind(),
                        std::io::ErrorKind::BrokenPipe
                    );
                    assert_eq!(read_to_end(&mut connection, scheduler).await, payload);
                    connection
                        .close(scheduler, &Cancellation::never())
                        .await
                        .unwrap();
                };
                zip(server_work, client_work).await;
            }
        })
        .await
        .unwrap();
}

// A server written as base-http writes one: generic over the connection, naming no provider, and fixing the transport type in the same bound.
async fn serve_echo<S, C>(
    scheduler: &S,
    connection: C,
) -> Result<(SocketAddr, usize), OperationError>
where
    S: SocketLocalAddress + Sync + ?Sized,
    C: TlsDuplex<S, Transport = S::Socket>,
{
    assert_eq!(connection.negotiated_protocol(), Some(b"test/1".as_slice()));
    let local = scheduler.socket_local_address(connection.transport())?;
    let cancellation = Cancellation::never();
    let echoed = echo(scheduler, &cancellation, connection).await?;
    Ok((local, echoed))
}

// Returns `with_duplex`'s future from a plain function, as `with_duplex`'s documentation advises before Rust 1.92, so that `serve_echo` is `Send` on the minimum supported Rust version too.
fn echo<'a, S, C>(
    scheduler: &'a S,
    cancellation: &'a Cancellation,
    connection: C,
) -> impl Future<Output = Result<usize, OperationError>> + Send + 'a
where
    S: Sync + ?Sized,
    C: TlsDuplex<S> + 'a,
{
    use base_endpoint::stream::{ReadableStream, WritableStream};
    connection.with_duplex(
        scheduler,
        cancellation,
        |mut reader, mut writer| async move {
            let never = Cancellation::never();
            let mut buffer = [0; 4096];
            let mut echoed = 0;
            loop {
                let count = reader.read_into(&mut buffer, &never).await?;
                if count == 0 {
                    break;
                }
                let mut data = &buffer[..count];
                while !data.is_empty() {
                    data = &data[writer.write(data, &never).await?..];
                }
                echoed += count;
            }
            writer.finish(&never).await?;
            Ok::<usize, OperationError>(echoed)
        },
    )
}

// Generic code that spawns the server needs its future to be `Send` from the trait's signature alone.
fn spawnable<'a, S, C>(
    scheduler: &'a S,
    connection: C,
) -> impl Future<Output = Result<(SocketAddr, usize), OperationError>> + Send + 'a
where
    S: SocketLocalAddress + Sync + ?Sized,
    C: TlsDuplex<S, Transport = S::Socket> + 'a,
{
    serve_echo(scheduler, connection)
}

async fn generic_duplex_echo<S>(scheduler: &S)
where
    S: SocketOpen
        + SocketBind
        + SocketListen
        + SocketAccept
        + SocketClose
        + SocketLocalAddress
        + SocketStreamReading
        + SocketStreamWriting
        + Clock,
    S::Socket: 'static,
{
    scheduler
        .timeout(Duration::from_secs(15), async {
            for tls12 in [false, true] {
                let (client_config, server_config) = configs(tls12);
                let server = TlsServerEndpoint::new(
                    AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
                    Acceptor::from_rustls(server_config),
                );
                let listener = server
                    .bind(scheduler, BindOptions::default(), &Cancellation::never())
                    .await
                    .unwrap()
                    .remove(0);
                let address = scheduler.socket_local_address(listener.listener()).unwrap();
                let size = 256 * 1024 + 7;
                let peer = std::thread::spawn(move || {
                    let socket = TcpStream::connect(address).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    let mut stream = rustls::StreamOwned::new(
                        rustls::ClientConnection::new(
                            client_config,
                            ServerName::try_from("localhost").unwrap(),
                        )
                        .unwrap(),
                        socket,
                    );
                    let payload = (0..size)
                        .map(|index| (index % 253) as u8)
                        .collect::<Vec<_>>();
                    stream.write_all(&payload).unwrap();
                    stream.conn.send_close_notify();
                    stream.flush().unwrap();
                    let mut echoed = Vec::new();
                    stream.read_to_end(&mut echoed).unwrap();
                    assert_eq!(echoed, payload);
                });
                let (connection, _) = listener
                    .accept(scheduler, &Cancellation::never())
                    .await
                    .unwrap();
                let (local, echoed) = spawnable(scheduler, connection).await.unwrap();
                assert_eq!(local, address);
                assert_eq!(echoed, size);
                listener.close(scheduler).await.unwrap();
                peer.join().unwrap();
            }
        })
        .await
        .unwrap();
}

#[test]
fn generic_duplex_consumers_serve_through_the_provider_neutral_trait() {
    let scheduler = native();
    block_on(async {
        generic_duplex_echo(&scheduler).await;
        scheduler.shutdown().await;
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let scheduler = TokioScheduler::new(runtime.handle().clone());
    runtime.block_on(async {
        generic_duplex_echo(&scheduler).await;
        scheduler.shutdown().await;
    });
}

#[test]
fn tls12_and_tls13_round_trips_with_native_scheduler() {
    let scheduler = native();
    block_on(async {
        round_trip(&scheduler).await;
        scheduler.shutdown().await;
    });
}

#[test]
fn tls12_and_tls13_round_trips_with_tokio_scheduler() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let scheduler = TokioScheduler::new(runtime.handle().clone());
    runtime.block_on(async {
        round_trip(&scheduler).await;
        scheduler.shutdown().await;
    });
}

#[test]
fn client_interoperates_with_blocking_rustls_and_reports_truncated_tls() {
    let scheduler = native();
    block_on(async {
        for graceful in [false, true] {
            let (client_config, server_config) = configs(false);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let peer = std::thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut stream = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(server_config).unwrap(),
                    socket,
                );
                let mut input = [0; 4];
                stream.read_exact(&mut input).unwrap();
                assert_eq!(&input, b"ping");
                stream.write_all(b"pong").unwrap();
                if graceful {
                    stream.conn.send_close_notify();
                }
                stream.flush().unwrap();
            });
            let client = TlsClientEndpoint::new(
                AddressEndpoint::new(address),
                Connector::from_rustls(client_config),
                "localhost",
            );
            let mut connection = client
                .connect(&scheduler, &Cancellation::never())
                .await
                .unwrap();
            write_all(&mut connection, &scheduler, b"ping").await;
            let mut received = Vec::new();
            let mut buffer = [0; 8];
            loop {
                match connection
                    .read(&scheduler, &mut buffer, &Cancellation::never())
                    .await
                {
                    Ok(0) => {
                        assert!(graceful);
                        break;
                    }
                    Ok(count) => received.extend_from_slice(&buffer[..count]),
                    Err(error) => {
                        assert!(!graceful);
                        assert_rustls_truncation(&error);
                        break;
                    }
                }
            }
            assert_eq!(&received, b"pong");
            connection.abort(&scheduler).await.unwrap();
            peer.join().unwrap();
        }
        scheduler.shutdown().await;
    });
}

#[test]
fn server_interoperates_with_blocking_rustls_client() {
    let scheduler = native();
    block_on(async {
        let (client_config, server_config) = configs(false);
        let server = TlsServerEndpoint::new(
            AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
            Acceptor::from_rustls(server_config),
        );
        let listener = server
            .bind(&scheduler, BindOptions::default(), &Cancellation::never())
            .await
            .unwrap()
            .remove(0);
        let address = scheduler.socket_local_address(listener.listener()).unwrap();
        let peer = std::thread::spawn(move || {
            let socket = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut stream = rustls::StreamOwned::new(
                rustls::ClientConnection::new(
                    client_config,
                    ServerName::try_from("localhost").unwrap(),
                )
                .unwrap(),
                socket,
            );
            stream.write_all(b"ping").unwrap();
            stream.flush().unwrap();
            let mut input = Vec::new();
            stream.read_to_end(&mut input).unwrap();
            assert_eq!(&input, b"pong");
        });
        let (mut connection, _) = listener
            .accept(&scheduler, &Cancellation::never())
            .await
            .unwrap();
        let mut input = [0; 4];
        let mut offset = 0;
        while offset < input.len() {
            offset += connection
                .read(&scheduler, &mut input[offset..], &Cancellation::never())
                .await
                .unwrap();
        }
        assert_eq!(&input, b"ping");
        write_all(&mut connection, &scheduler, b"pong").await;
        connection
            .close(&scheduler, &Cancellation::never())
            .await
            .unwrap();
        listener.close(&scheduler).await.unwrap();
        peer.join().unwrap();
        scheduler.shutdown().await;
    });
}

#[test]
fn invalid_names_untrusted_certificates_and_alpn_mismatch_fail_without_plaintext_fallback() {
    let scheduler = native();
    block_on(async {
        for failure in ["wrong-name", "untrusted", "alpn", "invalid-name"] {
            let (mut client_config, server_config) = configs(false);
            if failure == "untrusted" {
                client_config = configs(false).0;
            }
            if failure == "alpn" {
                Arc::make_mut(&mut client_config).alpn_protocols = vec![b"other/1".to_vec()];
            }
            let server = TlsServerEndpoint::new(
                AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
                Acceptor::from_rustls(server_config),
            );
            let listener = server
                .bind(&scheduler, BindOptions::default(), &Cancellation::never())
                .await
                .unwrap()
                .remove(0);
            let address = scheduler.socket_local_address(listener.listener()).unwrap();
            let name = match failure {
                "wrong-name" => "different.test",
                "invalid-name" => "not a DNS name",
                _ => "localhost",
            };
            let client = TlsClientEndpoint::new(
                AddressEndpoint::new(address),
                Connector::from_rustls(client_config),
                name,
            );
            let (client_result, server_result) = zip(
                client.connect(&scheduler, &Cancellation::never()),
                listener.accept(&scheduler, &Cancellation::never()),
            )
            .await;
            let error = client_result.expect_err("authentication should fail");
            if failure == "invalid-name" {
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            } else {
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
                let OperationError::Io(error) = error else {
                    panic!("expected I/O-wrapped TLS error")
                };
                assert!(error.get_ref().unwrap().is::<rustls::Error>());
            }
            assert!(server_result.is_err());
            listener.close(&scheduler).await.unwrap();
        }
        scheduler.shutdown().await;
    });
}

#[test]
fn disabled_verification_still_checks_tls12_and_tls13_handshake_signatures() {
    let scheduler = native();
    block_on(async {
        for tls12 in [false, true] {
            let (_, server_config) = configs(tls12);
            let server = TlsServerEndpoint::new(
                AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
                Acceptor::from_rustls(server_config),
            );
            let listener = server
                .bind(&scheduler, BindOptions::default(), &Cancellation::never())
                .await
                .unwrap()
                .remove(0);
            let address = scheduler.socket_local_address(listener.listener()).unwrap();
            let mut client_config = rustls::ClientConfig::clone(
                &base_endpoint::tls::rustls::client_config(
                    &Configuration::new().with_verification(Verification::None),
                    provider(),
                )
                .unwrap(),
            );
            client_config.alpn_protocols = vec![b"test/1".to_vec()];
            // An untrusted certificate for another name is accepted.
            let client = TlsClientEndpoint::new(
                AddressEndpoint::new(address),
                Connector::from_rustls(Arc::new(client_config)),
                "unrelated.test",
            );
            let (client, accepted) = zip(
                client.connect(&scheduler, &Cancellation::never()),
                listener.accept(&scheduler, &Cancellation::never()),
            )
            .await;
            let mut client = client.unwrap();
            let (mut accepted, _) = accepted.unwrap();
            assert_eq!(
                client.rustls().protocol_version(),
                Some(if tls12 {
                    rustls::ProtocolVersion::TLSv1_2
                } else {
                    rustls::ProtocolVersion::TLSv1_3
                })
            );
            write_all(&mut accepted, &scheduler, b"signed").await;
            accepted
                .close(&scheduler, &Cancellation::never())
                .await
                .unwrap();
            assert_eq!(read_to_end(&mut client, &scheduler).await, b"signed");
            client
                .close(&scheduler, &Cancellation::never())
                .await
                .unwrap();
            listener.close(&scheduler).await.unwrap();
        }
        scheduler.shutdown().await;
    });
}

/// Presents a certificate with another identity's key, so its handshake signatures do not verify against the certificate.
#[derive(Debug)]
struct MismatchedKey(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for MismatchedKey {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[test]
fn disabled_verification_rejects_tls12_and_tls13_handshake_signatures_that_do_not_verify() {
    let scheduler = native();
    block_on(async {
        for tls12 in [false, true] {
            let (cert, _) = identity();
            let (_, other_key) = identity();
            let signing_key = provider()
                .key_provider
                .load_private_key(other_key.into())
                .unwrap();
            let versions = if tls12 {
                &[&rustls::version::TLS12][..]
            } else {
                &[&rustls::version::TLS13][..]
            };
            let server_config = ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(MismatchedKey(Arc::new(
                    rustls::sign::CertifiedKey::new(vec![cert], signing_key),
                ))));
            let server = TlsServerEndpoint::new(
                AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
                Acceptor::from_rustls(Arc::new(server_config)),
            );
            let listener = server
                .bind(&scheduler, BindOptions::default(), &Cancellation::never())
                .await
                .unwrap()
                .remove(0);
            let address = scheduler.socket_local_address(listener.listener()).unwrap();
            let client = TlsClientEndpoint::new(
                AddressEndpoint::new(address),
                Connector::new(&Configuration::new().with_verification(Verification::None))
                    .unwrap(),
                "localhost",
            );
            let (client_result, server_result) = zip(
                client.connect(&scheduler, &Cancellation::never()),
                listener.accept(&scheduler, &Cancellation::never()),
            )
            .await;
            let OperationError::Io(error) =
                client_result.expect_err("a signature that does not verify fails the handshake")
            else {
                panic!("expected an I/O-wrapped TLS error")
            };
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(
                matches!(
                    error.get_ref().unwrap().downcast_ref::<rustls::Error>(),
                    Some(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::BadSignature
                    ))
                ),
                "{error:?}"
            );
            assert!(server_result.is_err());
            listener.close(&scheduler).await.unwrap();
        }
        scheduler.shutdown().await;
    });
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn providers_built_from_a_configuration_default_to_aws_lc_rs_and_its_post_quantum_key_exchange() {
    assert_eq!(
        negotiated_key_exchange_group(),
        rustls::NamedGroup::X25519MLKEM768
    );
}

#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
#[test]
fn providers_built_from_a_configuration_default_to_ring_without_aws_lc_rs() {
    // ring offers no post-quantum key exchange, and a rustls server with ring prefers P-384, after a HelloRetryRequest when the client sent another share (design/tls-crypto-provider.md).
    assert_eq!(
        negotiated_key_exchange_group(),
        rustls::NamedGroup::secp384r1
    );
}

/// The key exchange that a connector and an acceptor built from configurations negotiate, as each side reports it.
fn negotiated_key_exchange_group() -> rustls::NamedGroup {
    let scheduler = native();
    block_on(async {
        let (cert, key) = identity();
        let certificate = Certificate::from_der(cert.as_ref().to_vec());
        let identity = Identity::new(
            vec![certificate.clone()],
            PrivateKey::from_der(KeyFormat::Pkcs8, key.secret_pkcs8_der().to_vec()),
        )
        .unwrap();
        let server = TlsServerEndpoint::new(
            AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
            Acceptor::new(&Configuration::new().with_identity(identity)).unwrap(),
        );
        let listener = server
            .bind(&scheduler, BindOptions::default(), &Cancellation::never())
            .await
            .unwrap()
            .remove(0);
        let address = scheduler.socket_local_address(listener.listener()).unwrap();
        let client =
            TlsClientEndpoint::new(
                AddressEndpoint::new(address),
                Connector::new(&Configuration::new().with_trust_store(
                    base_endpoint::tls::TrustStore::new(vec![certificate]).unwrap(),
                ))
                .unwrap(),
                "localhost",
            );
        let (client, accepted) = zip(
            client.connect(&scheduler, &Cancellation::never()),
            listener.accept(&scheduler, &Cancellation::never()),
        )
        .await;
        let client = client.unwrap();
        let (accepted, _) = accepted.unwrap();
        let group = client
            .rustls()
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        assert_eq!(
            accepted
                .rustls()
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            group
        );
        client.abort(&scheduler).await.unwrap();
        accepted.abort(&scheduler).await.unwrap();
        listener.close(&scheduler).await.unwrap();
        scheduler.shutdown().await;
        group
    })
}

#[test]
fn configurations_compile_only_for_providers_that_support_a_safe_protocol_version() {
    let (cert, key) = identity();
    let identity = Identity::new(
        vec![Certificate::from_der(cert.to_vec())],
        PrivateKey::from_der(KeyFormat::Pkcs8, key.secret_pkcs8_der().to_vec()),
    )
    .unwrap();
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: Vec::new(),
        ..crypto::provider()
    });
    let configuration = Configuration::new()
        .with_identity(identity)
        .with_verification(Verification::None);
    for error in [
        base_endpoint::tls::rustls::client_config(&configuration, provider.clone()).unwrap_err(),
        base_endpoint::tls::rustls::server_config(&configuration, provider).unwrap_err(),
    ] {
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.get_ref().unwrap().is::<rustls::Error>());
    }
}

#[test]
fn cancellation_during_client_handshake_closes_the_plain_transport() {
    let scheduler = native();
    block_on(async {
        let (client_config, _) = configs(false);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let cancellation = Cancellation::new();
        let cancel = cancellation.clone();
        let peer = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            assert!(socket.read(&mut [0; 4096]).unwrap() > 0);
            cancel.cancel();
            let mut remaining = Vec::new();
            socket.read_to_end(&mut remaining).unwrap();
        });
        let client = TlsClientEndpoint::new(
            AddressEndpoint::new(address),
            Connector::from_rustls(client_config),
            "localhost",
        );
        assert!(matches!(
            client.connect(&scheduler, &cancellation).await,
            Err(OperationError::Cancelled(_))
        ));
        peer.join().unwrap();
        scheduler.shutdown().await;
    });
}

#[test]
fn precancelled_providers_close_consumed_transports() {
    let scheduler = native();
    block_on(async {
        for client in [false, true] {
            let (client_config, server_config) = configs(false);
            let endpoint = AddressEndpoint::new("127.0.0.1:0".parse().unwrap());
            let listener = endpoint
                .bind(&scheduler, BindOptions::default(), &Cancellation::never())
                .await
                .unwrap()
                .remove(0);
            let address = scheduler.socket_local_address(&listener).unwrap();
            let socket = AddressEndpoint::new(address)
                .connect(&scheduler, &Cancellation::never())
                .await
                .unwrap();
            let (peer, _) = scheduler
                .socket_accept(&listener, &Cancellation::never())
                .await
                .unwrap();
            let cancellation = Cancellation::new();
            cancellation.cancel();
            let result = if client {
                Connector::from_rustls(client_config)
                    .connect(&scheduler, socket, "localhost", &cancellation)
                    .await
            } else {
                Acceptor::from_rustls(server_config)
                    .accept(&scheduler, socket, &cancellation)
                    .await
            };
            assert!(matches!(result, Err(OperationError::Cancelled(_))));
            let mut reader = scheduler.socket_stream_reader(&peer).unwrap();
            assert_eq!(
                reader
                    .read_into(&mut [0], &Cancellation::never())
                    .await
                    .unwrap(),
                0
            );
            reader.close().await.unwrap();
            drop(reader);
            scheduler.socket_close(peer).await.unwrap();
            scheduler.socket_close(listener).await.unwrap();
        }
        scheduler.shutdown().await;
    });
}

#[test]
fn cancelled_stream_operations_and_close_preserve_cancellation_and_close_the_transport() {
    let scheduler = native();
    block_on(async {
        let (client_config, server_config) = configs(false);
        let server = TlsServerEndpoint::new(
            AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
            Acceptor::from_rustls(server_config),
        );
        let listener = server
            .bind(&scheduler, BindOptions::default(), &Cancellation::never())
            .await
            .unwrap()
            .remove(0);
        let address = scheduler.socket_local_address(listener.listener()).unwrap();
        let client = TlsClientEndpoint::new(
            AddressEndpoint::new(address),
            Connector::from_rustls(client_config),
            "localhost",
        );
        let server_work = async {
            let (mut connection, _) = listener
                .accept(&scheduler, &Cancellation::never())
                .await
                .unwrap();
            // An abort with unread TLS records may reset TCP rather than
            // delivering a clean transport EOF; Windows can report the reset
            // as an aborted connection. None of these is TLS close_notify.
            let kind = connection
                .read(&scheduler, &mut [0], &Cancellation::never())
                .await
                .unwrap_err()
                .kind();
            assert!(
                matches!(
                    kind,
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ),
                "unexpected error kind {kind:?}"
            );
            TlsStream::abort(connection, &scheduler).await.unwrap();
            listener.close(&scheduler).await.unwrap();
        };
        let client_work = async {
            let mut connection = client
                .connect(&scheduler, &Cancellation::never())
                .await
                .unwrap();
            let cancellation = Cancellation::new();
            cancellation.cancel();
            assert!(matches!(
                connection.read(&scheduler, &mut [0], &cancellation).await,
                Err(OperationError::Cancelled(_))
            ));
            assert!(matches!(
                connection.write(&scheduler, b"data", &cancellation).await,
                Err(OperationError::Cancelled(_))
            ));
            assert!(matches!(
                connection.flush(&scheduler, &cancellation).await,
                Err(OperationError::Cancelled(_))
            ));
            assert!(matches!(
                TlsStream::shutdown(&mut connection, &scheduler, &cancellation).await,
                Err(OperationError::Cancelled(_))
            ));
            assert!(matches!(
                TlsStream::close(connection, &scheduler, &cancellation).await,
                Err(OperationError::Cancelled(_))
            ));
        };
        zip(server_work, client_work).await;
        scheduler.shutdown().await;
    });
}

#[test]
fn server_handshake_reports_eof_and_handles_cancellation_while_waiting_for_client_finished() {
    let scheduler = native();
    block_on(async {
        for cancel in [false, true] {
            let (client_config, server_config) = configs(false);
            let server = TlsServerEndpoint::new(
                AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
                Acceptor::from_rustls(server_config),
            );
            let listener = server
                .bind(&scheduler, BindOptions::default(), &Cancellation::never())
                .await
                .unwrap()
                .remove(0);
            let address = scheduler.socket_local_address(listener.listener()).unwrap();
            let cancellation = Cancellation::new();
            let signal = cancellation.clone();
            let peer = std::thread::spawn(move || {
                let mut socket =
                    TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
                if cancel {
                    socket
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut state = rustls::ClientConnection::new(
                        client_config,
                        ServerName::try_from("localhost").unwrap(),
                    )
                    .unwrap();
                    while state.wants_write() {
                        state.write_tls(&mut socket).unwrap();
                    }
                    assert!(socket.read(&mut [0; 4096]).unwrap() > 0);
                    signal.cancel();
                    socket.read_to_end(&mut Vec::new()).unwrap();
                }
            });
            let error = listener
                .accept(&scheduler, &cancellation)
                .await
                .err()
                .unwrap();
            if cancel {
                assert!(matches!(error, OperationError::Cancelled(_)));
            } else {
                assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
            }
            listener.close(&scheduler).await.unwrap();
            peer.join().unwrap();
        }
        scheduler.shutdown().await;
    });
}

#[test]
fn supplied_rustls_configuration_supports_mutual_tls_and_no_alpn() {
    let scheduler = native();
    block_on(async {
        let (server_cert, server_key) = identity();
        let (client_cert, client_key) = identity();
        let mut client_roots = RootCertStore::empty();
        client_roots.add(server_cert.clone()).unwrap();
        let client_config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(client_roots)
            .with_client_auth_cert(vec![client_cert.clone()], client_key.into())
            .unwrap();
        let mut server_roots = RootCertStore::empty();
        server_roots.add(client_cert).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(server_roots),
            provider(),
        )
        .build()
        .unwrap();
        let server_config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server_cert], server_key.into())
            .unwrap();
        let server = TlsServerEndpoint::new(
            AddressEndpoint::new("127.0.0.1:0".parse().unwrap()),
            Acceptor::from_rustls(Arc::new(server_config)),
        );
        let listener = server
            .bind(&scheduler, BindOptions::default(), &Cancellation::never())
            .await
            .unwrap()
            .remove(0);
        let address = scheduler.socket_local_address(listener.listener()).unwrap();
        let client = TlsClientEndpoint::new(
            AddressEndpoint::new(address),
            Connector::from_rustls(Arc::new(client_config)),
            "localhost",
        );
        let server_work = async {
            let (mut connection, _) = listener
                .accept(&scheduler, &Cancellation::never())
                .await
                .unwrap();
            assert_eq!(connection.peer_certificates().len(), 1);
            assert_eq!(connection.negotiated_protocol(), None);
            write_all(&mut connection, &scheduler, b"mTLS").await;
            TlsStream::close(connection, &scheduler, &Cancellation::never())
                .await
                .unwrap();
            listener.close(&scheduler).await.unwrap();
        };
        let client_work = async {
            let mut connection = client
                .connect(&scheduler, &Cancellation::never())
                .await
                .unwrap();
            assert_eq!(connection.negotiated_protocol(), None);
            assert_eq!(read_to_end(&mut connection, &scheduler).await, b"mTLS");
            TlsStream::abort(connection, &scheduler).await.unwrap();
        };
        zip(server_work, client_work).await;
        scheduler.shutdown().await;
    });
}

#[test]
fn duplex_stream_interoperates_with_blocking_peer_under_backpressure() {
    use base_endpoint::stream::{ReadableStream, WritableStream};
    let scheduler = native();
    block_on(async {
        for tls12 in [false, true] {
            let (client_config, server_config) = configs(tls12);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let peer = std::thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut stream = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(server_config).unwrap(),
                    socket,
                );
                let mut remaining = 1024 * 1024;
                let mut buffer = [0; 4096];
                while remaining != 0 {
                    let count = stream.read(&mut buffer).unwrap();
                    assert_ne!(count, 0);
                    assert!(buffer[..count].iter().all(|byte| *byte == b'x'));
                    remaining -= count;
                    stream.write_all(&buffer[..count]).unwrap();
                    stream.flush().unwrap();
                }
                let mut extra = [0];
                assert_eq!(stream.read(&mut extra).unwrap(), 0);
                stream.conn.send_close_notify();
                stream.flush().unwrap();
            });
            scheduler
                .timeout(Duration::from_secs(15), async {
                    let endpoint = TlsClientEndpoint::new(
                        AddressEndpoint::new(address),
                        Connector::from_rustls(client_config),
                        "localhost",
                    );
                    let connection = endpoint
                        .connect(&scheduler, &Cancellation::never())
                        .await
                        .unwrap();
                    connection
                        .with_duplex(
                            &scheduler,
                            &Cancellation::never(),
                            |mut reader, mut writer| async move {
                                let send = async {
                                    let data = vec![b'x'; 1024 * 1024];
                                    let mut remaining = data.as_slice();
                                    while !remaining.is_empty() {
                                        // Two slices at a time, which rustls
                                        // takes as one write.
                                        let (first, second) =
                                            remaining.split_at(remaining.len() / 2);
                                        let slices = [
                                            std::io::IoSlice::new(first),
                                            std::io::IoSlice::new(second),
                                        ];
                                        let count = writer
                                            .write_vectored(&slices, &Cancellation::never())
                                            .await?;
                                        assert_ne!(count, 0);
                                        remaining = &remaining[count..];
                                    }
                                    writer.flush(&Cancellation::never()).await
                                };
                                let receive = async {
                                    let mut total = 0;
                                    let mut buffer = [0; 997];
                                    while total != 1024 * 1024 {
                                        let count = reader
                                            .read_into(&mut buffer, &Cancellation::never())
                                            .await?;
                                        assert_ne!(count, 0);
                                        assert!(buffer[..count].iter().all(|byte| *byte == b'x'));
                                        total += count;
                                    }
                                    Ok::<_, OperationError>(())
                                };
                                let (sent, received) = zip(send, receive).await;
                                sent?;
                                received
                            },
                        )
                        .await
                        .unwrap();
                })
                .await
                .unwrap();
            peer.join().unwrap();
        }
        scheduler.shutdown().await;
    });
}

#[test]
fn duplex_io_runs_without_polling_its_supervisor() {
    use base_endpoint::stream::{ReadableStream, WritableStream};
    use futures_lite::future::poll_once;
    use std::sync::Mutex;

    let scheduler = native();
    block_on(async {
        for tls12 in [false, true] {
            let (client_config, server_config) = configs(tls12);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let peer = std::thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut stream = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(server_config).unwrap(),
                    socket,
                );
                let mut data = vec![0; 256 * 1024];
                stream.read_exact(&mut data).unwrap();
                assert!(data.iter().all(|byte| *byte == b'x'));
                stream.write_all(&data).unwrap();
                stream.conn.send_close_notify();
                stream.flush().unwrap();
                assert_eq!(stream.read(&mut [0]).unwrap(), 0);
            });
            scheduler
                .timeout(Duration::from_secs(15), async {
                    let cancel = Cancellation::never();
                    let connection = TlsClientEndpoint::new(
                        AddressEndpoint::new(address),
                        Connector::from_rustls(client_config),
                        "localhost",
                    )
                    .connect(&scheduler, &cancel)
                    .await
                    .unwrap();
                    let handles = Mutex::new(None);
                    let done = Cancellation::new();
                    let slot = &handles;
                    let finished = &done;
                    let mut supervised = Box::pin(connection.with_duplex(
                        &scheduler,
                        &cancel,
                        move |reader, writer| async move {
                            *slot.lock().unwrap() = Some((reader, writer));
                            finished.cancelled().await;
                            Ok::<_, OperationError>(())
                        },
                    ));
                    assert!(poll_once(&mut supervised).await.is_none());
                    let (mut reader, mut writer) = handles.lock().unwrap().take().unwrap();
                    // Freeze supervision after setup. Both directions must
                    // drive retained transport state in this calling context.
                    let data = vec![b'x'; 256 * 1024];
                    let mut remaining = data.as_slice();
                    while !remaining.is_empty() {
                        let count = writer.write(remaining, &cancel).await.unwrap();
                        assert_ne!(count, 0);
                        remaining = &remaining[count..];
                    }
                    writer.flush(&cancel).await.unwrap();
                    let mut echoed = 0;
                    let mut buffer = [0; 997];
                    loop {
                        let count = reader.read_into(&mut buffer, &cancel).await.unwrap();
                        if count == 0 {
                            break;
                        }
                        assert!(buffer[..count].iter().all(|byte| *byte == b'x'));
                        echoed += count;
                    }
                    assert_eq!(echoed, data.len());
                    drop(writer);
                    drop(reader);
                    done.cancel();
                    supervised.await.unwrap();
                })
                .await
                .unwrap();
            peer.join().unwrap();
        }
        scheduler.shutdown().await;
    });
}

#[test]
fn duplex_lifetime_cancellation_wakes_a_read_with_an_independent_signal() {
    use base_endpoint::stream::ReadableStream;
    let scheduler = native();
    let (client_config, server_config) = configs(false);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut stream = rustls::StreamOwned::new(
            rustls::ServerConnection::new(server_config).unwrap(),
            socket,
        );
        let mut byte = [0];
        assert!(matches!(stream.read(&mut byte), Ok(0) | Err(_)));
    });
    block_on(async {
        scheduler
            .timeout(Duration::from_secs(15), async {
                let endpoint = TlsClientEndpoint::new(
                    AddressEndpoint::new(address),
                    Connector::from_rustls(client_config),
                    "localhost",
                );
                let connection = endpoint
                    .connect(&scheduler, &Cancellation::never())
                    .await
                    .unwrap();
                let lifetime = Cancellation::new();
                let operation = connection.with_duplex(
                    &scheduler,
                    &lifetime,
                    |mut reader, _writer| async move {
                        reader.read_into(&mut [0], &Cancellation::never()).await
                    },
                );
                let cancel = async {
                    futures_lite::future::yield_now().await;
                    lifetime.cancel();
                };
                let (result, ()) = zip(operation, cancel).await;
                assert!(matches!(result, Err(OperationError::Cancelled(_))));
            })
            .await
            .unwrap();
        scheduler.shutdown().await;
    });
    peer.join().unwrap();
}

#[test]
fn duplex_input_reports_tls_truncation_after_consuming_authenticated_plaintext() {
    use base_endpoint::stream::ReadableStream;
    let scheduler = native();
    let (client_config, server_config) = configs(false);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut stream = rustls::StreamOwned::new(
            rustls::ServerConnection::new(server_config).unwrap(),
            socket,
        );
        stream.write_all(b"abc").unwrap();
        stream.flush().unwrap();
        // Drop TCP without the authenticated TLS closure.
    });
    block_on(async {
        scheduler.timeout(Duration::from_secs(15), async {
            let endpoint = TlsClientEndpoint::new(AddressEndpoint::new(address), Connector::from_rustls(client_config), "localhost");
            let connection = endpoint.connect(&scheduler, &Cancellation::never()).await.unwrap();
            connection.with_duplex(&scheduler, &Cancellation::never(), |mut reader, _writer| async move {
                let mut data = [0; 3];
                let mut offset = 0;
                while offset != data.len() { offset += reader.read_into(&mut data[offset..], &Cancellation::never()).await?; }
                assert_eq!(&data, b"abc");
                let error = reader.read_into(&mut [0], &Cancellation::never()).await.unwrap_err();
                assert!(matches!(&error, OperationError::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof));
                assert_rustls_truncation(&error);
                Err::<(), OperationError>(std::io::Error::other("expected truncation").into())
            }).await.unwrap_err();
        }).await.unwrap();
        scheduler.shutdown().await;
    });
    peer.join().unwrap();
}

#[test]
fn duplex_immediate_reads_reach_the_transport_without_waiting() {
    use base_endpoint::stream::ReadableStream;
    use base_scheduler::Spawn;
    // One worker, kept busy below, publishes no readiness to the receive lane.
    let scheduler = NativeScheduler::with_options(NativeOptions {
        worker_count: 1,
        ..Default::default()
    })
    .unwrap();
    let (client_config, server_config) = configs(false);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (proceed, next) = std::sync::mpsc::channel::<()>();
    let peer = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut stream = rustls::StreamOwned::new(
            rustls::ServerConnection::new(server_config).unwrap(),
            socket,
        );
        stream.write_all(b"a").unwrap();
        stream.flush().unwrap();
        next.recv().unwrap();
        stream.write_all(b"b").unwrap();
        stream.flush().unwrap();
        next.recv().unwrap();
        stream.conn.send_close_notify();
        stream.flush().unwrap();
    });
    // Retry without yielding, so only immediate reads can drive the receive lane.
    fn attempt(
        mut read: impl FnMut() -> std::io::Result<usize>,
        patience: Duration,
    ) -> std::io::Result<usize> {
        let start = std::time::Instant::now();
        loop {
            let result = read();
            let waiting =
                matches!(&result, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock);
            if !waiting || start.elapsed() >= patience {
                return result;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let delivery = Duration::from_secs(10);
    block_on(async {
        scheduler
            .timeout(Duration::from_secs(15), async {
                let endpoint = TlsClientEndpoint::new(
                    AddressEndpoint::new(address),
                    Connector::from_rustls(client_config),
                    "localhost",
                );
                let connection = endpoint
                    .connect(&scheduler, &Cancellation::never())
                    .await
                    .unwrap();
                let scheduler = &scheduler;
                connection
                    .with_duplex(
                        scheduler,
                        &Cancellation::never(),
                        |mut reader, _writer| async move {
                            let mut data = [0; 4];
                            assert_eq!(
                                reader.read_into(&mut data, &Cancellation::never()).await?,
                                1
                            );
                            assert_eq!(&data[..1], b"a");
                            let (started, busy) = std::sync::mpsc::channel();
                            let (release, released) = std::sync::mpsc::channel::<()>();
                            let task = scheduler
                                .spawn(async move {
                                    started.send(()).unwrap();
                                    released.recv().unwrap();
                                })
                                .unwrap();
                            busy.recv_timeout(Duration::from_secs(10)).unwrap();
                            let quiet = attempt(
                                || reader.try_read_into(&mut data),
                                Duration::from_millis(5),
                            );
                            assert_eq!(quiet.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
                            proceed.send(()).unwrap();
                            assert_eq!(attempt(|| reader.try_read_into(&mut data), delivery)?, 1);
                            assert_eq!(&data[..1], b"b");
                            proceed.send(()).unwrap();
                            assert_eq!(attempt(|| reader.try_read_into(&mut data), delivery)?, 0);
                            release.send(()).unwrap();
                            task.await.unwrap();
                            assert_eq!(
                                reader.read_into(&mut data, &Cancellation::never()).await?,
                                0
                            );
                            ReadableStream::close(&mut reader).await?;
                            assert_eq!(reader.try_read_into(&mut data)?, 0);
                            Ok::<(), OperationError>(())
                        },
                    )
                    .await
                    .unwrap();
            })
            .await
            .unwrap();
        scheduler.shutdown().await;
    });
    peer.join().unwrap();
}

// The client sends `size` bytes and finishes its output; the peer reads them,
// then close_notify and the end of the stream, then replies.
fn finish_round_trip(tls12: bool, size: usize) {
    use base_endpoint::stream::{ReadableStream, WritableStream};
    let scheduler = native();
    let (client_config, server_config) = configs(tls12);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut stream = rustls::StreamOwned::new(
            rustls::ServerConnection::new(server_config).unwrap(),
            socket,
        );
        // Read slowly, so large output waits on the transport.
        std::thread::sleep(Duration::from_millis(100));
        let mut input = Vec::new();
        stream.read_to_end(&mut input).unwrap();
        assert_eq!(input.len(), size);
        assert!(input.iter().all(|byte| *byte == 0x5a));
        let mut tcp = [0; 1];
        assert_eq!(stream.sock.read(&mut tcp).unwrap(), 0);
        // The client still reads after ending its output.
        stream.write_all(b"reply").unwrap();
        stream.conn.send_close_notify();
        stream.flush().unwrap();
    });
    block_on(async {
        scheduler
            .timeout(Duration::from_secs(15), async {
                let endpoint = TlsClientEndpoint::new(
                    AddressEndpoint::new(address),
                    Connector::from_rustls(client_config),
                    "localhost",
                );
                let connection = endpoint
                    .connect(&scheduler, &Cancellation::never())
                    .await
                    .unwrap();
                connection
                    .with_duplex(
                        &scheduler,
                        &Cancellation::never(),
                        |mut reader, mut writer| async move {
                            let never = Cancellation::never();
                            let payload = vec![0x5a; size];
                            let (first, last) = payload.split_at(size - 1);
                            let mut data = first;
                            while !data.is_empty() {
                                data = &data[writer.write(data, &never).await?..];
                            }
                            // A call already cancelled changes nothing, so output continues.
                            let cancelled = Cancellation::new();
                            cancelled.cancel();
                            assert!(matches!(
                                writer.finish(&cancelled).await,
                                Err(OperationError::Cancelled(_))
                            ));
                            assert_eq!(writer.write(last, &never).await?, 1);
                            writer.finish(&never).await?;
                            // Finishing again reports the same half-close.
                            writer.finish(&never).await?;
                            assert!(writer.write(b"more", &never).await.is_err());
                            let mut input = Vec::new();
                            let mut buffer = [0; 16];
                            loop {
                                let count = reader.read_into(&mut buffer, &never).await?;
                                if count == 0 {
                                    break;
                                }
                                input.extend_from_slice(&buffer[..count]);
                            }
                            assert_eq!(&input, b"reply");
                            Ok::<(), OperationError>(())
                        },
                    )
                    .await
                    .unwrap();
            })
            .await
            .unwrap();
        scheduler.shutdown().await;
    });
    peer.join().unwrap();
}

#[test]
fn duplex_finish_sends_close_notify_and_ends_output_while_input_continues() {
    for tls12 in [false, true] {
        finish_round_trip(tls12, 7);
        finish_round_trip(tls12, 4 << 20);
    }
}

#[test]
fn duplex_finish_after_the_peer_has_closed_delivers_the_reply() {
    use base_endpoint::stream::{ReadableStream, WritableStream};
    for tls12 in [false, true] {
        let scheduler = native();
        let (client_config, server_config) = configs(tls12);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut stream = rustls::StreamOwned::new(
                rustls::ServerConnection::new(server_config).unwrap(),
                socket,
            );
            stream.write_all(b"request").unwrap();
            stream.conn.send_close_notify();
            stream.flush().unwrap();
            stream.sock.shutdown(std::net::Shutdown::Write).unwrap();
            let mut input = Vec::new();
            stream.read_to_end(&mut input).unwrap();
            assert_eq!(&input, b"reply");
            let mut tcp = [0; 1];
            assert_eq!(stream.sock.read(&mut tcp).unwrap(), 0);
        });
        block_on(async {
            scheduler
                .timeout(Duration::from_secs(15), async {
                    let endpoint = TlsClientEndpoint::new(
                        AddressEndpoint::new(address),
                        Connector::from_rustls(client_config),
                        "localhost",
                    );
                    let connection = endpoint
                        .connect(&scheduler, &Cancellation::never())
                        .await
                        .unwrap();
                    connection
                        .with_duplex(
                            &scheduler,
                            &Cancellation::never(),
                            |mut reader, mut writer| async move {
                                let never = Cancellation::never();
                                let mut input = Vec::new();
                                let mut buffer = [0; 16];
                                loop {
                                    let count = reader.read_into(&mut buffer, &never).await?;
                                    if count == 0 {
                                        break;
                                    }
                                    input.extend_from_slice(&buffer[..count]);
                                }
                                assert_eq!(&input, b"request");
                                assert_eq!(writer.write(b"reply", &never).await?, 5);
                                writer.finish(&never).await?;
                                Ok::<(), OperationError>(())
                            },
                        )
                        .await
                        .unwrap();
                })
                .await
                .unwrap();
            scheduler.shutdown().await;
        });
        peer.join().unwrap();
    }
}
