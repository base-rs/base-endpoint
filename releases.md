# Releases

## v0.9.0

**Breaking changes**

- base-endpoint requires base-scheduler 0.10, and base-scheduler-native and base-scheduler-tokio 0.10 for its tests, and its endpoints, connections and TLS take and return base-scheduler 0.10's types, so a crate using base-scheduler directly moves to 0.10 with it; base-scheduler 0.10.0's release notes describe its changes. ([#46](https://github.com/base-rs/base-endpoint/pull/46))
- `tls` and `rustls` no longer choose a crypto library. Turn on base-endpoint's `aws-lc-rs` feature (the previous default) or `ring`, or install a provider with rustls's `CryptoProvider::install_default` before building a connector or acceptor; otherwise `Connector::new` and `Acceptor::new` return `io::ErrorKind::Unsupported`, and rustls's own `ClientConfig::builder` and `ServerConfig::builder` panic, as they do when rustls has no provider. Only base-endpoint's own features count: turning on rustls's `aws_lc_rs` through another dependency builds the library but does not select it, unless something installs it as the process default first, as rustls's `builder` functions do. Code that names `tls::rustls::crypto::aws_lc_rs` through the re-export no longer compiles unless something turns on that rustls feature, and compiles as before with `aws-lc-rs`. Libraries should depend on `tls` alone and leave the choice to the application. ([#45](https://github.com/base-rs/base-endpoint/pull/45))

**Changes**

- Require base-scheduler 0.10, which reads and writes datagrams in batches, completes packet reads as closed after a read shutdown, and can keep Native tasks on their workers. ([#46](https://github.com/base-rs/base-endpoint/pull/46))
- Let the application choose the TLS crypto library, with `aws-lc-rs` and `ring` features, and compute QUIC Retry tags without one. ([#45](https://github.com/base-rs/base-endpoint/pull/45))
- Add `retry_integrity_tag` to `QuicConnect` and `QuicAccept`, which the default provider implements for QUIC versions 1 and 2. ([#44](https://github.com/base-rs/base-endpoint/pull/44))
- State the QUIC TLS interface's gap to aws-lc-rs as shares of instructions and of time, which differ. ([#43](https://github.com/base-rs/base-endpoint/pull/43))
- Add `tls::quic`, a provider-neutral TLS interface for QUIC whose packet and header keys are the provider's own types, implemented by the default `Connector` and `Acceptor`. ([#42](https://github.com/base-rs/base-endpoint/pull/42))
- Update base-project to 0.2.0, bake-cargo to 0.16.0, bake-test to 0.4.3 and bake to 0.30.1. ([#41](https://github.com/base-rs/base-endpoint/pull/41))
- Report a missing TLS close notification with rustls's own message, and stop requiring that `Debug` output and error text never name rustls. ([#40](https://github.com/base-rs/base-endpoint/pull/40))
- Remove the check that the `tls` feature's documentation never mentions rustls, since rustls need only stay replaceable. ([#39](https://github.com/base-rs/base-endpoint/pull/39))
- Publish each release when its pull request merges, using Bake Cargo 0.15.0. ([#38](https://github.com/base-rs/base-endpoint/pull/38))

## v0.8.0

**Breaking changes**

- `tls::rustls::{RustlsConnector, RustlsAcceptor, RustlsConnection, EncryptedSocketStreamReader, EncryptedSocketStreamWriter}` are now `tls::{Connector, Acceptor, Connection, EncryptedSocketStreamReader, EncryptedSocketStreamWriter}`, and the traits `TlsConnector` and `TlsAcceptor` are now `TlsConnect` and `TlsAccept`; rename them where they are used. ([#36](https://github.com/base-rs/base-endpoint/pull/36))
- `Connector::new` and `Acceptor::new` now take a `&Configuration`. To keep passing a rustls `Arc<ClientConfig>` or `Arc<ServerConfig>`, call `from_rustls` instead, with the `rustls` feature. ([#36](https://github.com/base-rs/base-endpoint/pull/36))
- the `rustls` feature now only adds rustls's types and turns on the new `tls` feature, which supplies the provider. Depend on `tls` unless you need rustls's types. With `rustls`, `tls::rustls` now re-exports the rustls crate, plus `client_config` and `server_config`; import rustls items through it to match base-endpoint's rustls version, which is now at least 0.23.49. ([#36](https://github.com/base-rs/base-endpoint/pull/36))
- `TlsSession` requires `peer_certificates`, and `TlsStream` requires the new supertrait `TlsTransport`, so other implementations must add them; since `peer_certificates` returns `impl ExactSizeIterator`, `dyn TlsSession` is no longer possible, so code using it must become generic. The inherent `socket()` is now `transport()`, also available through `TlsTransport`, and the inherent `peer_certificates()` is now `TlsSession::peer_certificates()`, which yields each certificate's DER bytes. `Debug` output for the providers and connections no longer shows rustls's internals. ([#36](https://github.com/base-rs/base-endpoint/pull/36))
- the default crypto provider is aws-lc-rs instead of ring. Builds need a C compiler, as before, and produce larger binaries; the first random draw in a process seeds aws-lc's generator, which takes about 16 ms of CPU once unless the application builds with `AWS_LC_SYS_NO_JITTER_ENTROPY=1`. If another crate in the same build turns on rustls's `ring` feature, rustls's `ClientConfig::builder()` and `ServerConfig::builder()` panic; name the provider with `builder_with_provider`, or move that crate to rustls's `aws_lc_rs` feature. base-endpoint no longer turns on rustls's `ring` feature, so code that uses `rustls::crypto::ring` must turn that feature on itself. To keep ring, install it with `CryptoProvider::install_default` before building a connector or acceptor. ([#36](https://github.com/base-rs/base-endpoint/pull/36))

**Changes**

- Configure and run TLS without naming its implementation, through `tls::Connector`, `tls::Acceptor`, `Configuration` and the new `TlsDuplex` trait, with aws-lc-rs as the default crypto provider. ([#36](https://github.com/base-rs/base-endpoint/pull/36))

## v0.7.0

**Breaking changes**

- base-endpoint requires base-scheduler 0.9, and base-scheduler-native and base-scheduler-tokio 0.9 for its tests, and its endpoints, connections and TLS take and return base-scheduler 0.9's types, so a crate using base-scheduler directly moves to 0.9 with it; base-scheduler 0.9.0's release notes describe its changes. ([#34](https://github.com/base-rs/base-endpoint/pull/34))

**Changes**

- Require base-scheduler 0.9, whose pools and owned reads hand out base-buffer 0.5's `OwnedBuffer`. ([#34](https://github.com/base-rs/base-endpoint/pull/34))

## v0.6.0

**Breaking changes**

- base-endpoint requires base-scheduler 0.8, and base-scheduler-native and base-scheduler-tokio 0.8 for its tests, and its endpoints, connections and TLS take and return base-scheduler 0.8's types, so a crate using base-scheduler directly moves to 0.8 with it; base-scheduler 0.8's release notes describe its changes. ([#32](https://github.com/base-rs/base-endpoint/pull/32))

**Changes**

- Require base-scheduler 0.8, whose owned-I/O traits and pool storage come from base-buffer 0.4. ([#32](https://github.com/base-rs/base-endpoint/pull/32))

## v0.5.0

**Breaking changes**

- base-endpoint now depends on base-scheduler 0.7, whose capability traits its interface is generic over, so callers must use base-scheduler 0.7 and its 0.7 backends as well. ([#30](https://github.com/base-rs/base-endpoint/pull/30))

**Changes**

- Move to base-scheduler 0.7, and rename the vectored write cap to SLICE_COUNT_LIMIT. ([#30](https://github.com/base-rs/base-endpoint/pull/30))
- Update bake to 0.30 and bake-cargo to 0.14. ([#29](https://github.com/base-rs/base-endpoint/pull/29))

## v0.4.4

- The rustls duplex's teardown now waits only for a `close_notify` it sends itself. When the writer has already queued one with `finish`, the application owns that wait: if it returns before the half-close completes, as a server does when its linger time passes with a client that has stopped reading, teardown cancels the lanes and closes the socket, discarding the ciphertext the socket has not accepted, which can include the end of earlier output, such as a response's tail, as well as `close_notify`, and `with_duplex` still reports the application's result. Previously teardown waited for that `close_notify` until it was delivered or the duplex's cancellation was cancelled. This narrows `finish`'s guarantee that an abandoned half-close completes in the background: it now does so only while the application runs, so an application that needs its output and `close_notify` delivered awaits `finish` to completion. The [design](design/tls-close-bound.md) records the options and decisions.
- Update yanked serde and pin-project-lite lockfile entries to releases that are not yanked. ([#27](https://github.com/base-rs/base-endpoint/pull/27))
- Bound the TLS duplex's close by its writer's finish, so that teardown does not wait again for a close_notify the application gave up on. ([#26](https://github.com/base-rs/base-endpoint/pull/26))

## v0.4.3

- Add `WritableStream::write_vectored`, which accepts a prefix of several slices' bytes in one transfer, as `writev` does, so that a writer can send data from several places, such as HTTP/1 chunk framing around a body's data, without copying it together or making a system call for each. Socket streams forward to the scheduler's vectored write, taking up to 1024 slices at a time, and the rustls duplex encrypts the slices as one write. The default writes the first nonempty slice.
- Declare Rust 1.88 as the minimum supported version in `rust-version`, the version the Bake development tooling requires: with an older version, Cargo's version-aware resolver selected two `bake` versions for the private task package, which then failed to build.
- Add WritableStream::write_vectored, so that a writer can send data from several places in one transfer. ([#24](https://github.com/base-rs/base-endpoint/pull/24))
- Update the task tooling to bake 0.25, bake-cargo 0.13.1, and base-project 0.1.16. ([#23](https://github.com/base-rs/base-endpoint/pull/23))
- Run tasks with bake::main(), which reports errors through base-console. ([#22](https://github.com/base-rs/base-endpoint/pull/22))
- Declare Rust 1.88 as the minimum supported version, as the Bake development tooling requires. ([#21](https://github.com/base-rs/base-endpoint/pull/21))

## v0.4.2

- Add `WritableStream::finish`, a half-close that delivers accepted output and tells the peer no more follows while input keeps working, so that a server can linger before closing instead of having unread input reset its last response. Socket streams shut down their write direction, and the rustls duplex sends `close_notify` and then does the same. This requires `base-scheduler` 0.6.6, for `SocketStreamWriter::shutdown_write`.

## v0.4.1

- Watch each TLS lane's cancellation, so its socket reads and writes share one registration rather than registering a listener for every record, which lowered client CPU per request over HTTPS by up to 3% in base-http's client benchmark. This requires `base-scheduler` 0.6.4, for `Cancellation::watch`. ([#15](https://github.com/base-rs/base-endpoint/pull/15))

## v0.4.0

- **Breaking:** depend on `base-scheduler 0.6`, whose capability traits appear in this crate's public API. This crate reads only streams and constructs no `SocketRecvResult`, so 0.6's packet ECN, including the new `SocketRecvResult::ecn` field, does not affect its streams or rustls connections.

## v0.3.0

- **Breaking:** depend on `base-scheduler 0.5`, whose capability traits appear in this crate's public API. This crate reads sockets only through `read_into` and `try_read_into`, whose contract 0.5 leaves unchanged, so the readiness rule that 0.5 extends to the other consuming reads does not affect its streams or rustls connections. `ReadableStream` has no vectored read, so it does not carry the scheduler's new `try_read_vectored`.

## v0.2.0

- **Breaking:** add the required `ReadableStream::try_read_into`, which attempts one read now without waiting. Scheduler stream readers forward it to `SocketStreamReader::try_read_into`, and the rustls duplex reader drives its receive lane to read the socket immediately. Implementations outside this crate must add it; wrappers should forward it.
- **Breaking:** depend on `base-scheduler 0.4`, whose capability traits appear in this crate's public API.

## v0.1.0

Initial release of the runtime-independent endpoints. Requires Rust 1.87 or later. The API is experimental.

- Provide separate `ConnectEndpoint` and `BindEndpoint` contracts, with associated connection and listener types, so consumers can abstract over establishment without a particular transport or runtime.
- Connect and bind TCP over IPv4 and IPv6 with `AddressEndpoint` and `HostEndpoint`. `CompositeEndpoint` composes any connect endpoints, and bind endpoints whose listeners the scheduler closes. Connection attempts fall back in order with fresh sockets and report the last error unless cancelled; binding is all-or-nothing and closes every socket it created on failure.
- Describe plaintext byte I/O with `stream::{ReadableStream, WritableStream}`, which scheduler stream handles implement directly.
- Wrap endpoints with TLS through `tls::{TlsClientEndpoint, TlsServerEndpoint, TlsListener}` over the `TlsConnector`, `TlsAcceptor` and `TlsStream` contracts. `TlsSession` reports the negotiated ALPN protocol, and a failed handshake leaves a `TlsListener` usable.
- With the `rustls` feature, provide `RustlsConnector`, `RustlsAcceptor` and `RustlsConnection`, with sequential reads and writes, `shutdown`, `close` and `abort`. `RustlsConnection::with_duplex` runs an application with independent encrypted reader and writer handles, spawns no task, and joins lane retirement and socket closure before returning. A transport failure while it sends `close_notify` is reported as that failure rather than as cancellation.
- Depend on the published `base-scheduler 0.3` interface; no concrete runtime is a production dependency.
