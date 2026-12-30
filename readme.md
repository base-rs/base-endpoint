# `base-endpoint`

Reusable descriptions of how to connect and bind, inspired by Ruby's [IO::Endpoint](https://github.com/socketry/io-endpoint). Application code depends on endpoint contracts, while endpoint implementations handle resolution, socket creation, optional TLS and establishment through explicit `base-scheduler` capabilities.

## Usage

Add the crate together with the scheduler interface it uses:

```sh
cargo add base-endpoint base-scheduler
```

The API is experimental. This example binds a loopback listener and connects to it with the Native scheduler; add it with `cargo add base-scheduler-native` to run it:

```rust
use base_endpoint::{BindEndpoint, BindOptions, ConnectEndpoint, HostEndpoint};
use base_scheduler::{Cancellation, OperationError, SocketAccept, SocketClose, SocketLocalAddress};
use base_scheduler_native::NativeScheduler;

fn main() -> Result<(), OperationError> {
    let scheduler = NativeScheduler::new()?;
    scheduler.block_on(async {
        let cancellation = Cancellation::never();

        let listeners = HostEndpoint::new("127.0.0.1", 0)
            .bind(&scheduler, BindOptions::default(), &cancellation).await?;
        let port = scheduler.socket_local_address(&listeners[0])?.port();
        let client = HostEndpoint::new("127.0.0.1", port)
            .connect(&scheduler, &cancellation).await?;
        let (accepted, _peer) = scheduler.socket_accept(&listeners[0], &cancellation).await?;

        scheduler.socket_close(client).await?;
        scheduler.socket_close(accepted).await?;
        for listener in listeners {
            scheduler.socket_close(listener).await?;
        }
        scheduler.shutdown().await;
        Ok(())
    })
}
```

Consumers can depend only on the connection contract, without naming TCP, TLS or a runtime:

```rust
use base_endpoint::ConnectEndpoint;
use base_scheduler::{Cancellation, OperationResult};

async fn establish<S: Sync, E: ConnectEndpoint<S>>(
    scheduler: &S,
    endpoint: &E,
    cancellation: &Cancellation,
) -> OperationResult<E::Connection> {
    endpoint.connect(scheduler, cancellation).await
}
```

See the [API documentation](https://docs.rs/base-endpoint) for hostname resolution, composite fallback, binding, cancellation and cleanup, TLS configuration and composition, the default TLS provider behind the optional `tls` feature, whose crypto library the application chooses with the `aws-lc-rs` or `ring` feature or installs itself, and the plaintext stream contracts.

## Releasing

Prepare a release with `cargo bake cargo:release:patch` (or `minor`, `major`, or `bump --version X.Y.Z`) from a clean checkout of `main`; it bumps the version, commits, validates the candidate, and opens the pull request. Merging the pull request releases it: GitHub Actions publishes the packages, tags the commit, and creates the matching GitHub Release from `releases.md`. Follow the shared [Releasing skill](https://github.com/base-rs/base-project/blob/main/context/releasing.md) for the standard process.

## Releases

<!-- bake-readme:releases:start -->

See [releases.md](releases.md) for the full release history.

### v0.9.0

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

### v0.8.0

**Breaking changes**

- `tls::rustls::{RustlsConnector, RustlsAcceptor, RustlsConnection, EncryptedSocketStreamReader, EncryptedSocketStreamWriter}` are now `tls::{Connector, Acceptor, Connection, EncryptedSocketStreamReader, EncryptedSocketStreamWriter}`, and the traits `TlsConnector` and `TlsAcceptor` are now `TlsConnect` and `TlsAccept`; rename them where they are used. ([#36](https://github.com/base-rs/base-endpoint/pull/36))
- `Connector::new` and `Acceptor::new` now take a `&Configuration`. To keep passing a rustls `Arc<ClientConfig>` or `Arc<ServerConfig>`, call `from_rustls` instead, with the `rustls` feature. ([#36](https://github.com/base-rs/base-endpoint/pull/36))
- the `rustls` feature now only adds rustls's types and turns on the new `tls` feature, which supplies the provider. Depend on `tls` unless you need rustls's types. With `rustls`, `tls::rustls` now re-exports the rustls crate, plus `client_config` and `server_config`; import rustls items through it to match base-endpoint's rustls version, which is now at least 0.23.49. ([#36](https://github.com/base-rs/base-endpoint/pull/36))
- `TlsSession` requires `peer_certificates`, and `TlsStream` requires the new supertrait `TlsTransport`, so other implementations must add them; since `peer_certificates` returns `impl ExactSizeIterator`, `dyn TlsSession` is no longer possible, so code using it must become generic. The inherent `socket()` is now `transport()`, also available through `TlsTransport`, and the inherent `peer_certificates()` is now `TlsSession::peer_certificates()`, which yields each certificate's DER bytes. `Debug` output for the providers and connections no longer shows rustls's internals. ([#36](https://github.com/base-rs/base-endpoint/pull/36))
- the default crypto provider is aws-lc-rs instead of ring. Builds need a C compiler, as before, and produce larger binaries; the first random draw in a process seeds aws-lc's generator, which takes about 16 ms of CPU once unless the application builds with `AWS_LC_SYS_NO_JITTER_ENTROPY=1`. If another crate in the same build turns on rustls's `ring` feature, rustls's `ClientConfig::builder()` and `ServerConfig::builder()` panic; name the provider with `builder_with_provider`, or move that crate to rustls's `aws_lc_rs` feature. base-endpoint no longer turns on rustls's `ring` feature, so code that uses `rustls::crypto::ring` must turn that feature on itself. To keep ring, install it with `CryptoProvider::install_default` before building a connector or acceptor. ([#36](https://github.com/base-rs/base-endpoint/pull/36))

**Changes**

- Configure and run TLS without naming its implementation, through `tls::Connector`, `tls::Acceptor`, `Configuration` and the new `TlsDuplex` trait, with aws-lc-rs as the default crypto provider. ([#36](https://github.com/base-rs/base-endpoint/pull/36))

### v0.7.0

**Breaking changes**

- base-endpoint requires base-scheduler 0.9, and base-scheduler-native and base-scheduler-tokio 0.9 for its tests, and its endpoints, connections and TLS take and return base-scheduler 0.9's types, so a crate using base-scheduler directly moves to 0.9 with it; base-scheduler 0.9.0's release notes describe its changes. ([#34](https://github.com/base-rs/base-endpoint/pull/34))

**Changes**

- Require base-scheduler 0.9, whose pools and owned reads hand out base-buffer 0.5's `OwnedBuffer`. ([#34](https://github.com/base-rs/base-endpoint/pull/34))

<!-- bake-readme:releases:end -->

## See Also

- [base-scheduler](https://github.com/base-rs/base-scheduler) supplies the socket, stream and cancellation capabilities that endpoints use.

## Contributing

Please open an issue or pull request on [GitHub](https://github.com/base-rs/base-endpoint).
