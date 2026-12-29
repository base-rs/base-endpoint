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

### v0.6.0

**Breaking changes**

- base-endpoint requires base-scheduler 0.8, and base-scheduler-native and base-scheduler-tokio 0.8 for its tests, and its endpoints, connections and TLS take and return base-scheduler 0.8's types, so a crate using base-scheduler directly moves to 0.8 with it; base-scheduler 0.8's release notes describe its changes. ([#32](https://github.com/base-rs/base-endpoint/pull/32))

**Changes**

- Require base-scheduler 0.8, whose owned-I/O traits and pool storage come from base-buffer 0.4. ([#32](https://github.com/base-rs/base-endpoint/pull/32))

<!-- bake-readme:releases:end -->

## See Also

- [base-scheduler](https://github.com/base-rs/base-scheduler) supplies the socket, stream and cancellation capabilities that endpoints use.

## Contributing

Please open an issue or pull request on [GitHub](https://github.com/base-rs/base-endpoint).
