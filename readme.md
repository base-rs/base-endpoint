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

See the [API documentation](https://docs.rs/base-endpoint) for hostname resolution, composite fallback, binding, cancellation and cleanup, TLS configuration and composition, the default TLS provider behind the optional `tls` feature, and the plaintext stream contracts.

## Releasing

Prepare a release with `cargo bake cargo:release:patch` (or `minor`, `major`, or `bump --version X.Y.Z`), which bumps the version, commits it with a `Release: vVERSION` trailer, validates it and opens the release pull request. After review and merge, GitHub Actions publishes the release when the configured `crates-io` environment approves it, then creates or updates the matching GitHub Release from `releases.md`. Follow the shared [Releasing skill](https://github.com/base-rs/base-project/blob/main/context/releasing.md) for the standard process.

## Releases

<!-- bake-readme:releases:start -->

See [releases.md](releases.md) for the full release history.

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

### v0.5.0

**Breaking changes**

- base-endpoint now depends on base-scheduler 0.7, whose capability traits its interface is generic over, so callers must use base-scheduler 0.7 and its 0.7 backends as well. ([#30](https://github.com/base-rs/base-endpoint/pull/30))

**Changes**

- Move to base-scheduler 0.7, and rename the vectored write cap to SLICE_COUNT_LIMIT. ([#30](https://github.com/base-rs/base-endpoint/pull/30))
- Update bake to 0.30 and bake-cargo to 0.14. ([#29](https://github.com/base-rs/base-endpoint/pull/29))

<!-- bake-readme:releases:end -->

## See Also

- [base-scheduler](https://github.com/base-rs/base-scheduler) supplies the socket, stream and cancellation capabilities that endpoints use.

## Contributing

Please open an issue or pull request on [GitHub](https://github.com/base-rs/base-endpoint).
