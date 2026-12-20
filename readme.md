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

See the [API documentation](https://docs.rs/base-endpoint) for hostname resolution, composite fallback, binding, cancellation and cleanup, TLS composition, the optional `rustls` provider, and the plaintext stream contracts.

## Releasing

Prepare a release with `cargo bake cargo:release:patch` (or `minor`, `major`, or `bump --version X.Y.Z`), which bumps the version, commits it with a `Release: vVERSION` trailer, validates it and opens the release pull request. After review and merge, GitHub Actions publishes the release when the configured `crates-io` environment approves it, then creates or updates the matching GitHub Release from `releases.md`. Follow the shared [Releasing skill](https://github.com/base-rs/base-project/blob/main/context/releasing.md) for the standard process.

## Releases

<!-- bake-readme:releases:start -->

See [releases.md](releases.md) for the full release history.

### v0.5.0

**Breaking changes**

- base-endpoint now depends on base-scheduler 0.7, whose capability traits its interface is generic over, so callers must use base-scheduler 0.7 and its 0.7 backends as well. ([#30](https://github.com/base-rs/base-endpoint/pull/30))

**Changes**

- Move to base-scheduler 0.7, and rename the vectored write cap to SLICE_COUNT_LIMIT. ([#30](https://github.com/base-rs/base-endpoint/pull/30))
- Update bake to 0.30 and bake-cargo to 0.14. ([#29](https://github.com/base-rs/base-endpoint/pull/29))

### v0.4.4

- The rustls duplex's teardown now waits only for a `close_notify` it sends itself. When the writer has already queued one with `finish`, the application owns that wait: if it returns before the half-close completes, as a server does when its linger time passes with a client that has stopped reading, teardown cancels the lanes and closes the socket, discarding the ciphertext the socket has not accepted, which can include the end of earlier output, such as a response's tail, as well as `close_notify`, and `with_duplex` still reports the application's result. Previously teardown waited for that `close_notify` until it was delivered or the duplex's cancellation was cancelled. This narrows `finish`'s guarantee that an abandoned half-close completes in the background: it now does so only while the application runs, so an application that needs its output and `close_notify` delivered awaits `finish` to completion. The [design](design/tls-close-bound.md) records the options and decisions.
- Update yanked serde and pin-project-lite lockfile entries to releases that are not yanked. ([#27](https://github.com/base-rs/base-endpoint/pull/27))
- Bound the TLS duplex's close by its writer's finish, so that teardown does not wait again for a close_notify the application gave up on. ([#26](https://github.com/base-rs/base-endpoint/pull/26))

### v0.4.3

- Add `WritableStream::write_vectored`, which accepts a prefix of several slices' bytes in one transfer, as `writev` does, so that a writer can send data from several places, such as HTTP/1 chunk framing around a body's data, without copying it together or making a system call for each. Socket streams forward to the scheduler's vectored write, taking up to 1024 slices at a time, and the rustls duplex encrypts the slices as one write. The default writes the first nonempty slice.
- Declare Rust 1.88 as the minimum supported version in `rust-version`, the version the Bake development tooling requires: with an older version, Cargo's version-aware resolver selected two `bake` versions for the private task package, which then failed to build.
- Add WritableStream::write_vectored, so that a writer can send data from several places in one transfer. ([#24](https://github.com/base-rs/base-endpoint/pull/24))
- Update the task tooling to bake 0.25, bake-cargo 0.13.1, and base-project 0.1.16. ([#23](https://github.com/base-rs/base-endpoint/pull/23))
- Run tasks with bake::main(), which reports errors through base-console. ([#22](https://github.com/base-rs/base-endpoint/pull/22))
- Declare Rust 1.88 as the minimum supported version, as the Bake development tooling requires. ([#21](https://github.com/base-rs/base-endpoint/pull/21))

<!-- bake-readme:releases:end -->

## See Also

- [base-scheduler](https://github.com/base-rs/base-scheduler) supplies the socket, stream and cancellation capabilities that endpoints use.

## Contributing

Please open an issue or pull request on [GitHub](https://github.com/base-rs/base-endpoint).
