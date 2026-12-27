# TLS Crypto Provider

## Requirement

`Connector::new` and `Acceptor::new` use the process default `CryptoProvider` if the application has installed one, and otherwise rustls's aws-lc-rs provider. They never install a process default and never panic, even when another crate in the same build turns on a second rustls provider feature: they call `builder_with_provider`, never `ClientConfig::builder` or `ServerConfig::builder`.

Every rustls dependency of this crate, development dependencies included, names the `aws_lc_rs` feature and never `ring`, so building this package alone compiles one crypto library. Code that names a provider names `rustls::crypto::aws_lc_rs`. Tests name their provider explicitly too: in workspace builds, the task tooling turns on rustls's `ring` feature through ureq, and with two provider features rustls cannot choose a default.

## Rationale

The user chose aws-lc-rs on 2026-12-27, after a trial build for `aarch64-linux-android` with the NDK's clang alone passed. rustls 0.23.48 deprecated its ring provider; aws-lc-rs has been rustls's own default since 0.23.0. aws-lc-rs puts the hybrid post-quantum key exchange X25519MLKEM768 first among its default groups. With ring, a rustls server prefers P-384, and so sends a HelloRetryRequest to clients that sent no P-384 share, as browsers do.

Measured on an AMD Ryzen 9 9950X3D with rustls 0.23.49 and aws-lc-sys 0.48.0, using `codegen-units = 1`, TLS 1.3, a P-256 certificate and each provider's default groups, counting `instructions:u` for a client and server in one process:

| | ring | aws-lc-rs |
|---|---|---|
| Full handshake, client and server | 23.4 M | 3.9 M |
| 1 KiB echo exchange over an established connection | 25.8 k | 24.6 k |
| Once per process, on the first random draw | — | 420 M, about 16 ms |

The once-per-process cost is aws-lc's seeding of its random generator from CPU jitter entropy. Later threads take about 2 µs each. A process that makes about 22 handshakes recovers it. An application that wants to avoid it can build with `AWS_LC_SYS_NO_JITTER_ENTROPY=1`, which seeds from the operating system instead; that is the application's choice, and this crate does not make it.

aws-lc-rs needs a C compiler, as ring does. An ordinary build on a target with pregenerated sources needs no CMake, which only FIPS, no-assembly, sanitizer and bindgen builds use, and x86-64 Windows needs no NASM. It makes binaries larger and clean builds longer.

## Scope

The provider that the `tls` feature's `Connector::new` and `Acceptor::new` choose. Not in scope: providers that applications pass to `from_rustls`, or that they install as the process default.

## Validation

- `tests/process_provider.rs` checks that building a connector and an acceptor installs no process default, then installs one and checks that both use it.
- Clippy with `-D warnings` rejects every rustls call that reads the process default and could panic, since rustls 0.23.49 deprecates them all: `ClientConfig::builder`, `ServerConfig::builder`, their `builder_with_protocol_versions`, and the `WebPkiServerVerifier` and `WebPkiClientVerifier` `builder`s.
- `cargo bake test:coverage` builds the workspace, where the task tooling turns on rustls's `ring` feature too, and runs `tests/configured_providers.rs`, which builds connectors and acceptors with `Connector::new` and `Acceptor::new`: they would panic there if they read the process default through rustls's builders.
- `tests/rustls.rs` checks that providers built with `Connector::new` and `Acceptor::new` negotiate X25519MLKEM768, which the ring provider does not offer.
- `cargo tree -e normal,build -i ring` on a consumer that depends only on this crate prints nothing.
