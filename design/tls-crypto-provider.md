# TLS Crypto Provider

## Requirement

The application chooses the crypto library. The `tls` feature builds none: this crate's dependencies, development dependencies included, name no crypto provider feature of rustls, quinn-proto or rcgen, and depend on no crypto library directly. Two features each build one and turn on `tls`: `aws-lc-rs` turns on rustls's `aws_lc_rs` feature, and `ring` turns on its `ring` feature, with the matching features of the development dependencies. So a build with `ring` alone compiles no aws-lc, a build with `aws-lc-rs` alone compiles no ring, and one with `tls` alone compiles neither.

`Connector::new` and `Acceptor::new` use the process default `CryptoProvider` if the application has installed one. Otherwise they use rustls's aws-lc-rs provider with the `aws-lc-rs` feature, and its ring provider with `ring` but not `aws-lc-rs`. With neither feature and no installed default, they return `Unsupported`, with a message naming both features and `CryptoProvider::install_default`. They never install a process default and never panic, even when another crate in the same build turns on a second rustls provider feature: they call `builder_with_provider`, never `ClientConfig::builder` or `ServerConfig::builder`.

Code that names a provider follows the same choice: aws-lc-rs if its feature is on, otherwise ring. Tests name their provider explicitly, through `tls::test_crypto` within the crate and `tests/crypto` for the integration tests: in workspace builds, the task tooling turns on rustls's `ring` feature through ureq, and with two provider features rustls cannot choose a default. Tests that need a provider are compiled only with one of the two features.

QUIC Retry integrity tags need no crypto library; [QUIC TLS](quic-tls.md) describes how they are computed.

## Rationale

TLS stays replaceable, and published crates depend on no particular TLS implementation: the user's rule, as the coordinator relayed it on 2026-12-29. The coordinator, not the user, decided on 2026-12-29 how this crate meets it: the `aws-lc-rs` and `ring` features, named after rustls's own, each implying `tls`; `Unsupported` at run time without either, rather than a compile error, which would rule out applications that install their own provider; and an error message naming the remedies.

Where both features are on, or where the application turns on `aws-lc-rs`, aws-lc-rs is the default, as before. The user chose aws-lc-rs on 2026-12-27, after a trial build for `aarch64-linux-android` with the NDK's clang alone passed. rustls 0.23.48 deprecated its ring provider; aws-lc-rs has been rustls's own default since 0.23.0. aws-lc-rs puts the hybrid post-quantum key exchange X25519MLKEM768 first among its default groups. With ring, a rustls server prefers P-384, and so sends a HelloRetryRequest to clients that sent no P-384 share, as browsers do.

Measured on an AMD Ryzen 9 9950X3D with rustls 0.23.49 and aws-lc-sys 0.48.0, using `codegen-units = 1`, TLS 1.3, a P-256 certificate and each provider's default groups, counting `instructions:u` for a client and server in one process:

| | ring | aws-lc-rs |
|---|---|---|
| Full handshake, client and server | 23.4 M | 3.9 M |
| 1 KiB echo exchange over an established connection | 25.8 k | 24.6 k |
| Once per process, on the first random draw | — | 420 M, about 16 ms |

The once-per-process cost is aws-lc's seeding of its random generator from CPU jitter entropy. Later threads take about 2 µs each. A process that makes about 22 handshakes recovers it. An application that wants to avoid it can build with `AWS_LC_SYS_NO_JITTER_ENTROPY=1`, which seeds from the operating system instead; that is the application's choice, and this crate does not make it.

aws-lc-rs needs a C compiler, as ring does. An ordinary build on a target with pregenerated sources needs no CMake, which only FIPS, no-assembly, sanitizer and bindgen builds use, and x86-64 Windows needs no NASM. It makes binaries larger and clean builds longer.

## Scope

The crypto library that this crate's features build, and the provider that the `tls` feature's `Connector::new` and `Acceptor::new` choose. Not in scope: providers that applications pass to `from_rustls`, or that they install as the process default.

## Validation

- CI's `providers` jobs build the package alone with `rustls` and each of `ring` and `aws-lc-rs`, run its tests requiring complete region coverage, which reaches the ring-only `built_in_provider`, and fail if the dependency tree names the other library: aws-lc-rs or aws-lc-sys with `ring`, ring with `aws-lc-rs`. The tree checked is every target's normal and build dependencies, and the host's development dependencies too; on `wasm32-unknown-unknown`, which this crate does not support, quinn-proto always depends on ring.
- CI's `tls-feature` job checks, builds and tests the package with `tls` and with `rustls` alone, and fails if the same tree names ring, aws-lc-rs or aws-lc-sys. `tests/no_provider.rs`, compiled only then, checks that `Connector::new` and `Acceptor::new` return `Unsupported` with the remedies in the message. That configuration is the one whose coverage is not measured: without a crypto library, the tests that handshake cannot run, so most of the TLS code would be uncovered. Its distinct code is the `built_in_provider` that returns `None`; the error that follows, `no_provider`, is compiled with every feature and tested wherever coverage is measured.
- `tests/process_provider.rs` checks that building a connector and an acceptor installs no process default, then installs one and checks that both use it.
- Clippy with `-D warnings` rejects every rustls call that reads the process default and could panic, since rustls 0.23.49 deprecates them all: `ClientConfig::builder`, `ServerConfig::builder`, their `builder_with_protocol_versions`, and the `WebPkiServerVerifier` and `WebPkiClientVerifier` `builder`s.
- `cargo bake test:coverage` builds the workspace with all features, where the task tooling turns on rustls's `ring` feature too, and runs `tests/configured_providers.rs`, which builds connectors and acceptors with `Connector::new` and `Acceptor::new`: they would panic there if they read the process default through rustls's builders.
- `tests/rustls.rs` checks that providers built with `Connector::new` and `Acceptor::new` negotiate X25519MLKEM768 with the `aws-lc-rs` feature, which the ring provider does not offer, and P-384 with `ring` alone.
