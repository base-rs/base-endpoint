# Provider-Neutral TLS Interface

## Requirement

Applications configure, build and use TLS without naming the implementation that provides it. With only the `tls` feature, no public item, signature, associated type, `Debug` output, error message or documentation names rustls or one of its types, and no application needs one, except to choose a crypto provider other than the default, which uses rustls's `CryptoProvider::install_default` ([the crypto provider](tls-crypto-provider.md)). An error's source has an unspecified type, which may be the implementation's; its text must still not name the implementation, so the crate replaces the implementation's messages that do, such as rustls's for a missing close notification. Rustls types appear in the public interface only behind the `rustls` feature, which `tls` must never enable, including by naming a rustls feature as `rustls/...` in the `tls` feature list.

The neutral configuration is always compiled and depends on no provider. When a configuration's parts are built, their PEM syntax is parsed and checked, a chain and an explicit trust store must be nonempty, and a key's format is fixed; when a provider is built from the configuration, certificates are parsed, and the role, the policy and whether the key matches its certificate are checked. Errors are `io::Error` values whose sources are documented as unspecified, and PEM errors carry no parser type. A private key is zeroed on drop as a best effort, compared in constant time, and hashed only by its length and format.

Conversions between neutral and implementation types happen once, when a provider is built. Per connection, the default provider does no more work than when it was configured with rustls types directly. Generic code that runs a connection through `TlsDuplex` compiles to the same code as a call to the provider's own `with_duplex`: the trait method returns the provider's future itself, with no boxing, dynamic dispatch or extra future layer, and the reader and writer are the provider's concrete types. That future is `Send`. Before Rust 1.92, generic `async` code that awaits it directly cannot prove itself `Send` (rust-lang/rust#100013), so `with_duplex`'s documentation gives the workaround, a plain function that returns the future, and a doctest compiles it on the minimum supported Rust version.

## Rationale

The user asked that base-endpoint "should not expose that we depend on any particular implementation", and that rustls types "should not be needed/part of the default public interface", while allowing them in the implementation for performance (2026-12-27). base-http's servers and clients are generic over these traits and must keep the duplex hot path they had with the concrete provider. The configuration follows Ruby's IO::Endpoint TLS configuration, so a later provider, such as one for QUIC, can read the same configuration.

## Scope

`base_endpoint::tls` with each feature set: the configuration types, the TLS traits, the default `Connector`, `Acceptor` and `Connection`, their duplex reader and writer, and the `tls::rustls` module. Not in scope: which crypto implementation the default provider uses, which [the crypto provider](tls-crypto-provider.md) covers, or how a provider built with the `rustls` feature is configured.

## Validation

- The CI job `tls-feature` documents the crate with `--no-default-features --features tls` and fails if any generated file outside `target/doc/src/` contains "rustls"; it also runs clippy for that feature set and with no features.
- `tests/configured_providers.rs` formats each provider, connection, configuration and endpoint with `Debug` and checks the output for implementation type names, and exercises the configured providers using only the neutral interface.
- `tests/configuration.rs` covers parsing, validation, equality, hashing and `Debug` of the configuration types.
- `cargo tree -e features -i base-endpoint --no-default-features --features tls` lists no `base-endpoint feature "rustls"`: `tls` does not enable the `rustls` feature.
- Per connection, `Connector::new` and `Acceptor::new` produce the same provider types as `from_rustls`, sharing their `connect` and `accept`, so review that the neutral path adds work only when the provider is built, and that its rustls configuration matches what the equivalent rustls builder calls produce.
- `tests/configured_providers.rs` and `tests/rustls.rs` check that refused handshakes, invalid server names and truncated connections report errors whose text does not name rustls.
- For the duplex, build a consumer that calls the provider's `with_duplex` directly and one that calls it through `TlsDuplex`, each with `codegen-units = 1`, and compare their disassembly with addresses, symbol hashes and data-reference offsets normalised: every base-endpoint function must be identical. Instructions per request on such builds must stay within the spread of interleaved baseline runs, where the baseline is origin/main calling the provider directly, with the same rustls version and crypto provider. The harness and comparison script are not in the repository; the pull request that changes the duplex records the method and results.
