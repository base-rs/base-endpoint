# Provider-Neutral TLS Interface

## Requirement

Applications configure, build and use TLS without naming the implementation that provides it. With only the `tls` feature, no public item, signature, associated type, `Debug` output or documentation names rustls or one of its types, and no application needs one. Rustls types appear in the public interface only behind the `rustls` feature, which `tls` must never enable, including by naming a rustls feature as `rustls/...` in the `tls` feature list.

The neutral configuration is always compiled and depends on no provider. A configuration's parts are parsed from PEM and validated when they are built; role, policy and key consistency are checked when a provider is built from it. Errors are `io::Error` values whose sources are documented as unspecified, and PEM errors carry no parser type. A private key is zeroed on drop as a best effort, compared in constant time, and hashed only by its length and format.

Conversions between neutral and implementation types happen once, when a provider is built. Per connection, the default provider does no more work than when it was configured with rustls types directly. Generic code that runs a connection through `TlsDuplex` compiles to the same code as a call to the provider's own `with_duplex`: the trait method returns the provider's future itself, with no boxing, dynamic dispatch or extra future layer, and the reader and writer are the provider's concrete types.

## Rationale

The user asked that base-endpoint "should not expose that we depend on any particular implementation", and that rustls types "should not be needed/part of the default public interface", while allowing them in the implementation for performance (2026-12-27). base-http's servers and clients are generic over these traits and must keep the duplex hot path they had with the concrete provider. The configuration follows Ruby's IO::Endpoint TLS configuration, so a later provider, such as one for QUIC, can read the same configuration.

## Scope

`base_endpoint::tls` with each feature set: the configuration types, the TLS traits, the default `Connector`, `Acceptor` and `Connection`, their duplex reader and writer, and the `tls::rustls` module. Not in scope: which crypto implementation the default provider uses, which [the crypto provider](tls-crypto-provider.md) covers, or how a provider built with the `rustls` feature is configured.

## Validation

- The CI job `tls-feature` documents the crate with `--no-default-features --features tls` and fails if any generated file outside `target/doc/src/` contains "rustls"; it also runs clippy for that feature set and with no features.
- `tests/configured_providers.rs` formats each provider, connection, configuration and endpoint with `Debug` and checks the output for implementation type names, and exercises the configured providers using only the neutral interface.
- `tests/configuration.rs` covers parsing, validation, equality, hashing and `Debug` of the configuration types.
- `cargo tree -e features --no-default-features --features tls` shows that `tls` does not enable the `rustls` feature.
- For the duplex, build a consumer that calls the provider's `with_duplex` directly and one that calls it through `TlsDuplex`, each with `codegen-units = 1`, and compare their disassembly with addresses, symbol hashes and data-reference offsets normalised: every base-endpoint function must be identical. Instructions per request on such builds must stay within the spread of interleaved baseline runs.
