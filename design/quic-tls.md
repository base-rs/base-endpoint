# QUIC TLS

Decided by the user on 2026-12-28, for base-quic's native QUIC transport ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html), [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)). Asked "Should QUIC's TLS interface be a trait in base-endpoint, `base_endpoint::tls::quic`, implemented with rustls behind the existing `tls` feature?", the user answered "I think that's reasonable, are you happy with that? Will we incur any performance penalty?", and the coordinator confirmed that option.

## Requirement

`base_endpoint::tls::quic` defines how a QUIC transport uses TLS 1.3, without naming the implementation that provides it, as [the provider-neutral interface](tls-neutral-interface.md) requires of stream TLS:

- `QuicConnect` and `QuicAccept` are the client's and the server's providers. Each derives a connection's Initial keys from the client's first destination connection identifier, for QUIC version 1 or 2, before any session exists, since a server must read a client's first packet before deciding whether to accept it. Each starts a `QuicSession` with the local transport parameters, and the client also takes the server's name.
- A `QuicSession` extends `TlsSession`. It reads handshake data that arrives in CRYPTO frames at a given encryption level and writes handshake data to send. It reports each move to Handshake or 1-RTT keys, the peer's transport parameters, the TLS alert of a failed handshake, and each next 1-RTT key phase.
- Packet and header protection keys are associated types of the session: `PacketKey` and `HeaderKey`. A transport generic over the provider calls them directly, and the interface adds no dynamic dispatch of its own.
- `PacketKey` seals and opens in place, where a packet is assembled or was received. It also seals from a separate source buffer into the packet, by default copying and then sealing in place, so that a provider that encrypts while it copies can avoid the copy.
  - Sealing refuses a payload larger than `PAYLOAD_SIZE_LIMIT` (65,535 bytes, as much as a UDP datagram carries), or smaller than the tag.
  - `CryptoError` carries nothing, so that dropping a packet that fails to authenticate costs no more than the AEAD.
- `HeaderKey` returns the five-byte header protection mask for a 16-byte sample. Of the first byte, only the low five bits are given; its three high bits are zero.
- With the `tls` feature, the default `Connector` and `Acceptor` implement both providers with rustls, from the same `Configuration` and ALPN protocols as their stream connections. The module itself is always compiled and depends on no TLS implementation. base-quic depends on it with `default-features = false`, so no published base-quic crate depends on a TLS implementation.

## Rationale

base-quic must not depend on a TLS implementation, so that applications can replace it, and base-endpoint already owns provider-neutral TLS. Associated key types keep the per-packet path free of indirect calls that the interface would otherwise impose. Sealing in place is what rustls and aws-lc-rs offer, and it avoids a copy. Sealing from a source leaves room for a provider that encrypts stream data straight from the send buffer.

## Performance

The user asked whether the interface costs performance. Measured on aiko (Ryzen 9 9950X3D, CPU 3, under the benchmark lock), for a 1,200-byte Initial packet (a 1,164-byte payload and a 20-byte header), as medians of 5 interleaved rounds, with instructions per operation net of the loop:

| Operation | Through this interface | rustls's keys | aws-lc-rs directly |
|---|---|---|---|
| Seal | 122.9 ns, 1,601 instructions | 122.1 ns, 1,597 instructions | 120.1 ns, 1,575 instructions |
| Header mask | 7.8 ns, 158 instructions | 6.5 ns, 140 instructions | 4.6 ns, 79 instructions |

The figures hold within 3% with `codegen-units = 1`. The interface itself adds 4 instructions to sealing, for the limit check and the tag copy, and 18 to the mask: rustls applies a mask rather than returning one, so the default provider applies it to a zeroed short header and reads it back. Most of the gap to aws-lc-rs called directly, about 105 instructions or 4% for each full-size packet sent, comes from rustls's boxed keys and its generic header masking. A provider that calls aws-lc-rs directly could recover that gap without changing the interface.

## Scope

`src/tls/quic.rs` and `src/tls/quic/provider.rs`: the traits, their key and error types, and the default provider. QUIC endpoints, packets and transport parameters belong to base-quic. The interface leaves out 0-RTT keys, Retry integrity tags and keying-material export; they will be added when base-quic implements them.

## Validation

- **RFC test vectors.** The default provider's Initial keys reproduce the client's and the server's protected Initial packets of RFC 9001 Appendix A and RFC 9369 Appendix A, byte for byte, and open them again.
- **Handshakes.** In memory, a handshake between the default client and server completes. Its Handshake and 1-RTT keys, and two key updates, interoperate in both directions. ALPN, transport parameters and certificates arrive. A failed handshake reports its alert.
- **quinn.** A handshake with quinn-proto's rustls sessions completes, as client and as server. Packets protected by either side's keys open with the other's, at the Initial, Handshake and 1-RTT levels and across key updates.
- **Refusals.** Providers that QUIC cannot use are refused: TLS 1.2 alone, or a bounded amount of early data.
- **Coverage.** Every source region is covered with all features.
- **Dependencies.** Inspect `cargo tree --no-default-features -e normal`: it must not name rustls, and no `quic` signature may name a rustls type.

## Decisions

These decisions were made while implementing the interface. They are not the user's.

1. **The session reads handshake data with its encryption level,** which rustls 0.23.47 and later checks: a handshake message that spans a change of level fails the handshake.
2. **The mask's first byte gives five bits.** The default provider can obtain no more from rustls, and a short header masks five.
3. **Payloads are limited to 65,535 bytes.** Every provider then refuses the same payloads, and rustls's own AEAD limit, gigabytes, is never reached.
