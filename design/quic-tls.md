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

The user asked whether the interface costs performance. Measured on aiko (Ryzen 9 9950X3D, CPU 3, under the benchmark lock), for a 1,200-byte Initial packet (a 1,164-byte payload and a 20-byte header), as medians of 5 interleaved rounds, with instructions per operation net of the loop. Opening is measured as sealing then opening, less sealing:

| Operation | Through this interface | rustls's keys | aws-lc-rs directly |
|---|---|---|---|
| Seal | 122.8 ns, 1,603 instructions | 123.0 ns, 1,599 instructions | 120.7 ns, 1,576 instructions |
| Open | 1,720 instructions | 1,723 instructions | 1,639 instructions |
| Header mask | 7.8 ns, 158 instructions | 6.5 ns, 142 instructions | 4.5 ns, 78 instructions |

The figures hold within 5% with `codegen-units = 1`. The interface itself adds 4 instructions to sealing, for the limit check and the tag copy, none to opening, and 16 to the mask: rustls applies a mask rather than returning one, so the default provider applies it to a zeroed short header and reads it back. Most of the gap to aws-lc-rs called directly comes from rustls's boxed keys and its generic header masking. That gap is about 107 instructions for each full-size packet sent, which is sealed and masked: 6.5% of the instructions (1,761 against 1,654) and 4% of the time (130.6 ns against 125.2 ns). For each packet received, which is opened and has its header protection removed, it is about 160 instructions, 9.4% (1,878 against 1,717). A provider that calls aws-lc-rs directly could recover it without changing the interface.

## Scope

`src/tls/quic.rs` and `src/tls/quic/provider.rs`: the traits, their key and error types, and the default provider. QUIC endpoints, packets and transport parameters belong to base-quic. The interface leaves out 0-RTT keys, Retry integrity tags, keying-material export and session resumption. When base-quic implements them, they will arrive as trait methods with defaults, so that providers outside this crate keep compiling.

## Validation

- **RFC test vectors.** The default provider's Initial keys reproduce the client's and the server's protected Initial packets of RFC 9001 Appendix A and RFC 9369 Appendix A, byte for byte, and open them again.
- **Handshakes.** In memory, a handshake between the default client and server completes. Its Handshake and 1-RTT keys, and two key updates, interoperate in both directions. ALPN, transport parameters and certificates arrive. A failed handshake reports its alert.
- **quinn.** A handshake with quinn-proto's rustls sessions completes, as client and as server. Packets protected by either side's keys open with the other's: Initial and Handshake packets with long headers, 1-RTT packets with short headers and the key phase bit set, and, for the client, both directions after each of two key updates.
- **Levels.** Each flight is written at its own level: the client's Finished at Handshake, the server's session tickets at 1-RTT. A message split between Initial and Handshake, or between Handshake and 1-RTT, fails with `unexpected_message`.
- **Header masks.** RFC 9001 Appendix A.5's ChaCha20 short-header packet is reproduced. For 64 samples under AES and ChaCha20, the mask agrees with rustls's own header protection on long and short headers, every one of the five low bits is set by some sample, and the three high bits are always zero.
- **Refusals.** Providers that QUIC cannot use, offering TLS 1.2 alone or accepting a bounded amount of early data, are refused with `Unsupported` by every method.
- **Coverage.** Every source region is covered with all features.
- **Dependencies.** Inspect `cargo tree --no-default-features -e normal`: it must not name rustls, and no `quic` signature may name a rustls type.

## Decisions

These decisions were made while implementing the interface. They are not the user's.

1. **The session reads handshake data with its encryption level,** which rustls 0.23.47 and later checks: a handshake message that spans a change of level fails the handshake.
2. **The mask's first byte gives five bits.** The default provider can obtain no more from rustls, and a short header masks five.
3. **Payloads are limited to 65,535 bytes, the largest UDP length.** Every provider then refuses the same payloads, and rustls's own AEAD limit, gigabytes, is never reached.
4. **A provider that cannot run QUIC is `Unsupported` from every method,** whatever the cause, so that a transport tells configuration errors from a bad server name (`InvalidInput`) the same way for every provider.
5. **The providers are `Send + Sync`,** as `TlsConnect` and `TlsAccept` are, since a transport shares one across its tasks.
6. **A default-provider key that refuses a payload within the limit panics** rather than returning `CryptoError`. Only a defective rustls crypto provider can refuse one, and returning an error would make a transport drop every packet it sends without saying why.
7. **`KeyChange` is exhaustive.** QUIC has no handshake levels beyond Handshake and 1-RTT, and 0-RTT keys will come from a separate method.
