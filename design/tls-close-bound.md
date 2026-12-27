# TLS Close Bound

Decided by the user on 2026-12-13, for `base-endpoint` 0.4.4. It follows base-http's [lingering close](https://github.com/base-rs/base-http/blob/main/design/lingering-close.md), which left bounding the TLS duplex's close to base-endpoint.

## Requirement

A server that closes a connection lingers: it ends its output with `WritableStream::finish`, then reads and discards input until the client closes or the linger time passes. base-http bounds that whole step with its linger time, so a client that has stopped reading cannot hold the connection. Over plain TCP the bound holds. Over TLS it did not, because the duplex's teardown waited again.

### Where teardown waited

When the application given to `tls::Connection::with_duplex` returns successfully, teardown queues `close_notify` unless the writer's `finish` already has, then waits until the transmit lane has delivered everything issued so far, `close_notify` included. Only the duplex's cancellation bounds that wait. While a peer does not read, the socket accepts nothing once its send buffer is full, and a peer that keeps acknowledging with a zero window is never timed out by TCP.

base-http runs a TLS connection with its I/O signal as the duplex's cancellation, and only a forced stop cancels it. Its linger calls `finish` inside a timeout, which drops the call when the time passes; the application then returns, and teardown waited for the same `close_notify` with no bound. A client that stopped reading held its connection, and its place in `max_connections`, until a stop was forced.

### Interface

None changes. The behaviour of `finish` and `with_duplex` on the default provider's duplex changes:

- Teardown waits only for a `close_notify` it queues itself, as when the application returns without calling `finish`.
- When the writer has already queued `close_notify` with `finish`, teardown neither sends another nor waits. If the half-close is unfinished, because the application cancelled or dropped its wait, teardown cancels the lanes and closes the socket, discarding the ciphertext the socket has not accepted. That can include the end of earlier output, such as a response's tail, as well as `close_notify`, so the peer receives a prefix of the output.
- `with_duplex` still reports the application's result in that case, as a failed half-close is already reported only to `finish`.
- Once `close_notify` is queued, the half-close continues in the background only while the application runs. An application that needs it delivered awaits `finish` to completion before returning.

## Rationale

The caller already bounds `finish`, with a cancellation or a timeout of its choosing, so waiting again behind that bound discards the caller's decision. A plain stream behaves the same way: abandoning `shutdown_write`'s wait and closing leaves the rest to the kernel. The decision needs no change to any interface, no clock in base-endpoint, and no second signal.

### Options considered

- **A writer's `finish` governs its own `close_notify`,** as chosen. It changes only teardown and the documentation of `finish` and `with_duplex`. An application that relied on teardown to finish delivering after abandoning `finish` loses `close_notify`; the only such caller, base-http's unreleased server, wants exactly that.
- **A separate signal in base-http.** base-http could pass the duplex a child of its I/O signal and cancel it when the linger time passes, with no change here. It relies on behaviour this crate does not document, that cancelling the duplex's signal just before the application returns successfully still reports success, and it turns abort into a close bound.
- **A clock-based timeout in base-endpoint,** as a `with_duplex` parameter requiring `Clock`. Changing `with_duplex` breaks every caller, and an additive variant would still bring a clock into a crate that uses none and configure base-http's linger time in two places, with two timeouts in sequence.
- **A caller-supplied deadline or teardown signal,** bounding only the `close_notify` wait. A deadline needs `Clock`, as above. A signal is a second cancellation to explain beside the duplex's own, for a bound that `finish`'s own wait already expresses.

## Decisions

Decided by the user on 2026-12-13: the first three as recommended, and the fourth in a later discussion the same day.

1. **Teardown waits only for a `close_notify` it queued itself.** If a writer's `finish` already queued it and the application abandoned that wait, teardown cancels the lanes and closes, discarding unsent ciphertext.
2. **Release as `base-endpoint` 0.4.4, a patch,** stating the narrowed guarantee in its release notes. No interface changes, and the guarantee it narrows dates from 0.4.2, with base-http's unreleased server as its only user.
3. **`with_duplex` still reports success** when it drops an unsent `close_notify` after an abandoned `finish`, as a failed half-close is already reported only to `finish`.
4. **The linger time is how much grace a close gets.** `close_notify` is a courtesy, not a requirement: closing the TCP connection ends it anyway. Every close base-http makes, on any transport, ends its output within the linger time, including the paths that do not linger. Zero means a hard close: one attempt to end the output, then the rest is discarded, with `close_notify` best effort. base-http's client follows the same rule when it closes connections. The sockets still close with a normal FIN, so the kernel delivers what it has accepted; only ciphertext rustls had not handed to the socket, such as a response's tail and `close_notify`, is lost. In this crate's terms, an application that bounds `finish` by zero gives the close one attempt: the first poll queues `close_notify` and sends what the socket accepts in that poll, and teardown discards the rest. That is base-http's change, made after this release. Decided by the user on 2026-12-13.

## Scope

- The default provider's duplex teardown in `with_duplex`, and the documentation of the duplex writer's `finish`, of `with_duplex`, and of `TlsDuplex::with_duplex`, which states the same bound as a contract that every provider follows.
- Not here: the sequential `tls::Connection` operations, plain streams, and base-http's use of the bound.

## Validation

Deterministic fault tests over the scripted in-memory transport, with writes blocked as by a peer that does not read:

- An application that writes, polls `finish` once and abandons it, then returns: `with_duplex` completes successfully, closes the socket once, and the peer receives neither the data nor `close_notify`. Without the change it does not complete.
- An application whose earlier output was delivered before writes blocked, and which then writes more and abandons `finish`: `with_duplex` completes successfully and the peer receives only the earlier output, without `close_notify`, as a response's tail is lost.
- An application that returns without `finish`: teardown waits while writes are blocked, then delivers the data and `close_notify` once they are not.
- An application that awaits `finish` to completion: it waits while writes are blocked, then the peer receives the data and `close_notify`, the transport's write direction is shut down, and the socket is closed once, as before.
