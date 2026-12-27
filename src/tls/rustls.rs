// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The default provider's rustls implementation, for settings that only rustls has. Enable the `rustls` feature to build [`Connector`](super::Connector) and [`Acceptor`](super::Acceptor) from rustls configurations with `from_rustls`. This module re-exports the `rustls` crate, so the configurations always come from the rustls version that base-endpoint uses.

#[doc(no_inline)]
pub use ::rustls::*;
