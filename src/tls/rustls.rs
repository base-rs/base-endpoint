// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The default provider's rustls implementation, for settings that only rustls has. Enable the `rustls` feature to build [`Connector`](super::Connector) and [`Acceptor`](super::Acceptor) from rustls configurations with `from_rustls`, or to compile a [`Configuration`](super::Configuration) into a rustls configuration with [`client_config`] and [`server_config`], change it, and wrap it. This module re-exports the `rustls` crate, so the configurations always come from the rustls version that base-endpoint uses.
//!
//! ```rust
//! use base_endpoint::tls::{Acceptor, Configuration, Identity, rustls};
//! use std::sync::Arc;
//!
//! fn acceptor(identity: Identity) -> std::io::Result<Acceptor> {
//!     let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
//!     let mut config = rustls::server_config(&Configuration::new().with_identity(identity), provider)?;
//!     config.max_early_data_size = 16 * 1024;
//!     Ok(Acceptor::from_rustls(Arc::new(config)))
//! }
//! ```

#[doc(no_inline)]
pub use ::rustls::*;

pub use super::provider_config::{client_config, server_config};
