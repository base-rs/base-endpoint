// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{Identity, TrustStore, Verification};
use std::{
    fmt,
    hash::{Hash, Hasher},
};

/// A provider-neutral TLS configuration: the roots to trust, the local identity, and the verification policy. Providers build their own configuration from it, reading each part through its accessors.
///
/// A client needs a trust store, or [`Verification::None`]; it presents its identity, if any, as a client certificate. A server needs an identity; with a trust store and `Peer` or `Required` verification it requests and verifies client certificates, so a trust store alone makes a server ask for them (see [`TrustStore::system`] before giving a server the system's store). ALPN is not part of the configuration; set it on the provider.
///
/// Equality and hashing use the effective verification policy, so a configuration with a trust store equals the same configuration with `Peer` given explicitly. Equal configurations ask for the same thing, though providers built from them can still differ, since system certificates and process-wide provider defaults are read when a provider is built.
#[derive(Clone, Default)]
pub struct Configuration {
    trust_store: Option<TrustStore>,
    identity: Option<Identity>,
    verification: Option<Verification>,
}

impl Configuration {
    /// An empty configuration: no trust store, no identity, and no verification policy.
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify peers against `trust_store`.
    pub fn with_trust_store(self, trust_store: TrustStore) -> Self {
        Self {
            trust_store: Some(trust_store),
            ..self
        }
    }

    /// Present `identity` to peers.
    pub fn with_identity(self, identity: Identity) -> Self {
        Self {
            identity: Some(identity),
            ..self
        }
    }

    /// Set the verification policy, replacing the default derived from the trust store.
    pub fn with_verification(self, verification: Verification) -> Self {
        Self {
            verification: Some(verification),
            ..self
        }
    }

    /// The policy in effect: as given, otherwise `Peer` when there is a trust store, otherwise unset. An acceptor treats an unset policy as no client authentication, and a connector refuses it.
    pub fn verification(&self) -> Option<Verification> {
        self.verification
            .or(self.trust_store.as_ref().map(|_| Verification::Peer))
    }

    /// The roots that peer certificates are verified against.
    pub fn trust_store(&self) -> Option<&TrustStore> {
        self.trust_store.as_ref()
    }

    /// The local identity presented to peers.
    pub fn identity(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }
}

impl PartialEq for Configuration {
    fn eq(&self, other: &Self) -> bool {
        self.trust_store == other.trust_store
            && self.identity == other.identity
            && self.verification() == other.verification()
    }
}

impl Eq for Configuration {}

impl Hash for Configuration {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.trust_store.hash(state);
        self.identity.hash(state);
        self.verification().hash(state);
    }
}

impl fmt::Debug for Configuration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Configuration")
            .field("trust_store", &self.trust_store)
            .field("identity", &self.identity)
            .field("verification", &self.verification())
            .finish()
    }
}
