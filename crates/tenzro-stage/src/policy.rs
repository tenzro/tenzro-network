//! Who may call a stage server.
//!
//! A caller is the transport-authenticated endpoint id of the peer (the
//! hardware-key identity the connection was made with). Stage calls carry
//! activations of someone's prompt, so a server admits only members of its
//! own cluster or identities its operator named; everything else is refused
//! before a message is read.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use parking_lot::RwLock;
use tenzro_cluster::membership::MembershipBook;

/// Decides whether a caller may use a stage server.
pub trait CallerPolicy: Send + Sync + 'static {
    /// Whether the peer with this endpoint id is admitted.
    fn admits(&self, caller: &str) -> bool;
}

/// Admits nobody.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAll;

impl CallerPolicy for DenyAll {
    fn admits(&self, _caller: &str) -> bool {
        false
    }
}

/// Admits the endpoint ids it holds.
#[derive(Debug, Default)]
pub struct AllowList {
    allowed: RwLock<HashSet<String>>,
}

impl AllowList {
    /// A list holding `callers`.
    pub fn new<I, S>(callers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed: RwLock::new(callers.into_iter().map(Into::into).collect()),
        }
    }

    /// Admits `caller` from now on.
    pub fn allow(&self, caller: impl Into<String>) {
        self.allowed.write().insert(caller.into());
    }

    /// Stops admitting `caller`.
    pub fn revoke(&self, caller: &str) {
        self.allowed.write().remove(caller);
    }
}

impl CallerPolicy for AllowList {
    fn admits(&self, caller: &str) -> bool {
        self.allowed.read().contains(caller)
    }
}

/// Admits the co-members of this machine in the verified cluster lists it
/// knows. `resolve` names the machine DID an endpoint id was bound to (the
/// node's discovery store knows it); an endpoint with no verified binding is
/// not admitted.
pub struct ClusterPolicy {
    book: Arc<RwLock<MembershipBook>>,
    self_did: String,
    resolve: Arc<dyn Fn(&str) -> Option<String> + Send + Sync>,
}

impl fmt::Debug for ClusterPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterPolicy")
            .field("self_did", &self.self_did)
            .finish_non_exhaustive()
    }
}

impl ClusterPolicy {
    /// A policy over `book` for the machine `self_did`.
    pub fn new(
        book: Arc<RwLock<MembershipBook>>,
        self_did: impl Into<String>,
        resolve: Arc<dyn Fn(&str) -> Option<String> + Send + Sync>,
    ) -> Self {
        Self {
            book,
            self_did: self_did.into(),
            resolve,
        }
    }
}

impl CallerPolicy for ClusterPolicy {
    fn admits(&self, caller: &str) -> bool {
        let Some(did) = (self.resolve)(caller) else {
            return false;
        };
        self.book.read().co_members(&self.self_did).contains(&did)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_allow_list_admits_only_what_it_holds() {
        let list = AllowList::new(["a"]);
        assert!(list.admits("a"));
        assert!(!list.admits("b"));
        list.allow("b");
        assert!(list.admits("b"));
        list.revoke("a");
        assert!(!list.admits("a"));
        assert!(!DenyAll.admits("b"));
    }

    #[test]
    fn a_cluster_policy_refuses_an_unbound_endpoint_and_a_stranger() {
        let book = Arc::new(RwLock::new(MembershipBook::new()));
        let policy = ClusterPolicy::new(
            book,
            "did:tenzro:machine:self",
            Arc::new(|e| (e == "known").then(|| "did:tenzro:machine:other".to_string())),
        );
        assert!(!policy.admits("unbound"));
        assert!(!policy.admits("known"), "not in any verified cluster list");
    }
}
