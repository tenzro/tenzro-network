//! Local-network discovery of cluster members.
//!
//! A cluster member announces its iroh endpoint on the local network by
//! multicast DNS: no relay, no DNS server, no DHT and no outside service is
//! involved, so discovery works on a LAN with no internet at all.
//!
//! An announcement carries only a claim: the identifier part of the machine
//! DID the endpoint says it is. The proof is the member's [`LanBinding`], its
//! hardware key's ML-DSA-65 signature over its claim to the endpoint. At 3309
//! bytes the signature does not fit a multicast DNS record, so the endpoint
//! serves it over the discovery protocol and [`fetch_binding`] asks the
//! sighted endpoint for it on a connection the transport authenticated as
//! that endpoint.
//!
//! A [`Sighting`] is never trusted on its own. The caller fetches the binding
//! and checks it against the cluster's verified membership list (the member's
//! own key is in the list's acceptances) before treating the endpoint as that
//! member; a sighting whose binding does not check is ignored.

use std::net::SocketAddr;
use std::sync::Arc;

use futures_util::{Stream, StreamExt};
use iroh::address_lookup::{AddressLookup, EndpointData, UserData};
use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use serde::{Deserialize, Serialize};

use crate::discovery::{DiscoveryRequest, DiscoveryResponse, DiscoveryStore, ask};
use crate::error::{IrohError, IrohResult};

/// The multicast DNS service name cluster members announce under.
pub const SERVICE_NAME: &str = "tenzro-cluster";

/// A member's signed claim to the endpoint it announces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanBinding {
    /// The identifier part of the member's machine DID (after the last `:`).
    pub member_id: String,
    /// The member's ML-DSA-65 hardware-key signature over its claim to the
    /// endpoint; hex in JSON.
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// The claim an announcement carries: the member the endpoint says it is.
fn claim(member_id: &str) -> IrohResult<UserData> {
    member_id.parse().map_err(|e| {
        IrohError::Backend(format!(
            "cluster member id does not fit an announcement: {e}"
        ))
    })
}

/// An endpoint seen on the local network, with the member it claims to be.
#[derive(Debug, Clone)]
pub struct Sighting {
    /// The announced iroh endpoint.
    pub endpoint_id: EndpointId,
    /// Its local-network addresses.
    pub addrs: Vec<SocketAddr>,
    /// The identifier part of the machine DID the announcement claims.
    /// Unsigned: a claim until the endpoint's binding checks.
    pub member_id: String,
}

impl Sighting {
    /// The sighted endpoint at its local-network addresses.
    pub fn addr(&self) -> EndpointAddr {
        EndpointAddr::new(self.endpoint_id)
            .with_addrs(self.addrs.iter().copied().map(TransportAddr::Ip))
    }
}

/// The signed binding of a sighted endpoint, asked of that endpoint itself
/// over a connection the transport authenticated as it. An endpoint that
/// serves no binding, or one for another member than it announced, is an
/// error. The caller still checks the signature against its membership list.
pub async fn fetch_binding(endpoint: &Endpoint, sighting: &Sighting) -> IrohResult<LanBinding> {
    match ask(endpoint, sighting.addr(), &DiscoveryRequest::LanBinding).await? {
        DiscoveryResponse::LanBinding(Some(binding)) if binding.member_id == sighting.member_id => {
            Ok(binding)
        }
        DiscoveryResponse::LanBinding(Some(_)) => Err(IrohError::Backend(format!(
            "{} serves a binding for another member than it announced",
            sighting.endpoint_id
        ))),
        _ => Err(IrohError::Backend(format!(
            "{} serves no local-network binding",
            sighting.endpoint_id
        ))),
    }
}

/// Multicast DNS announcement and discovery of cluster members.
#[derive(Debug, Clone)]
pub struct LanDiscovery {
    mdns: MdnsAddressLookup,
    store: Arc<DiscoveryStore>,
}

impl LanDiscovery {
    /// Start discovery for the endpoint `endpoint_id`, whose discovery
    /// protocol answers from `store`. Must run inside a tokio runtime.
    pub fn start(endpoint_id: EndpointId, store: Arc<DiscoveryStore>) -> IrohResult<Self> {
        let mdns = MdnsAddressLookup::builder()
            .service_name(SERVICE_NAME)
            .build(endpoint_id)
            .map_err(|e| IrohError::Backend(format!("local discovery: {e}")))?;
        Ok(Self { mdns, store })
    }

    /// Announce this endpoint at `addrs` as the member `binding` names, and
    /// serve `binding` to whoever asks the endpoint, replacing any earlier
    /// announcement.
    pub fn announce(
        &self,
        addrs: impl IntoIterator<Item = SocketAddr>,
        binding: &LanBinding,
    ) -> IrohResult<()> {
        let claim = claim(&binding.member_id)?;
        self.store.set_lan_binding(binding.clone());
        let mut data = EndpointData::new(Vec::new());
        data.add_ip_addrs(addrs.into_iter().collect());
        self.mdns.publish(&data.with_user_data(claim));
        Ok(())
    }

    /// Endpoints seen on the local network that announced a claim. Endpoints
    /// without one are skipped.
    pub async fn sightings(&self) -> impl Stream<Item = Sighting> + Unpin + use<> {
        self.mdns.subscribe().await.filter_map(|event| {
            let sighting = match event {
                DiscoveryEvent::Discovered { endpoint_info, .. } => endpoint_info
                    .user_data()
                    .filter(|claim| !claim.as_ref().is_empty())
                    .map(|claim| Sighting {
                        endpoint_id: endpoint_info.endpoint_id,
                        addrs: endpoint_info.ip_addrs().copied().collect(),
                        member_id: claim.as_ref().to_string(),
                    }),
                _ => None,
            };
            std::future::ready(sighting)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tenzro_cluster::membership::testing::{Key, custody_digest, membership};
    use tenzro_cluster::{MembershipBook, VerifiedMembership};

    /// Why a host can miss its own announcements.
    const NOT_HEARD: &str = "a host firewall that drops multicast DNS coming back to this host (UDP 5353 to 224.0.0.251, docs/NETWORK.md) keeps every announcement from arriving";

    fn endpoint_id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    fn binding(key: &Key, endpoint: &EndpointId) -> LanBinding {
        LanBinding {
            member_id: key.machine_did().rsplit(':').next().unwrap().to_string(),
            signature: key.bind_lan(endpoint.as_bytes()),
        }
    }

    fn store() -> Arc<DiscoveryStore> {
        Arc::new(DiscoveryStore::new())
    }

    /// A loopback endpoint serving the discovery protocol from `store`.
    async fn serving(store: Arc<DiscoveryStore>) -> (Endpoint, iroh::protocol::Router) {
        let endpoint = crate::identity_transport::on_loopback(Endpoint::builder(
            iroh::endpoint::presets::Minimal,
        ))
        .bind()
        .await
        .unwrap();
        let router = iroh::protocol::Router::builder(endpoint.clone())
            .accept(
                crate::discovery::ALPN_DISCOVERY,
                crate::discovery::DiscoveryProtocol::new(store),
            )
            .spawn();
        (endpoint, router)
    }

    fn sighting(endpoint: &Endpoint, member_id: &str) -> Sighting {
        Sighting {
            endpoint_id: endpoint.id(),
            addrs: endpoint.addr().ip_addrs().copied().collect(),
            member_id: member_id.to_string(),
        }
    }

    /// The ML-DSA-65 signature does not fit a multicast DNS record, so the
    /// record carries the claim alone and the binding travels as JSON over
    /// the connection.
    #[test]
    fn an_announcement_carries_the_claim_and_never_the_signature() {
        let b = binding(&Key::new(2), &endpoint_id(1));
        assert_eq!(b.signature.len(), 3309);
        assert!(b.signature.len() > UserData::MAX_LENGTH);
        let data = claim(&b.member_id).unwrap();
        assert!(data.as_ref().len() <= UserData::MAX_LENGTH);
        assert_eq!(data.as_ref(), b.member_id);
        let wire = serde_json::to_vec(&b).unwrap();
        assert_eq!(serde_json::from_slice::<LanBinding>(&wire).unwrap(), b);
    }

    /// A sighting is a claim. It counts only when the sighted endpoint itself
    /// serves a binding the claimed member's key signed for that endpoint.
    #[tokio::test]
    async fn a_sighting_counts_only_by_the_signed_binding_its_endpoint_serves() {
        let (op, a, b, stranger) = (Key::new(1), Key::new(2), Key::new(3), Key::new(4));
        let mut book = MembershipBook::new();
        book.offer(
            VerifiedMembership::verify(membership(&op, "lab", 1, &[&a, &b]), custody_digest)
                .unwrap(),
        )
        .unwrap();
        let verify = |s: &Sighting, binding: &LanBinding| {
            book.verify_lan_peer(
                &a.machine_did(),
                &binding.member_id,
                s.endpoint_id.as_bytes(),
                &binding.signature,
            )
        };
        let client = crate::identity_transport::on_loopback(Endpoint::builder(
            iroh::endpoint::presets::Minimal,
        ))
        .bind()
        .await
        .unwrap();

        // The member serves the binding its own key signed for its endpoint.
        let member_store = store();
        let (member, _member_router) = serving(member_store.clone()).await;
        let genuine = binding(&b, &member.id());
        let b_id = genuine.member_id.clone();
        member_store.set_lan_binding(genuine.clone());
        let seen = sighting(&member, &b_id);
        let fetched = fetch_binding(&client, &seen).await.unwrap();
        assert_eq!(verify(&seen, &fetched), Some(b.machine_did()));

        // An impostor announces b and serves a binding signed with its own key.
        let impostor_store = store();
        let (impostor, _impostor_router) = serving(impostor_store.clone()).await;
        let seen = sighting(&impostor, &b_id);
        let mut forged = binding(&stranger, &impostor.id());
        forged.member_id = b_id.clone();
        impostor_store.set_lan_binding(forged);
        let fetched = fetch_binding(&client, &seen).await.unwrap();
        assert_eq!(verify(&seen, &fetched), None, "a forged binding must not verify");

        // It replays b's genuine binding, which names b's endpoint, not its own.
        impostor_store.set_lan_binding(genuine);
        let fetched = fetch_binding(&client, &seen).await.unwrap();
        assert_eq!(verify(&seen, &fetched), None, "a binding holds for one endpoint");

        // It serves its own valid binding while announcing b.
        impostor_store.set_lan_binding(binding(&stranger, &impostor.id()));
        assert!(fetch_binding(&client, &seen).await.is_err());

        // An endpoint that announces b and serves nothing.
        let (silent, _silent_router) = serving(store()).await;
        assert!(
            fetch_binding(&client, &sighting(&silent, &b_id))
                .await
                .is_err()
        );
    }

    /// Whether this host hands a process its own multicast DNS announcements.
    ///
    /// Two discoveries with an unsigned binding look for each other first.
    /// The announced addresses are loopback, but the announcements go out on
    /// the interface the multicast DNS group is routed over, and come back to
    /// this host only if its firewall lets them in: a firewall whose default
    /// input policy drops them (as `ufw` does unless UDP 5353 to 224.0.0.251
    /// is allowed, see docs/NETWORK.md), or another DNS responder holding the
    /// port, keeps every announcement from returning. Sent on the loopback
    /// interface they would return, but the discovery's lookup does not let
    /// the interface be chosen. Neither discovery then ever sees the other,
    /// and no discovery between endpoints of one host can be observed there. The test then prints a `SKIP-UNSUPPORTED:`
    /// line, which the release gate lists.
    async fn host_delivers_its_own_multicast() -> bool {
        let (ep_watcher, ep_announcer) = (endpoint_id(21), endpoint_id(22));
        let (Ok(watcher), Ok(announcer)) = (
            LanDiscovery::start(ep_watcher, store()),
            LanDiscovery::start(ep_announcer, store()),
        ) else {
            return false;
        };
        let mut seen = watcher.sightings().await;
        let probe = LanBinding {
            member_id: "probe".to_string(),
            signature: vec![0],
        };
        if announcer
            .announce(["127.0.0.1:47002".parse().unwrap()], &probe)
            .is_err()
        {
            return false;
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(s) = seen.next().await {
                if s.endpoint_id == ep_announcer {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false)
    }

    /// Two endpoints on this host find each other by multicast alone, and
    /// only the one whose served binding checks against the membership list
    /// is accepted as a member.
    ///
    /// Multicast DNS listens on every interface, and a test binary that does
    /// makes Windows and macOS ask the user to let it through the firewall,
    /// once for every new build. The test therefore runs only where
    /// `TENZRO_TEST_MULTICAST=1` is set (row K of scripts/genesis-gate.sh
    /// sets it) and reports a `SKIP-UNSUPPORTED:` line otherwise.
    #[tokio::test(flavor = "multi_thread")]
    async fn lan_discovery_finds_members_on_loopback_without_an_external_network() {
        if std::env::var("TENZRO_TEST_MULTICAST").as_deref() != Ok("1") {
            eprintln!(
                "SKIP-UNSUPPORTED: lan_discovery_finds_members_on_loopback_without_an_external_network: \
                 TENZRO_TEST_MULTICAST is not 1"
            );
            return;
        }
        if !host_delivers_its_own_multicast().await {
            eprintln!(
                "SKIP-UNSUPPORTED: lan_discovery_finds_members_on_loopback_without_an_external_network: \
                 this host does not deliver its own multicast DNS announcements"
            );
            return;
        }
        let (op, a, b, stranger) = (Key::new(1), Key::new(2), Key::new(3), Key::new(4));
        let mut book = MembershipBook::new();
        book.offer(
            VerifiedMembership::verify(membership(&op, "lab", 1, &[&a, &b]), custody_digest)
                .unwrap(),
        )
        .unwrap();

        let (ep_a, ep_b, ep_s) = (endpoint_id(11), endpoint_id(12), endpoint_id(13));
        let (member_store, impostor_store) = (store(), store());
        let listener = LanDiscovery::start(ep_a, store()).unwrap();
        let member = LanDiscovery::start(ep_b, member_store.clone()).unwrap();
        let impostor = LanDiscovery::start(ep_s, impostor_store.clone()).unwrap();
        let mut sightings = listener.sightings().await;

        let loopback: SocketAddr = "127.0.0.1:47001".parse().unwrap();
        member.announce([loopback], &binding(&b, &ep_b)).unwrap();
        // Claims to be b, but signs with its own key.
        let mut forged = binding(&stranger, &ep_s);
        forged.member_id = binding(&b, &ep_b).member_id;
        impostor.announce([loopback], &forged).unwrap();

        let mut verified = None;
        let mut rejected_impostor = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while (verified.is_none() || !rejected_impostor) && tokio::time::Instant::now() < deadline {
            let Ok(Some(s)) = tokio::time::timeout(Duration::from_secs(5), sightings.next()).await
            else {
                continue;
            };
            // What the sighted endpoint serves when asked; the fetch over a
            // connection is covered by
            // `a_sighting_counts_only_by_the_signed_binding_its_endpoint_serves`.
            let served = if s.endpoint_id == ep_b {
                member_store.lan_binding()
            } else if s.endpoint_id == ep_s {
                impostor_store.lan_binding()
            } else {
                None
            };
            let found = served.and_then(|binding| {
                book.verify_lan_peer(
                    &a.machine_did(),
                    &binding.member_id,
                    s.endpoint_id.as_bytes(),
                    &binding.signature,
                )
            });
            if s.endpoint_id == ep_b {
                verified = found;
            } else if s.endpoint_id == ep_s {
                assert_eq!(found, None, "a forged binding must not verify");
                rejected_impostor = true;
            }
        }
        assert_eq!(
            verified,
            Some(b.machine_did()),
            "the member was never verified; {NOT_HEARD}"
        );
        assert!(
            rejected_impostor,
            "the impostor was never seen; {NOT_HEARD}"
        );
    }
}
