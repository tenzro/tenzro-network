//! Placement: which node serves which layers, in which order, with which
//! replicas.
//!
//! The order of the chain comes from the cluster substrate
//! ([`order_members`]: data-plane-eligible members only, nearest neighbour
//! by probed link cost from the coordinator). The layers are split over that
//! order evenly or in proportion to each node's speed (a slower node gets
//! fewer layers, so the stages take about the same time and the pipeline
//! does not wait on its slowest member), never more than a node's memory
//! holds. Replicas are picked by rendezvous hashing ([`select_holders`])
//! among the nodes with room for the range. Everything is deterministic:
//! the same inputs give the same plan on every node.

use std::collections::HashMap;

use tenzro_cluster::{
    CostMember, LinkProbe, MemberId, MemberReachability, order_members, select_holders,
};

use crate::error::StageError;

/// Domain of the replica ranking.
pub const PLACEMENT_DOMAIN: &[u8] = b"tenzro/stage/placement/1";

/// A candidate node.
#[derive(Debug, Clone)]
pub struct NodeSpec {
    /// The node's id (its endpoint id or machine DID: whatever the links
    /// are keyed by).
    pub id: MemberId,
    /// How the node can be reached.
    pub reachability: MemberReachability,
    /// Memory the node can give to weights and caches.
    pub memory_bytes: u64,
    /// Relative speed; 1.0 is the reference. Ignored by [`SplitMode::Even`].
    pub speed: f32,
}

/// The model, as far as placement cares.
#[derive(Debug, Clone)]
pub struct ModelShape {
    /// The model.
    pub model_id: String,
    /// Layers in the model.
    pub n_layers: u32,
    /// Memory one layer takes (weights and its share of the caches).
    pub bytes_per_layer: u64,
    /// Width of a hidden state; sets the transfer weight of a hop.
    pub hidden_dim: u32,
}

/// How layers are shared among the nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitMode {
    /// As equal as whole layers allow.
    Even,
    /// In proportion to the nodes' speed.
    Proportional,
}

/// Why a node is not in the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exclusion {
    /// It cannot carry data-plane traffic.
    Unreachable(MemberReachability),
    /// It has no room for a layer, or the split gave it none.
    NoLayers,
}

/// One stage of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagePlan {
    /// First layer.
    pub layer_lo: u32,
    /// One past the last layer.
    pub layer_hi: u32,
    /// The node that serves the range.
    pub primary: MemberId,
    /// Nodes that take over, best first.
    pub replicas: Vec<MemberId>,
}

/// The chain: stages in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainPlan {
    /// Stages, first to last.
    pub stages: Vec<StagePlan>,
    /// Nodes left out and why.
    pub excluded: Vec<(MemberId, Exclusion)>,
}

/// Shares `n_layers` among nodes with `weights` and at most `caps[i]`
/// layers each: in proportion to the weights, the largest remainders taking
/// the layers that do not divide, a node at its cap keeping the cap and the
/// rest shared again among the others.
pub fn split_layers(n_layers: u32, weights: &[f64], caps: &[u32]) -> Result<Vec<u32>, StageError> {
    if weights.len() != caps.len() || weights.is_empty() {
        return Err(StageError::Placement("no nodes to split over".into()));
    }
    if weights.iter().any(|w| !w.is_finite() || *w <= 0.0) {
        return Err(StageError::Placement("weights must be positive".into()));
    }
    let total_cap: u64 = caps.iter().map(|c| u64::from(*c)).sum();
    if total_cap < u64::from(n_layers) {
        return Err(StageError::Placement(format!(
            "the nodes hold {total_cap} layers, the model has {n_layers}"
        )));
    }
    let n = weights.len();
    let mut given = vec![0u32; n];
    let mut active: Vec<usize> = (0..n).filter(|i| caps[*i] > 0).collect();
    let mut left = n_layers;
    // Pin the nodes whose proportional share is above their cap.
    loop {
        let sum: f64 = active.iter().map(|i| weights[*i]).sum();
        let over: Vec<usize> = active
            .iter()
            .copied()
            .filter(|i| f64::from(left) * weights[*i] / sum > f64::from(caps[*i]))
            .collect();
        if over.is_empty() {
            break;
        }
        for i in over {
            given[i] = caps[i];
            left -= caps[i];
            active.retain(|a| *a != i);
        }
        if active.is_empty() {
            break;
        }
    }
    if !active.is_empty() {
        let sum: f64 = active.iter().map(|i| weights[*i]).sum();
        let mut fractions: Vec<(usize, f64)> = Vec::new();
        let mut assigned = 0u32;
        for &i in &active {
            let ideal = f64::from(left) * weights[i] / sum;
            let floor = (ideal.floor() as u32).min(caps[i]);
            given[i] = floor;
            assigned += floor;
            fractions.push((i, ideal - f64::from(floor)));
        }
        fractions.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut rest = left - assigned;
        while rest > 0 {
            let mut gave = false;
            for (i, _) in &fractions {
                if rest > 0 && given[*i] < caps[*i] {
                    given[*i] += 1;
                    rest -= 1;
                    gave = true;
                }
            }
            if !gave {
                return Err(StageError::Placement("layers do not fit".into()));
            }
        }
    }
    Ok(given)
}

/// Plans a chain over `nodes` for `shape`, starting nearest to `head` (the
/// coordinator), with up to `replicas` replicas per stage.
pub fn plan_chain(
    head: &MemberId,
    shape: &ModelShape,
    nodes: &[NodeSpec],
    probes: &HashMap<(MemberId, MemberId), LinkProbe>,
    mode: SplitMode,
    replicas: usize,
) -> Result<ChainPlan, StageError> {
    if shape.n_layers == 0 || shape.bytes_per_layer == 0 {
        return Err(StageError::Placement("the model has no layers".into()));
    }
    let by_id: HashMap<&MemberId, &NodeSpec> = nodes.iter().map(|n| (&n.id, n)).collect();
    let members: Vec<CostMember> = nodes
        .iter()
        .map(|n| CostMember {
            id: n.id.clone(),
            reachability: n.reachability,
        })
        .collect();
    let hop_bytes = shape.hidden_dim.saturating_mul(4);
    let ordered = order_members(head, &members, probes, hop_bytes);
    let mut excluded: Vec<(MemberId, Exclusion)> = ordered
        .excluded
        .iter()
        .map(|(id, r)| (id.clone(), Exclusion::Unreachable(*r)))
        .collect();
    let chain_nodes: Vec<&NodeSpec> = ordered
        .ordered
        .iter()
        .filter_map(|id| by_id.get(id).copied())
        .collect();
    if chain_nodes.is_empty() {
        return Err(StageError::Placement("no node can carry data".into()));
    }
    let caps: Vec<u32> = chain_nodes
        .iter()
        .map(|n| u32::try_from(n.memory_bytes / shape.bytes_per_layer).unwrap_or(u32::MAX))
        .collect();
    let weights: Vec<f64> = chain_nodes
        .iter()
        .map(|n| match mode {
            SplitMode::Even => 1.0,
            SplitMode::Proportional => f64::from(n.speed.max(f32::MIN_POSITIVE)),
        })
        .collect();
    let given = split_layers(shape.n_layers, &weights, &caps)?;

    // Stages in chain order; nodes given no layers drop out.
    let mut stages: Vec<StagePlan> = Vec::new();
    let mut used: HashMap<&MemberId, u64> = HashMap::new();
    let mut lo = 0u32;
    for (node, layers) in chain_nodes.iter().zip(&given) {
        if *layers == 0 {
            excluded.push((node.id.clone(), Exclusion::NoLayers));
            continue;
        }
        stages.push(StagePlan {
            layer_lo: lo,
            layer_hi: lo + layers,
            primary: node.id.clone(),
            replicas: Vec::new(),
        });
        used.insert(&node.id, u64::from(*layers) * shape.bytes_per_layer);
        lo += layers;
    }

    // Replicas: any data-plane node (in the chain or not) with room left for
    // the range, ranked by rendezvous hash of the range.
    for stage in &mut stages {
        let need = u64::from(stage.layer_hi - stage.layer_lo) * shape.bytes_per_layer;
        let candidates: Vec<String> = chain_nodes
            .iter()
            .filter(|n| n.id != stage.primary)
            .filter(|n| {
                n.memory_bytes
                    .saturating_sub(used.get(&n.id).copied().unwrap_or(0))
                    >= need
            })
            .map(|n| n.id.0.clone())
            .collect();
        let key = format!("{}/{}-{}", shape.model_id, stage.layer_lo, stage.layer_hi);
        stage.replicas = select_holders(PLACEMENT_DOMAIN, &key, &candidates, replicas)
            .into_iter()
            .map(MemberId)
            .collect();
    }
    Ok(ChainPlan { stages, excluded })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tenzro_cluster::link_key;

    #[test]
    fn an_even_split_shares_the_remainder_from_the_front() {
        assert_eq!(split_layers(64, &[1.0; 3], &[64; 3]).unwrap(), [22, 21, 21]);
        assert_eq!(split_layers(64, &[1.0; 4], &[64; 4]).unwrap(), [16; 4]);
    }

    #[test]
    fn a_slower_node_gets_fewer_layers() {
        let got = split_layers(64, &[1.0, 1.0, 0.5, 1.0], &[64; 4]).unwrap();
        assert_eq!(got.iter().sum::<u32>(), 64);
        assert!(got[2] < got[0] && got[2] < got[3], "{got:?}");
        assert_eq!(got, [19, 18, 9, 18]);
    }

    #[test]
    fn a_node_at_its_cap_keeps_the_cap_and_the_others_take_the_rest() {
        let got = split_layers(64, &[1.0; 3], &[5, 64, 64]).unwrap();
        assert_eq!(got, [5, 30, 29]);
        assert!(split_layers(64, &[1.0; 2], &[10, 10]).is_err());
        assert!(split_layers(8, &[1.0, 0.0], &[8, 8]).is_err());
        // A node with no room gets nothing.
        assert_eq!(split_layers(10, &[1.0, 1.0], &[0, 10]).unwrap(), [0, 10]);
    }

    fn node(id: &str, mem: u64, speed: f32) -> NodeSpec {
        NodeSpec {
            id: MemberId::from(id),
            reachability: MemberReachability::Direct,
            memory_bytes: mem,
            speed,
        }
    }

    fn shape() -> ModelShape {
        ModelShape {
            model_id: "m".into(),
            n_layers: 12,
            bytes_per_layer: 10,
            hidden_dim: 8192,
        }
    }

    #[test]
    fn the_chain_follows_link_cost_and_is_deterministic() {
        let head = MemberId::from("head");
        let nodes = [
            node("a", 1000, 1.0),
            node("b", 1000, 1.0),
            node("c", 1000, 1.0),
        ];
        let mut probes = HashMap::new();
        let mut link = |x: &str, y: &str, rtt: f32| {
            probes.insert(
                link_key(&MemberId::from(x), &MemberId::from(y)),
                LinkProbe {
                    rtt_ms: rtt,
                    bandwidth_gbps: 1.0,
                },
            );
        };
        link("head", "c", 1.0);
        link("head", "a", 9.0);
        link("head", "b", 9.0);
        link("c", "a", 2.0);
        link("c", "b", 8.0);
        link("a", "b", 3.0);
        let plan = plan_chain(&head, &shape(), &nodes, &probes, SplitMode::Even, 1).unwrap();
        let order: Vec<&str> = plan.stages.iter().map(|s| s.primary.as_str()).collect();
        assert_eq!(order, ["c", "a", "b"]);
        let ranges: Vec<(u32, u32)> = plan
            .stages
            .iter()
            .map(|s| (s.layer_lo, s.layer_hi))
            .collect();
        assert_eq!(ranges, [(0, 4), (4, 8), (8, 12)]);
        let again = plan_chain(&head, &shape(), &nodes, &probes, SplitMode::Even, 1).unwrap();
        assert_eq!(plan, again);
        // Each node has room for 100 bytes of layers, 40 used: it can back
        // up any other range.
        assert!(
            plan.stages
                .iter()
                .all(|s| s.replicas.len() == 1 && s.replicas[0] != s.primary)
        );
    }

    #[test]
    fn unreachable_nodes_are_left_out_and_replicas_need_room() {
        let head = MemberId::from("head");
        let mut relayed = node("r", 1000, 1.0);
        relayed.reachability = MemberReachability::RelayOnly;
        // 40 bytes holds 4 layers: a and b take 6 and 6 of 12 with 60 each.
        let nodes = [
            node("a", 60, 1.0),
            node("b", 60, 1.0),
            relayed,
            node("spare", 60, 1.0),
        ];
        let plan =
            plan_chain(&head, &shape(), &nodes, &HashMap::new(), SplitMode::Even, 2).unwrap();
        assert!(plan.excluded.iter().any(|(id, e)| id.as_str() == "r"
            && *e == Exclusion::Unreachable(MemberReachability::RelayOnly)));
        // Three eligible nodes of 6 layers each: 4 layers apiece.
        assert_eq!(plan.stages.len(), 3);
        // Used 40 of 60: 20 left, a 40-byte range does not fit anywhere.
        assert!(plan.stages.iter().all(|s| s.replicas.is_empty()));
        let tight = [node("a", 60, 1.0), node("b", 60, 1.0)];
        let plan =
            plan_chain(&head, &shape(), &tight, &HashMap::new(), SplitMode::Even, 2).unwrap();
        assert_eq!(plan.stages.len(), 2);
        let none = plan_chain(
            &head,
            &shape(),
            &tight[..1],
            &HashMap::new(),
            SplitMode::Even,
            1,
        );
        assert!(none.is_err(), "60 bytes hold 6 of 12 layers");
    }
}
