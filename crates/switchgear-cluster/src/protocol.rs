//! Wire types for `/internal/cluster/*`. None of them carry plaintext secrets:
//! credentials only travel inside [`ReplicatedSnapshot`]'s AEAD envelope.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use switchgear_core::{ClusterRole, CredentialVersion, PeerStatus, ProviderKind};
use switchgear_store::{ReconcileOutcome, ReplicatedSnapshot};

/// Header carrying the HKDF-derived cluster bearer token.
pub const CLUSTER_AUTH_HEADER: &str = "x-switchgear-cluster-auth";

pub const PATH_STATUS: &str = "/internal/cluster/status";
pub const PATH_HEARTBEAT: &str = "/internal/cluster/heartbeat";
pub const PATH_REPLICATE: &str = "/internal/cluster/replicate";
pub const PATH_RECONCILE: &str = "/internal/cluster/reconcile";
pub const PATH_STEP_DOWN: &str = "/internal/cluster/step-down";

/// Identity and standing of a node, included in every message and reply.
///
/// `term` is the generation this node leads while Primary (0 otherwise). Two Primaries
/// resolve by higher `term`, then lower `priority`, then lower `node_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub node_id: String,
    pub url: Option<String>,
    pub role: ClusterRole,
    pub term: u64,
    pub priority: u32,
    pub version: CredentialVersion,
    /// Providers for which this node has OAuth refresh configured (non-secret capability flags).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_refresh_providers: Option<Vec<ProviderKind>>,
    /// Switchgear binary version running on this node (e.g. `"0.2.2"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatMessage {
    pub from: NodeInfo,
    pub sent_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatAck {
    pub node: NodeInfo,
    /// False when the receiver is a Primary that outranks the sender.
    pub accepted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatus {
    pub node: NodeInfo,
    pub primary_id: Option<String>,
    pub primary_url: Option<String>,
    pub peers: Vec<PeerStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicateResponse {
    pub node: NodeInfo,
    pub accepted: bool,
    pub outcome: Option<ReconcileOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileRequest {
    pub from: NodeInfo,
    pub snapshot: ReplicatedSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileResponse {
    pub node: NodeInfo,
    /// What the responder adopted from the request's snapshot.
    pub outcome: ReconcileOutcome,
    /// The responder's own snapshot, present when it holds a higher version than the request.
    pub snapshot: Option<ReplicatedSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepDownRequest {
    pub from: NodeInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepDownResponse {
    pub node: NodeInfo,
    pub stepped_down: bool,
    /// Final flushed state of the departing Primary.
    pub snapshot: Option<ReplicatedSnapshot>,
}
