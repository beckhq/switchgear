//! Primary/Standby lease & heartbeat, encrypted state replication, and edge forwarder.
//!
//! * [`ClusterCoordinator`] tracks this hub's role, promotes a Standby when the Primary
//!   goes quiet for `failover_timeout_ms`, and replicates AEAD-encrypted snapshots with
//!   `(generation, seq)` fencing so a returning ex-Primary cannot roll back rotated
//!   OAuth refresh tokens.
//! * [`cluster_router`] serves `/internal/cluster/*` behind the PSK-derived
//!   `X-Switchgear-Cluster-Auth` header.
//! * [`EdgeForwarder`] is the credential-free edge: it streams requests to the first
//!   healthy hub and fails over before any response bytes are sent.

mod clock;
mod coordinator;
mod edge;
mod error;
pub mod protocol;
mod router;

pub use clock::{Clock, ManualClock, SystemClock};
pub use coordinator::{
    ClusterAction, ClusterCoordinator, PeerResult, ReconcileReport, RefreshGuard,
};
pub use edge::{EdgeForwarder, ForwardBody, ForwardedResponse, HubHealth};
pub use error::ClusterError;
pub use protocol::CLUSTER_AUTH_HEADER;
pub use router::cluster_router;
pub use switchgear_core::{ClusterConfig, ClusterRole, EdgeConfig, PeerConfig, PeerStatus};

#[cfg(test)]
mod tests;
