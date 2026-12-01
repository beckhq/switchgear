use switchgear_core::ClusterRole;
use switchgear_store::StoreError;
use thiserror::Error;

/// Errors from cluster coordination and edge forwarding. Never carries secret material.
#[derive(Debug, Error)]
pub enum ClusterError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("peer request failed: {0}")]
    Transport(String),
    #[error("peer {peer} rejected the request with HTTP {status}")]
    PeerRejected { peer: String, status: u16 },
    #[error("peer {peer} sent an invalid response: {message}")]
    InvalidResponse { peer: String, message: String },
    #[error("this node is not the primary (role: {0})")]
    NotPrimary(ClusterRole),
    #[error("this node is not a standby (role: {0})")]
    NotStandby(ClusterRole),
    #[error("no primary hub is known or reachable")]
    NoPrimary,
    #[error("no hubs are configured")]
    NoHubs,
    #[error("all hubs failed; last error: {0}")]
    AllHubsFailed(String),
    #[error("upstream stream error: {0}")]
    Stream(String),
    #[error("invalid configuration: {0}")]
    Config(String),
}
