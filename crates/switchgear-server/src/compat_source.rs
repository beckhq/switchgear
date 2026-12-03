//! [`CompatDataSource`] backed by the hub's store and key checks.

use crate::proxy::model_infos_for_accounts;
use crate::state::HubState;
use std::sync::Arc;
use switchgear_compat::{AccountRecord, CompatDataSource, ModelInfo};

pub(crate) struct HubCompatSource(pub(crate) Arc<HubState>);

impl CompatDataSource for HubCompatSource {
    fn accounts(&self) -> Vec<AccountRecord> {
        self.0.store.list_accounts()
    }

    fn models(&self) -> Vec<ModelInfo> {
        model_infos_for_accounts(&self.0.store.list_accounts())
    }

    fn verify_management_key(&self, candidate: &str) -> bool {
        self.0.store.verify_management_key(candidate)
    }

    fn verify_client_key(&self, candidate: &str) -> bool {
        self.0.verify_client_key(candidate)
    }
}
