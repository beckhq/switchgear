//! Deterministic multi-day routing simulator.
//!
//! The simulator owns a [`Scheduler`] and a set of accounts, advances a virtual clock, routes
//! synthetic requests, and charges each served request against the chosen account's quota
//! windows. Windows roll over on their `reset_at` (advancing by `window_secs`), so multi-day
//! scenarios — staggered weekly resets, 5h session ceilings, spill-over — play out exactly the
//! same on every run, with no real clock or randomness involved.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use switchgear_core::{
    AccountId, AccountRecord, ProviderKind, RoutingDecision, RoutingRequest, WindowState,
    WindowStatus,
};
use thiserror::Error;

use crate::Scheduler;

/// Utilization at which a simulated window starts reporting `allowed_warning`.
pub const WARNING_UTILIZATION: f64 = 0.80;

#[derive(Debug, Clone, PartialEq, Error)]
pub enum SimError {
    #[error("simulation step must be positive")]
    NonPositiveStep,
    #[error("duplicate account id `{0}`")]
    DuplicateAccount(AccountId),
    #[error("negative request cost for account `{0}`")]
    NegativeCost(AccountId),
}

/// An account under simulation, with how much of each window one request consumes.
#[derive(Debug, Clone)]
pub struct SimAccount {
    pub record: AccountRecord,
    /// Utilization added to the 5h session window per served request.
    pub session_cost_per_request: f64,
    /// Utilization added to the weekly window (and matching model buckets) per served request.
    pub weekly_cost_per_request: f64,
}

/// Quota state of one account at the end of a step.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AccountSnapshot {
    pub session_util: Option<f64>,
    pub weekly_util: Option<f64>,
}

/// What happened during one simulated step.
#[derive(Debug, Clone, PartialEq)]
pub struct StepRecord {
    /// Clock at which this step's requests were routed.
    pub at: DateTime<Utc>,
    /// Requests served per account during the step.
    pub served: BTreeMap<AccountId, u32>,
    /// Requests no account could take.
    pub unserved: u32,
    /// Account the first request of the step went to.
    pub leader: Option<AccountId>,
    /// Quota state after the step's requests were charged.
    pub snapshot: BTreeMap<AccountId, AccountSnapshot>,
}

/// Summary of a whole run.
#[derive(Debug, Clone, PartialEq)]
pub struct SimReport {
    pub steps: Vec<StepRecord>,
    pub totals: BTreeMap<AccountId, u64>,
    pub unserved: u64,
}

impl SimReport {
    pub fn total_for(&self, id: &AccountId) -> u64 {
        self.totals.get(id).copied().unwrap_or(0)
    }
}

/// Deterministic simulator over a scheduler and its accounts.
#[derive(Debug, Clone)]
pub struct Simulator {
    scheduler: Scheduler,
    accounts: Vec<SimAccount>,
    now: DateTime<Utc>,
}

impl Simulator {
    pub fn new(
        scheduler: Scheduler,
        accounts: Vec<SimAccount>,
        start: DateTime<Utc>,
    ) -> Result<Self, SimError> {
        let mut seen = std::collections::BTreeSet::new();
        for a in &accounts {
            let id = &a.record.config.id;
            if !seen.insert(id.clone()) {
                return Err(SimError::DuplicateAccount(id.clone()));
            }
            if a.session_cost_per_request < 0.0 || a.weekly_cost_per_request < 0.0 {
                return Err(SimError::NegativeCost(id.clone()));
            }
        }
        let mut sim = Self {
            scheduler,
            accounts,
            now: start,
        };
        sim.roll_windows();
        Ok(sim)
    }

    pub fn now(&self) -> DateTime<Utc> {
        self.now
    }

    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    pub fn scheduler_mut(&mut self) -> &mut Scheduler {
        &mut self.scheduler
    }

    pub fn accounts(&self) -> &[SimAccount] {
        &self.accounts
    }

    pub fn account(&self, id: &AccountId) -> Option<&SimAccount> {
        self.accounts.iter().find(|a| &a.record.config.id == id)
    }

    /// Account records as the scheduler sees them.
    pub fn records(&self) -> Vec<AccountRecord> {
        self.accounts.iter().map(|a| a.record.clone()).collect()
    }

    /// Advance the clock and roll over any windows whose reset has passed.
    pub fn advance(&mut self, by: Duration) -> Result<(), SimError> {
        if by <= Duration::zero() {
            return Err(SimError::NonPositiveStep);
        }
        self.now += by;
        self.roll_windows();
        Ok(())
    }

    /// Route one request at the current time and charge it to the chosen account.
    pub fn route(&mut self, req: &RoutingRequest) -> Option<RoutingDecision> {
        let records = self.records();
        let decision = self.scheduler.select(&records, req, self.now)?;
        let now = self.now;
        if let Some(account) = self
            .accounts
            .iter_mut()
            .find(|a| a.record.config.id == decision.account_id)
        {
            charge(account, &req.model, now);
        }
        Some(decision)
    }

    /// Route `requests` requests at the current time, then advance the clock by `step`.
    pub fn step(
        &mut self,
        req: &RoutingRequest,
        requests: u32,
        step: Duration,
    ) -> Result<StepRecord, SimError> {
        if step <= Duration::zero() {
            return Err(SimError::NonPositiveStep);
        }
        let at = self.now;
        let mut served = BTreeMap::new();
        let mut unserved = 0;
        let mut leader = None;
        for i in 0..requests {
            match self.route(req) {
                Some(decision) => {
                    if i == 0 {
                        leader = Some(decision.account_id.clone());
                    }
                    *served.entry(decision.account_id).or_insert(0) += 1;
                }
                None => unserved += 1,
            }
        }
        let snapshot = self
            .accounts
            .iter()
            .map(|a| {
                let q = &a.record.quota;
                (
                    a.record.config.id.clone(),
                    AccountSnapshot {
                        session_util: q.session_5h.as_ref().map(|w| w.utilization),
                        weekly_util: q.weekly_7d.as_ref().map(|w| w.utilization),
                    },
                )
            })
            .collect();
        self.advance(step)?;
        Ok(StepRecord {
            at,
            served,
            unserved,
            leader,
            snapshot,
        })
    }

    /// Run `steps` steps of `requests_per_step` requests each.
    pub fn run(
        &mut self,
        req: &RoutingRequest,
        steps: usize,
        requests_per_step: u32,
        step: Duration,
    ) -> Result<SimReport, SimError> {
        let mut records = Vec::with_capacity(steps);
        let mut totals: BTreeMap<AccountId, u64> = self
            .accounts
            .iter()
            .map(|a| (a.record.config.id.clone(), 0))
            .collect();
        let mut unserved = 0u64;
        for _ in 0..steps {
            let record = self.step(req, requests_per_step, step)?;
            for (id, n) in &record.served {
                *totals.entry(id.clone()).or_insert(0) += u64::from(*n);
            }
            unserved += u64::from(record.unserved);
            records.push(record);
        }
        Ok(SimReport {
            steps: records,
            totals,
            unserved,
        })
    }

    /// Reset every window whose `reset_at` has passed, as a fresh upstream observation would.
    fn roll_windows(&mut self) {
        let now = self.now;
        for account in &mut self.accounts {
            let quota = &mut account.record.quota;
            let windows = quota
                .session_5h
                .iter_mut()
                .chain(quota.weekly_7d.iter_mut())
                .chain(quota.model_buckets.values_mut());
            for window in windows {
                roll_window(window, now);
            }
            quota.observed_at = Some(now);
        }
    }
}

fn roll_window(window: &mut WindowState, now: DateTime<Utc>) {
    let Some(mut reset_at) = window.reset_at else {
        return;
    };
    if now < reset_at {
        return;
    }
    let len = i64::try_from(window.window_secs)
        .ok()
        .filter(|s| *s > 0)
        .and_then(Duration::try_seconds);
    match len {
        Some(len) => {
            while reset_at <= now {
                reset_at += len;
            }
            window.reset_at = Some(reset_at);
        }
        None => window.reset_at = None,
    }
    window.utilization = 0.0;
    window.status = WindowStatus::Allowed;
}

fn charge(account: &mut SimAccount, model: &str, now: DateTime<Utc>) {
    let session_cost = account.session_cost_per_request;
    let weekly_cost = account.weekly_cost_per_request;
    let quota = &mut account.record.quota;
    if let Some(w) = quota.session_5h.as_mut() {
        add_usage(w, session_cost);
    }
    if let Some(w) = quota.weekly_7d.as_mut() {
        add_usage(w, weekly_cost);
    }
    for (key, w) in quota.model_buckets.iter_mut() {
        if crate::evaluate::bucket_matches(key, model) {
            add_usage(w, weekly_cost);
        }
    }
    quota.observed_at = Some(now);
    account.record.health.total_success += 1;
    account.record.updated_at = now;
}

fn add_usage(window: &mut WindowState, cost: f64) {
    window.utilization += cost;
    window.status = if window.utilization >= 1.0 {
        WindowStatus::Rejected
    } else if window.utilization >= WARNING_UTILIZATION {
        WindowStatus::AllowedWarning
    } else {
        WindowStatus::Allowed
    };
}

/// Convenience request for simulations: no session key, nothing excluded.
pub fn sim_request(provider: ProviderKind, model: impl Into<String>) -> RoutingRequest {
    RoutingRequest {
        provider,
        model: model.into(),
        session_key: None,
        exclude: Vec::new(),
        scope: None,
        background: false,
    }
}
