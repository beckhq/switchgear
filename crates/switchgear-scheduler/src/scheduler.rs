//! The stateful scheduler: policy scoring, smooth weighted round-robin, operator overrides,
//! session affinity, and the routing event ring buffer.
//!
//! Every method that depends on time takes `now` explicitly, so behaviour is fully
//! deterministic and testable without a real clock.

use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use switchgear_core::{
    AccountId, AccountRecord, AccountScoreBreakdown, ExclusionReason, OverrideKind,
    RouteExplanation, RoutingConfig, RoutingDecision, RoutingEvent, RoutingPolicy, RoutingRequest,
    TemporaryOverride,
};

use crate::evaluate::{self, PacingMetrics};

/// Default number of routing events kept for the live feed.
pub const DEFAULT_EVENT_CAPACITY: usize = 200;
/// Offset that puts every positive-surplus account above every behind-pace account
/// under `DrainExpiring`.
pub const SURPLUS_SCORE_OFFSET: f64 = 1000.0;

#[derive(Debug, Clone, PartialEq)]
struct AffinityEntry {
    account_id: AccountId,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Override,
    Affinity,
    Policy,
}

/// One account's evaluation inside a routing plan.
#[derive(Debug, Clone)]
struct Candidate<'a> {
    account: &'a AccountRecord,
    excluded: Option<ExclusionReason>,
    metrics: PacingMetrics,
    score: f64,
    /// `DrainExpiring`: positive pacing surplus. `FillFirst`: in the top priority tier.
    /// `PacedBalance`: always true for eligible accounts.
    preferred: bool,
    rationale: String,
}

/// Everything `explain` reports and `select` acts on, computed without mutating state.
#[derive(Debug)]
struct Plan<'a> {
    /// Eligible candidates in rank order, then excluded ones in input order.
    candidates: Vec<Candidate<'a>>,
    /// Index into `candidates` of the chosen account, and how it was chosen.
    chosen: Option<(usize, Route)>,
    reason: String,
    /// Smooth WRR participants and weights, when the policy uses round-robin.
    wrr: Vec<(AccountId, f64)>,
}

/// Deterministic quota-pacing scheduler.
#[derive(Debug, Clone)]
pub struct Scheduler {
    config: RoutingConfig,
    overrides: BTreeMap<AccountId, TemporaryOverride>,
    affinity: BTreeMap<String, AffinityEntry>,
    wrr_current: BTreeMap<AccountId, f64>,
    events: VecDeque<RoutingEvent>,
    event_capacity: usize,
}

impl Scheduler {
    pub fn new(config: RoutingConfig) -> Self {
        Self::with_event_capacity(config, DEFAULT_EVENT_CAPACITY)
    }

    /// Like [`Scheduler::new`], keeping at most `capacity` recent routing events (minimum 1).
    pub fn with_event_capacity(config: RoutingConfig, capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            config,
            overrides: BTreeMap::new(),
            affinity: BTreeMap::new(),
            wrr_current: BTreeMap::new(),
            events: VecDeque::with_capacity(capacity),
            event_capacity: capacity,
        }
    }

    pub fn config(&self) -> &RoutingConfig {
        &self.config
    }

    pub fn policy(&self) -> RoutingPolicy {
        self.config.policy
    }

    /// Switch policy live. Round-robin state is reset when the policy actually changes.
    pub fn set_policy(&mut self, policy: RoutingPolicy) {
        if self.config.policy != policy {
            self.config.policy = policy;
            self.wrr_current.clear();
        }
    }

    /// Install an override, replacing any existing override for the same account.
    pub fn set_override(&mut self, override_: TemporaryOverride) {
        self.overrides
            .insert(override_.account_id.clone(), override_);
    }

    pub fn clear_override(&mut self, account_id: &AccountId) {
        self.overrides.remove(account_id);
    }

    /// Overrides that have not expired at `now`, ordered by account id.
    pub fn active_overrides(&self, now: DateTime<Utc>) -> Vec<TemporaryOverride> {
        self.overrides
            .values()
            .filter(|o| o.expires_at > now)
            .cloned()
            .collect()
    }

    /// Drop expired overrides and session affinity entries.
    pub fn prune_expired(&mut self, now: DateTime<Utc>) {
        self.overrides.retain(|_, o| o.expires_at > now);
        self.affinity.retain(|_, e| e.expires_at > now);
    }

    /// Bind `session_key` to `account_id` for `session_affinity_ttl_secs` from `now`.
    pub fn bind_affinity(
        &mut self,
        session_key: String,
        account_id: AccountId,
        now: DateTime<Utc>,
    ) {
        let expires_at = now + self.affinity_ttl();
        self.affinity.insert(
            session_key,
            AffinityEntry {
                account_id,
                expires_at,
            },
        );
    }

    pub fn clear_affinity(&mut self, session_key: &str) {
        self.affinity.remove(session_key);
    }

    /// Currently bound non-expired account for `session_key`, without mutating state.
    pub fn bound_account(&self, session_key: &str, now: DateTime<Utc>) -> Option<AccountId> {
        self.affinity
            .get(session_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.account_id.clone())
    }

    /// Number of session bindings still live at `now`.
    pub fn affinity_count(&self, now: DateTime<Utc>) -> usize {
        self.affinity
            .values()
            .filter(|e| e.expires_at > now)
            .count()
    }

    /// Most recent routing decisions, oldest first.
    pub fn recent_events(&self) -> Vec<RoutingEvent> {
        self.events.iter().cloned().collect()
    }

    /// Explain how a request would be routed right now, without changing any state.
    /// The `selected` account is exactly what the next [`Scheduler::select`] would return.
    pub fn explain(
        &self,
        accounts: &[AccountRecord],
        req: &RoutingRequest,
        now: DateTime<Utc>,
    ) -> RouteExplanation {
        let plan = self.plan(accounts, req, now);
        let chosen = plan.chosen;
        let candidates = plan
            .candidates
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let route = chosen.and_then(|(ci, r)| (ci == i).then_some(r));
                breakdown(c, route)
            })
            .collect();
        RouteExplanation {
            policy: self.config.policy,
            provider: req.provider,
            model: req.model.clone(),
            evaluated_at: now,
            selected: chosen.map(|(i, _)| plan.candidates[i].account.config.id.clone()),
            selection_reason: plan.reason,
            candidates,
        }
    }

    /// Choose an account for `req`, updating round-robin state, session affinity and the
    /// event feed. Returns `None` when no account is eligible.
    pub fn select(
        &mut self,
        accounts: &[AccountRecord],
        req: &RoutingRequest,
        now: DateTime<Utc>,
    ) -> Option<RoutingDecision> {
        let plan = self.plan(accounts, req, now);
        let Some((index, route)) = plan.chosen else {
            tracing::debug!(model = %req.model, reason = %plan.reason, "no eligible account");
            return None;
        };
        let chosen = &plan.candidates[index];
        let account_id = chosen.account.config.id.clone();
        let label = chosen.account.config.label.clone();
        let score = chosen.score;

        if route == Route::Policy {
            self.advance_wrr(&plan.wrr, &account_id);
        }
        if self.config.session_affinity
            && let Some(key) = &req.session_key
        {
            self.bind_affinity(key.clone(), account_id.clone(), now);
        }

        let decision = RoutingDecision {
            account_id: account_id.clone(),
            policy: self.config.policy,
            via_affinity: route == Route::Affinity,
            via_override: route == Route::Override,
            reason: plan.reason,
            score,
        };
        tracing::debug!(
            account = %account_id,
            policy = ?decision.policy,
            via_affinity = decision.via_affinity,
            via_override = decision.via_override,
            "routed request"
        );
        self.push_event(RoutingEvent {
            timestamp: now,
            provider: req.provider,
            model: req.model.clone(),
            selected: account_id,
            label,
            policy: decision.policy,
            via_affinity: decision.via_affinity,
            reason: decision.reason.clone(),
        });
        Some(decision)
    }

    fn affinity_ttl(&self) -> Duration {
        let secs = i64::try_from(self.config.session_affinity_ttl_secs).unwrap_or(i64::MAX);
        Duration::try_seconds(secs).unwrap_or(Duration::MAX)
    }

    fn override_for(&self, account_id: &AccountId, now: DateTime<Utc>) -> Option<OverrideKind> {
        self.overrides
            .get(account_id)
            .filter(|o| o.expires_at > now)
            .map(|o| o.kind)
    }

    fn push_event(&mut self, event: RoutingEvent) {
        while self.events.len() >= self.event_capacity {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    /// Smooth weighted round-robin (nginx-style): every participant gains its weight,
    /// the pick loses the total.
    fn advance_wrr(&mut self, participants: &[(AccountId, f64)], picked: &AccountId) {
        let total: f64 = participants.iter().map(|(_, w)| *w).sum();
        if participants.is_empty() || total <= 0.0 {
            return;
        }
        for (id, weight) in participants {
            *self.wrr_current.entry(id.clone()).or_insert(0.0) += weight;
        }
        *self.wrr_current.entry(picked.clone()).or_insert(0.0) -= total;
    }

    /// The account the next WRR step would pick, without mutating state.
    fn peek_wrr(&self, participants: &[(AccountId, f64)]) -> Option<AccountId> {
        let total: f64 = participants.iter().map(|(_, w)| *w).sum();
        if total <= 0.0 {
            return None;
        }
        participants
            .iter()
            .map(|(id, w)| (id, self.wrr_current.get(id).copied().unwrap_or(0.0) + w))
            .max_by(|(ida, a), (idb, b)| a.total_cmp(b).then_with(|| idb.cmp(ida)))
            .map(|(id, _)| id.clone())
    }

    fn plan<'a>(
        &self,
        accounts: &'a [AccountRecord],
        req: &RoutingRequest,
        now: DateTime<Utc>,
    ) -> Plan<'a> {
        let policy = self.config.policy;
        let threshold = self.config.overage_guard_threshold;

        let mut eligible: Vec<Candidate<'a>> = Vec::new();
        let mut excluded: Vec<Candidate<'a>> = Vec::new();
        for account in accounts {
            let paused = self.override_for(&account.config.id, now) == Some(OverrideKind::Pause);
            let reason = evaluate::exclusion_with_reserve(
                account,
                req,
                paused,
                threshold,
                &self.config.reserve,
                now,
            );
            let metrics = evaluate::pacing_metrics(account, now);
            let candidate = Candidate {
                account,
                rationale: match &reason {
                    Some(r) => format!("excluded: {}", evaluate::exclusion_text(r)),
                    None => String::new(),
                },
                excluded: reason,
                metrics,
                score: 0.0,
                preferred: false,
            };
            if candidate.excluded.is_some() {
                excluded.push(candidate);
            } else {
                eligible.push(candidate);
            }
        }

        let wrr = score_and_rank(policy, &mut eligible);
        let eligible_count = eligible.len();
        let excluded_count = excluded.len();
        let mut candidates = eligible;
        candidates.extend(excluded);

        let position = |id: &AccountId| {
            candidates[..eligible_count]
                .iter()
                .position(|c| &c.account.config.id == id)
        };

        // 1. An active Pin on an eligible account wins.
        let pinned = self
            .overrides
            .values()
            .filter(|o| o.kind == OverrideKind::Pin && o.expires_at > now)
            .find_map(|o| position(&o.account_id).map(|i| (i, o)));
        if let Some((i, o)) = pinned {
            let reason = match &o.reason {
                Some(why) => format!("pinned by operator override until {} ({why})", o.expires_at),
                None => format!("pinned by operator override until {}", o.expires_at),
            };
            return Plan {
                candidates,
                chosen: Some((i, Route::Override)),
                reason,
                wrr,
            };
        }

        // 2. A live session binding to a still-eligible account is reused.
        if self.config.session_affinity
            && let Some(key) = &req.session_key
            && let Some(entry) = self.affinity.get(key).filter(|e| e.expires_at > now)
            && let Some(i) = position(&entry.account_id)
        {
            return Plan {
                candidates,
                chosen: Some((i, Route::Affinity)),
                reason: format!(
                    "session affinity: reusing {} (binding live until {})",
                    entry.account_id, entry.expires_at
                ),
                wrr,
            };
        }

        // 3. Policy pick.
        if eligible_count == 0 {
            let out_of_scope = candidates
                .iter()
                .filter(|c| c.excluded == Some(ExclusionReason::NotInKeyScope))
                .count();
            let reason = if excluded_count == 0 {
                "no accounts configured".to_string()
            } else if req.scope.is_some() && out_of_scope == excluded_count {
                "no account is inside the client key's scope".to_string()
            } else if req.scope.is_some() {
                format!(
                    "no eligible account in the client key's scope ({} in scope, all unavailable; {out_of_scope} outside scope)",
                    excluded_count - out_of_scope
                )
            } else {
                format!("no eligible account ({excluded_count} excluded)")
            };
            return Plan {
                candidates,
                chosen: None,
                reason,
                wrr,
            };
        }
        let index = self
            .peek_wrr(&wrr)
            .and_then(|id| position(&id))
            .unwrap_or(0);
        let reason = policy_reason(policy, &candidates[index]);
        Plan {
            candidates,
            chosen: Some((index, Route::Policy)),
            reason,
            wrr,
        }
    }
}

/// Score eligible candidates for `policy`, sort them into rank order, and return the
/// smooth-WRR participants (empty for `DrainExpiring`, which always takes the top rank).
fn score_and_rank(policy: RoutingPolicy, eligible: &mut [Candidate<'_>]) -> Vec<(AccountId, f64)> {
    match policy {
        RoutingPolicy::DrainExpiring => {
            for c in eligible.iter_mut() {
                let m = &c.metrics;
                let weight = c.account.config.capacity_weight.max(0.0);
                if m.pacing_surplus > 0.0 {
                    c.preferred = true;
                    c.score = SURPLUS_SCORE_OFFSET
                        + (m.pacing_surplus * weight / m.hours_left) * m.bottleneck_boost * 100.0;
                    c.rationale = format!(
                        "ahead of pace: {:.1}% left vs {:.1}% linear, {:.1}h to weekly reset, surplus {:+.3}, bottleneck x{:.2}",
                        m.weekly_remaining * 100.0,
                        m.linear_pace_remaining * 100.0,
                        m.hours_left,
                        m.pacing_surplus,
                        m.bottleneck_boost,
                    );
                } else {
                    c.preferred = false;
                    c.score = (m.weekly_remaining * weight / m.hours_left)
                        * (1.0 - 0.5 * m.effective_5h_util);
                    c.rationale = format!(
                        "behind pace: {:.1}% left vs {:.1}% linear, {:.1}h to weekly reset, surplus {:+.3}",
                        m.weekly_remaining * 100.0,
                        m.linear_pace_remaining * 100.0,
                        m.hours_left,
                        m.pacing_surplus,
                    );
                }
            }
            eligible.sort_by(|a, b| {
                b.preferred
                    .cmp(&a.preferred)
                    .then_with(|| b.score.total_cmp(&a.score))
                    .then_with(|| a.metrics.hours_left.total_cmp(&b.metrics.hours_left))
                    .then_with(|| a.account.config.id.cmp(&b.account.config.id))
            });
            Vec::new()
        }
        RoutingPolicy::PacedBalance => {
            for c in eligible.iter_mut() {
                let m = &c.metrics;
                let weight = c.account.config.capacity_weight.max(0.0);
                c.preferred = true;
                c.score = (m.weekly_remaining * weight / m.hours_left)
                    * (1.0 - 0.5 * m.effective_5h_util);
                c.rationale = format!(
                    "sustainable burn rate {:.4}/h ({:.1}% left x{} over {:.1}h, 5h use {:.1}%)",
                    c.score,
                    m.weekly_remaining * 100.0,
                    weight,
                    m.hours_left,
                    m.effective_5h_util * 100.0,
                );
            }
            sort_by_score(eligible);
            eligible
                .iter()
                .map(|c| (c.account.config.id.clone(), c.score.max(0.0)))
                .collect()
        }
        RoutingPolicy::FillFirst => {
            let top = eligible.iter().map(|c| c.account.config.priority).max();
            for c in eligible.iter_mut() {
                let weight = c.account.config.capacity_weight.max(0.0);
                let priority = c.account.config.priority;
                c.preferred = Some(priority) == top;
                if c.preferred {
                    c.score = weight;
                    c.rationale =
                        format!("top priority tier {priority}, round-robin weight {weight}");
                } else {
                    c.score = 0.0;
                    c.rationale = format!(
                        "lower priority tier {priority} (top tier is {})",
                        top.unwrap_or(priority)
                    );
                }
            }
            eligible.sort_by(|a, b| {
                b.account
                    .config
                    .priority
                    .cmp(&a.account.config.priority)
                    .then_with(|| b.score.total_cmp(&a.score))
                    .then_with(|| a.account.config.id.cmp(&b.account.config.id))
            });
            eligible
                .iter()
                .filter(|c| c.preferred)
                .map(|c| (c.account.config.id.clone(), c.score))
                .collect()
        }
    }
}

fn sort_by_score(eligible: &mut [Candidate<'_>]) {
    eligible.sort_by(|a, b| match b.score.total_cmp(&a.score) {
        Ordering::Equal => a.account.config.id.cmp(&b.account.config.id),
        other => other,
    });
}

fn policy_reason(policy: RoutingPolicy, c: &Candidate<'_>) -> String {
    let id = &c.account.config.id;
    match policy {
        RoutingPolicy::DrainExpiring if c.preferred => format!(
            "drain-expiring: {id} has the most urgent unused quota (surplus {:+.3}, {:.1}h to reset)",
            c.metrics.pacing_surplus, c.metrics.hours_left
        ),
        RoutingPolicy::DrainExpiring => format!(
            "drain-expiring: every account is behind pace; {id} has the highest sustainable rate"
        ),
        RoutingPolicy::PacedBalance => format!(
            "paced-balance: weighted round-robin by sustainable burn rate ({:.4}/h for {id})",
            c.score
        ),
        RoutingPolicy::FillFirst => format!(
            "fill-first: priority tier {}, weighted round-robin ({id})",
            c.account.config.priority
        ),
    }
}

fn breakdown(c: &Candidate<'_>, route: Option<Route>) -> AccountScoreBreakdown {
    let m = &c.metrics;
    let mut rationale = c.rationale.clone();
    match route {
        Some(Route::Override) => rationale.push_str("; selected: pinned by override"),
        Some(Route::Affinity) => rationale.push_str("; selected: session affinity"),
        Some(Route::Policy) => rationale.push_str("; selected"),
        None => {}
    }
    AccountScoreBreakdown {
        account_id: c.account.config.id.clone(),
        label: c.account.config.label.clone(),
        eligible: c.excluded.is_none(),
        excluded_reason: c.excluded.clone(),
        score: c.score,
        capacity_weight: c.account.config.capacity_weight,
        priority: c.account.config.priority,
        weekly_remaining: Some(m.weekly_remaining),
        weekly_hours_left: Some(m.hours_left),
        pacing_surplus: Some(m.pacing_surplus),
        session_5h_remaining: m.session_5h_remaining,
        bottleneck_boost: m.bottleneck_boost,
        pinned_by_affinity: route == Some(Route::Affinity),
        pinned_by_override: route == Some(Route::Override),
        rationale,
    }
}
