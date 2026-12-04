//! Deterministic test fixtures: a fixed clock and an account builder.

use chrono::{DateTime, Duration, TimeZone, Utc};
use switchgear_core::{
    AccountConfig, AccountHealth, AccountId, AccountRecord, CredentialVersion, OverageState,
    ProviderKind, QuotaSnapshot, RoutingConfig, RoutingPolicy, RoutingRequest, WindowState,
    WindowStatus,
};

pub const MODEL: &str = "claude-sonnet-4-5";
pub const SESSION_SECS: u64 = 5 * 3600;
pub const WEEK_SECS: u64 = 7 * 24 * 3600;

/// Fixed simulation epoch.
pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 5, 0, 0, 0).unwrap()
}

pub fn hours(h: f64) -> Duration {
    Duration::seconds((h * 3600.0).round() as i64)
}

pub fn minutes(m: i64) -> Duration {
    Duration::minutes(m)
}

pub fn id(s: &str) -> AccountId {
    AccountId::new(s)
}

pub fn config(policy: RoutingPolicy) -> RoutingConfig {
    RoutingConfig {
        policy,
        ..RoutingConfig::default()
    }
}

pub fn request() -> RoutingRequest {
    RoutingRequest {
        provider: ProviderKind::Anthropic,
        model: MODEL.to_string(),
        session_key: None,
        exclude: Vec::new(),
        scope: None,
        background: false,
    }
}

pub fn session_request(key: &str) -> RoutingRequest {
    RoutingRequest {
        session_key: Some(key.to_string()),
        ..request()
    }
}

pub fn window(util: f64, reset_at: DateTime<Utc>, window_secs: u64) -> WindowState {
    WindowState {
        utilization: util,
        reset_at: Some(reset_at),
        status: if util >= 1.0 {
            WindowStatus::Rejected
        } else {
            WindowStatus::Allowed
        },
        window_secs,
    }
}

pub struct AccountBuilder {
    rec: AccountRecord,
}

pub fn account(name: &str) -> AccountBuilder {
    AccountBuilder {
        rec: AccountRecord {
            config: AccountConfig {
                id: id(name),
                provider: ProviderKind::Anthropic,
                label: name.to_string(),
                email: None,
                capacity_weight: 1.0,
                priority: 100,
                allow_overage: false,
                enabled: true,
                has_session_limit: None,
                tags: Vec::new(),
                base_url: None,
            },
            quota: QuotaSnapshot::default(),
            health: AccountHealth::default(),
            version: CredentialVersion::new(1, 1),
            created_at: t0(),
            updated_at: t0(),
            last_refresh: None,
            auth_type: "oauth".to_string(),
        },
    }
}

impl AccountBuilder {
    pub fn weight(mut self, w: f64) -> Self {
        self.rec.config.capacity_weight = w;
        self
    }

    pub fn priority(mut self, p: i32) -> Self {
        self.rec.config.priority = p;
        self
    }

    pub fn allow_overage(mut self, allow: bool) -> Self {
        self.rec.config.allow_overage = allow;
        self
    }

    pub fn disabled(mut self) -> Self {
        self.rec.config.enabled = false;
        self
    }

    pub fn provider(mut self, p: ProviderKind) -> Self {
        self.rec.config.provider = p;
        self
    }

    pub fn session_limit(mut self, v: Option<bool>) -> Self {
        self.rec.config.has_session_limit = v;
        self
    }

    /// Weekly window `util` used, resetting `hours_left` after `t0()`.
    pub fn weekly(mut self, util: f64, hours_left: f64) -> Self {
        self.rec.quota.weekly_7d = Some(window(util, t0() + hours(hours_left), WEEK_SECS));
        self
    }

    pub fn weekly_status(mut self, status: WindowStatus) -> Self {
        self.rec
            .quota
            .weekly_7d
            .as_mut()
            .expect("weekly window")
            .status = status;
        self
    }

    /// 5h session window `util` used, resetting `hours_left` after `t0()`.
    pub fn session(mut self, util: f64, hours_left: f64) -> Self {
        self.rec.quota.session_5h = Some(window(util, t0() + hours(hours_left), SESSION_SECS));
        self
    }

    pub fn bucket(mut self, key: &str, util: f64, hours_left: f64) -> Self {
        self.rec.quota.model_buckets.insert(
            key.to_string(),
            window(util, t0() + hours(hours_left), WEEK_SECS),
        );
        self
    }

    pub fn overage(mut self, status: WindowStatus) -> Self {
        self.rec.quota.overage = Some(OverageState {
            status,
            utilization: None,
            reset_at: None,
            disabled_reason: None,
        });
        self
    }

    pub fn tags(mut self, tags: &[&str]) -> Self {
        self.rec.config.tags = tags.iter().map(|t| t.to_string()).collect();
        self
    }

    pub fn cooldown_until(mut self, until: DateTime<Utc>) -> Self {
        self.rec.health.cooldown_until = Some(until);
        self.rec.health.cooldown_reason = Some("429".to_string());
        self
    }

    pub fn build(self) -> AccountRecord {
        self.rec
    }
}

pub fn find<'a>(accounts: &'a mut [AccountRecord], name: &str) -> &'a mut AccountRecord {
    accounts
        .iter_mut()
        .find(|a| a.config.id.as_str() == name)
        .expect("account exists")
}

pub fn approx(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}
