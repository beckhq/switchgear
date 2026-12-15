//! Strict role-matrix capacity oracle tests: built-in defaults, custom matrices,
//! strictness (never inventing unlisted models), provider/model exclusions, cross-provider
//! review pattern, external CLI sensors, wake reserve floors, and tie-breaking.

use chrono::{TimeZone, Utc};
use switchgear_core::{
    ExternalSensorReading, OracleConfig, ProviderKind, ReserveConfig, RoleCandidate,
    RoleMatrixEntry, RoutingConfig, RoutingPolicy, SensorBucket, SensorStatus,
};

use crate::{OracleRequest, Scheduler, default_oracle_roles, evaluate_oracle};

use super::fixtures::{account, hours, t0};

fn antigravity_sensor(
    status: SensorStatus,
    buckets: Vec<SensorBucket>,
    overall: Option<f64>,
) -> ExternalSensorReading {
    ExternalSensorReading {
        id: "antigravity".to_string(),
        label: "Antigravity (agy)".to_string(),
        source: "agy -p \"/usage\" --output-format json".to_string(),
        status,
        overall_remaining_pct: overall,
        buckets,
        raw_summary: None,
        error: None,
        observed_at: Some(t0()),
    }
}

#[test]
fn default_roles_include_author_reviewer_and_fast() {
    let roles = default_oracle_roles();
    assert_eq!(roles.len(), 3);
    assert_eq!(roles[0].name, "author");
    assert_eq!(roles[0].distinct_provider_from, None);
    assert_eq!(roles[0].candidates.len(), 3);

    assert_eq!(roles[1].name, "reviewer");
    assert_eq!(roles[1].distinct_provider_from.as_deref(), Some("author"));
    assert_eq!(roles[1].candidates.len(), 4);

    assert_eq!(roles[2].name, "fast");
    assert_eq!(roles[2].candidates.len(), 4);
}

#[test]
fn unknown_role_returns_none_and_empty_candidates() {
    let sched = Scheduler::new(RoutingConfig::default());
    let rec = evaluate_oracle(
        &sched,
        &[],
        &[],
        &OracleConfig::default(),
        &OracleRequest {
            role: "nonexistent".to_string(),
            ..OracleRequest::default()
        },
        t0(),
    );
    assert_eq!(rec.recommended, None);
    assert!(rec.candidates.is_empty());
    assert_eq!(rec.distinct_provider_from, None);
}

#[test]
fn strict_role_matrix_never_downgrades_to_unlisted_model() {
    let sched = Scheduler::new(RoutingConfig::default());
    // Configure an Anthropic account where opus is capped at 100%, while haiku has plenty.
    let accounts = vec![
        account("claude-a")
            .provider(ProviderKind::Anthropic)
            .weekly(0.10, 48.0)
            .bucket("opus", 1.0, 48.0)
            .build(),
    ];

    let rec = evaluate_oracle(
        &sched,
        &accounts,
        &[],
        &OracleConfig::default(),
        &OracleRequest {
            role: "author".to_string(),
            ..OracleRequest::default()
        },
        t0(),
    );
    // Author requires claude-opus-5-5, gpt-6.3-astra, or antigravity gemini-4-neon.
    // None are eligible -> must return None (never silently pick claude-haiku-4-5!).
    assert_eq!(rec.recommended, None);
    assert_eq!(rec.candidates.len(), 3);
    assert!(rec.candidates.iter().all(|c| !c.eligible));
}

#[test]
fn cross_provider_reviewer_excludes_author_provider_and_picks_next_best() {
    let sched = Scheduler::new(RoutingConfig::default());
    let accounts = vec![
        account("claude-a")
            .provider(ProviderKind::Anthropic)
            .weekly(0.10, 24.0)
            .build(),
        account("codex-a")
            .provider(ProviderKind::OpenAi)
            .weekly(0.20, 48.0)
            .build(),
    ];
    let sensors = vec![antigravity_sensor(
        SensorStatus::Ok,
        vec![SensorBucket {
            name: "Gemini 4 Neon".to_string(),
            remaining_pct: 90.0,
            reset_hint: None,
            reset_at: Some(t0() + hours(72.0)),
        }],
        Some(90.0),
    )];

    // Author picks highest score across anthropic, openai, antigravity.
    let author = evaluate_oracle(
        &sched,
        &accounts,
        &sensors,
        &OracleConfig::default(),
        &OracleRequest {
            role: "AUTHOR".to_string(),
            ..OracleRequest::default()
        },
        t0(),
    );
    let author_pick = author.recommended.expect("author pick");
    assert_eq!(author.role, "author");

    // Reviewer excludes the author's provider and must choose a different provider.
    let reviewer = evaluate_oracle(
        &sched,
        &accounts,
        &sensors,
        &OracleConfig::default(),
        &OracleRequest {
            role: "reviewer".to_string(),
            exclude_providers: vec![author_pick.provider.to_uppercase()],
            ..OracleRequest::default()
        },
        t0(),
    );
    assert_eq!(reviewer.distinct_provider_from.as_deref(), Some("author"));
    let rev_pick = reviewer.recommended.expect("reviewer pick");
    assert_ne!(rev_pick.provider, author_pick.provider);

    let excluded_cand = reviewer
        .candidates
        .iter()
        .find(|c| c.provider == author_pick.provider)
        .unwrap();
    assert!(!excluded_cand.eligible);
    assert_eq!(excluded_cand.rationale, "excluded: provider filtered out");
}

#[test]
fn exclude_models_filters_case_insensitively() {
    let sched = Scheduler::new(RoutingConfig::default());
    let accounts = vec![
        account("claude-a")
            .provider(ProviderKind::Anthropic)
            .weekly(0.10, 48.0)
            .build(),
        account("codex-a")
            .provider(ProviderKind::OpenAi)
            .weekly(0.20, 48.0)
            .build(),
    ];
    let rec = evaluate_oracle(
        &sched,
        &accounts,
        &[],
        &OracleConfig::default(),
        &OracleRequest {
            role: "author".to_string(),
            exclude_models: vec!["CLAUDE-OPUS-5-5".to_string()],
            ..OracleRequest::default()
        },
        t0(),
    );
    assert_eq!(rec.recommended.as_ref().unwrap().provider, "openai");
    assert_eq!(rec.candidates[0].rationale, "excluded: model filtered out");
}

#[test]
fn sensor_candidate_handles_buckets_status_and_wake_reserve() {
    // now = 2026-01-05 02:00 UTC, wake = 08:00 UTC (6h away).
    let now = Utc.with_ymd_and_hms(2026, 1, 5, 2, 0, 0).unwrap();
    let sched = Scheduler::new(RoutingConfig {
        policy: RoutingPolicy::DrainExpiring,
        reserve: ReserveConfig {
            enabled: true,
            timezone: "UTC".to_string(),
            active_start_hour: 8,
            active_end_hour: 22,
            wake_reserve_floor: 0.25,
            session_reserve_floor: 0.20,
        },
        ..RoutingConfig::default()
    });

    // Sensor at 20% remaining, resetting AFTER wake (24h away) -> protected for background!
    let protected_sensor = antigravity_sensor(
        SensorStatus::Ok,
        vec![
            SensorBucket {
                name: "Gemini 4 Neon".to_string(),
                remaining_pct: 20.0,
                reset_hint: None,
                reset_at: Some(now + hours(24.0)),
            },
            SensorBucket {
                name: "Claude Opus".to_string(),
                remaining_pct: 95.0,
                reset_hint: None,
                reset_at: Some(now + hours(24.0)),
            },
        ],
        Some(50.0),
    );

    let bg_rec = evaluate_oracle(
        &sched,
        &[],
        std::slice::from_ref(&protected_sensor),
        &OracleConfig::default(),
        &OracleRequest {
            role: "author".to_string(),
            background: true,
            ..OracleRequest::default()
        },
        now,
    );
    assert_eq!(bg_rec.recommended, None);
    let ag = bg_rec
        .candidates
        .iter()
        .find(|c| c.provider == "antigravity")
        .unwrap();
    assert!(!ag.eligible);
    assert_eq!(ag.weekly_remaining_pct, Some(20.0));
    assert!(
        ag.rationale
            .contains("protected by wake-time reserve floor")
    );

    // Interactive request is NOT protected by wake reserve floor.
    let interactive_rec = evaluate_oracle(
        &sched,
        &[],
        &[protected_sensor],
        &OracleConfig::default(),
        &OracleRequest {
            role: "author".to_string(),
            background: false,
            ..OracleRequest::default()
        },
        now,
    );
    let pick = interactive_rec.recommended.expect("interactive pick");
    assert_eq!(pick.provider, "antigravity");
    assert_eq!(pick.model, "gemini-4-neon");
    assert_eq!(pick.account_id, None);
    assert!(
        pick.score > 1000.0 && pick.score < 1010.0,
        "got {}",
        pick.score
    );

    // Sensor resetting BEFORE wake (3h away) -> background can burn freely!
    let burning_sensor = antigravity_sensor(
        SensorStatus::Ok,
        vec![SensorBucket {
            name: "Gemini 4 Neon".to_string(),
            remaining_pct: 15.0,
            reset_hint: None,
            reset_at: Some(now + hours(3.0)),
        }],
        Some(15.0),
    );
    let burn_rec = evaluate_oracle(
        &sched,
        &[],
        &[burning_sensor],
        &OracleConfig::default(),
        &OracleRequest {
            role: "author".to_string(),
            background: true,
            ..OracleRequest::default()
        },
        now,
    );
    assert_eq!(burn_rec.recommended.unwrap().provider, "antigravity");

    // Unauthenticated sensor is cleanly marked ineligible.
    let unauth = antigravity_sensor(SensorStatus::AuthRequired, vec![], None);
    let unauth_rec = evaluate_oracle(
        &sched,
        &[],
        &[unauth],
        &OracleConfig::default(),
        &OracleRequest {
            role: "author".to_string(),
            ..OracleRequest::default()
        },
        now,
    );
    let ag_unauth = unauth_rec
        .candidates
        .iter()
        .find(|c| c.provider == "antigravity")
        .unwrap();
    assert!(!ag_unauth.eligible);
    assert!(ag_unauth.rationale.contains("authentication required"));
}

#[test]
fn ties_break_by_declared_candidate_order() {
    let sched = Scheduler::new(RoutingConfig::default());
    // Two pooled providers with identical quota/weight -> identical scores.
    let accounts = vec![
        account("claude-a")
            .provider(ProviderKind::Anthropic)
            .weekly(0.20, 48.0)
            .build(),
        account("codex-a")
            .provider(ProviderKind::OpenAi)
            .weekly(0.20, 48.0)
            .build(),
    ];

    let custom_cfg = OracleConfig {
        roles: vec![RoleMatrixEntry {
            name: "custom".to_string(),
            distinct_provider_from: None,
            candidates: vec![
                RoleCandidate {
                    provider: "openai".to_string(),
                    model: "gpt-6.2-sol".to_string(),
                },
                RoleCandidate {
                    provider: "anthropic".to_string(),
                    model: "claude-opus-5-5".to_string(),
                },
            ],
        }],
    };

    let rec = evaluate_oracle(
        &sched,
        &accounts,
        &[],
        &custom_cfg,
        &OracleRequest {
            role: "custom".to_string(),
            ..OracleRequest::default()
        },
        t0(),
    );
    // Scores are equal, so declared primary candidate ("openai") wins the tie.
    assert!((rec.candidates[0].score - rec.candidates[1].score).abs() < 1e-9);
    assert_eq!(rec.recommended.unwrap().provider, "openai");
}
