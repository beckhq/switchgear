//! Strict role-matrix capacity oracle.
//!
//! Evaluates only the `(provider, model)` candidates declared for a requested role
//! (never inventing or silently downgrading to an unlisted model), combining pooled
//! provider scheduling via [`Scheduler::explain`] with read-only external CLI sensors
//! (such as `"antigravity"`).

use std::cmp::Ordering;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use switchgear_core::{
    AccountRecord, ClientKeyScope, ExclusionReason, ExternalSensorReading, OracleConfig,
    ProviderKind, ReserveConfig, RoleCandidate, RoleMatrixEntry, RoutingRequest, SensorBucket,
    SensorStatus,
};

use crate::evaluate::{self, WEEK_HOURS, next_wake_at};
use crate::{SURPLUS_SCORE_OFFSET, Scheduler};

/// Query sent to the capacity oracle to choose the best candidate for a role.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleRequest {
    pub role: String,
    #[serde(default)]
    pub exclude_providers: Vec<String>,
    #[serde(default)]
    pub exclude_models: Vec<String>,
    #[serde(default)]
    pub scope: Option<ClientKeyScope>,
    #[serde(default)]
    pub background: bool,
}

/// Winning candidate selected by the capacity oracle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecommendedCandidate {
    pub provider: String,
    pub model: String,
    pub account_id: Option<String>,
    pub score: f64,
    pub weekly_remaining_pct: Option<f64>,
    pub session_5h_remaining_pct: Option<f64>,
    pub hours_to_reset: Option<f64>,
    pub rationale: String,
}

/// Per-candidate evaluation breakdown returned alongside [`OracleRecommendation::recommended`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluatedCandidate {
    pub provider: String,
    pub model: String,
    pub eligible: bool,
    pub account_id: Option<String>,
    pub score: f64,
    pub weekly_remaining_pct: Option<f64>,
    pub session_5h_remaining_pct: Option<f64>,
    pub hours_to_reset: Option<f64>,
    pub rationale: String,
}

/// Full oracle recommendation for a role at `evaluated_at`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OracleRecommendation {
    pub role: String,
    pub distinct_provider_from: Option<String>,
    pub evaluated_at: DateTime<Utc>,
    pub recommended: Option<RecommendedCandidate>,
    pub candidates: Vec<EvaluatedCandidate>,
}

/// Built-in default role matrix used when [`OracleConfig::roles`] is empty.
pub fn default_oracle_roles() -> Vec<RoleMatrixEntry> {
    vec![
        RoleMatrixEntry {
            name: "author".to_string(),
            distinct_provider_from: None,
            candidates: vec![
                RoleCandidate {
                    provider: "anthropic".to_string(),
                    model: "claude-opus-5-5".to_string(),
                },
                RoleCandidate {
                    provider: "openai".to_string(),
                    model: "gpt-6.3-astra".to_string(),
                },
                RoleCandidate {
                    provider: "antigravity".to_string(),
                    model: "gemini-4-neon".to_string(),
                },
            ],
        },
        RoleMatrixEntry {
            name: "reviewer".to_string(),
            distinct_provider_from: Some("author".to_string()),
            candidates: vec![
                RoleCandidate {
                    provider: "openai".to_string(),
                    model: "gpt-6.3-astra".to_string(),
                },
                RoleCandidate {
                    provider: "anthropic".to_string(),
                    model: "claude-opus-5-5".to_string(),
                },
                RoleCandidate {
                    provider: "antigravity".to_string(),
                    model: "gemini-4-neon".to_string(),
                },
                RoleCandidate {
                    provider: "gemini".to_string(),
                    model: "gemini-4-neon".to_string(),
                },
            ],
        },
        RoleMatrixEntry {
            name: "fast".to_string(),
            distinct_provider_from: None,
            candidates: vec![
                RoleCandidate {
                    provider: "anthropic".to_string(),
                    model: "claude-haiku-4-5".to_string(),
                },
                RoleCandidate {
                    provider: "openai".to_string(),
                    model: "gpt-6-luna".to_string(),
                },
                RoleCandidate {
                    provider: "xai".to_string(),
                    model: "grok-4-fast".to_string(),
                },
                RoleCandidate {
                    provider: "gemini".to_string(),
                    model: "gemini-2.5-flash".to_string(),
                },
            ],
        },
    ]
}

/// Effective role matrix: operator-configured roles if non-empty, else [`default_oracle_roles`].
pub fn effective_oracle_roles(cfg: &OracleConfig) -> Vec<RoleMatrixEntry> {
    if cfg.roles.is_empty() {
        default_oracle_roles()
    } else {
        cfg.roles.clone()
    }
}

/// Evaluate a strict role-matrix recommendation at `now`.
pub fn evaluate_oracle(
    scheduler: &Scheduler,
    accounts: &[AccountRecord],
    sensors: &[ExternalSensorReading],
    oracle_cfg: &OracleConfig,
    req: &OracleRequest,
    now: DateTime<Utc>,
) -> OracleRecommendation {
    let roles = effective_oracle_roles(oracle_cfg);
    let requested_role = req.role.trim();
    let Some(role_entry) = roles
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(requested_role))
    else {
        return OracleRecommendation {
            role: req.role.clone(),
            distinct_provider_from: None,
            evaluated_at: now,
            recommended: None,
            candidates: Vec::new(),
        };
    };

    let reserve = &scheduler.config().reserve;
    let candidates: Vec<EvaluatedCandidate> = role_entry
        .candidates
        .iter()
        .map(|cand| evaluate_candidate(scheduler, accounts, sensors, reserve, cand, req, now))
        .collect();

    // Pick the highest-scoring eligible candidate; ties keep the earlier declared candidate.
    let mut best: Option<&EvaluatedCandidate> = None;
    for candidate in &candidates {
        if !candidate.eligible {
            continue;
        }
        match best {
            None => best = Some(candidate),
            Some(prev) => {
                if candidate.score.total_cmp(&prev.score) == Ordering::Greater {
                    best = Some(candidate);
                }
            }
        }
    }

    let recommended = best.map(|c| RecommendedCandidate {
        provider: c.provider.clone(),
        model: c.model.clone(),
        account_id: c.account_id.clone(),
        score: c.score,
        weekly_remaining_pct: c.weekly_remaining_pct,
        session_5h_remaining_pct: c.session_5h_remaining_pct,
        hours_to_reset: c.hours_to_reset,
        rationale: c.rationale.clone(),
    });

    OracleRecommendation {
        role: role_entry.name.clone(),
        distinct_provider_from: role_entry.distinct_provider_from.clone(),
        evaluated_at: now,
        recommended,
        candidates,
    }
}

fn evaluate_candidate(
    scheduler: &Scheduler,
    accounts: &[AccountRecord],
    sensors: &[ExternalSensorReading],
    reserve: &ReserveConfig,
    cand: &RoleCandidate,
    req: &OracleRequest,
    now: DateTime<Utc>,
) -> EvaluatedCandidate {
    if req
        .exclude_providers
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case(cand.provider.trim()))
    {
        return ineligible(cand, "excluded: provider filtered out".to_string());
    }
    if req
        .exclude_models
        .iter()
        .any(|m| m.trim().eq_ignore_ascii_case(cand.model.trim()))
    {
        return ineligible(cand, "excluded: model filtered out".to_string());
    }

    if let Some(provider_kind) = parse_provider_kind(&cand.provider) {
        return evaluate_pooled_candidate(scheduler, accounts, provider_kind, cand, req, now);
    }

    evaluate_sensor_candidate(sensors, reserve, cand, req, now)
}

fn evaluate_pooled_candidate(
    scheduler: &Scheduler,
    accounts: &[AccountRecord],
    provider_kind: ProviderKind,
    cand: &RoleCandidate,
    req: &OracleRequest,
    now: DateTime<Utc>,
) -> EvaluatedCandidate {
    let routing_req = RoutingRequest {
        provider: provider_kind,
        model: cand.model.clone(),
        session_key: None,
        exclude: Vec::new(),
        scope: req.scope.clone(),
        background: req.background,
    };
    let explanation = scheduler.explain(accounts, &routing_req, now);

    if let Some(selected_id) = explanation.selected
        && let Some(winner) = explanation
            .candidates
            .iter()
            .find(|c| c.account_id == selected_id)
    {
        let rationale = if winner.rationale.is_empty() {
            explanation.selection_reason
        } else {
            winner.rationale.clone()
        };
        return EvaluatedCandidate {
            provider: cand.provider.clone(),
            model: cand.model.clone(),
            eligible: true,
            account_id: Some(selected_id.to_string()),
            score: winner.score,
            weekly_remaining_pct: winner.weekly_remaining.map(|r| r * 100.0),
            session_5h_remaining_pct: winner.session_5h_remaining.map(|r| r * 100.0),
            hours_to_reset: winner.weekly_hours_left,
            rationale,
        };
    }

    let matching_provider: Vec<_> = explanation
        .candidates
        .iter()
        .filter(|c| c.excluded_reason != Some(ExclusionReason::WrongProvider))
        .collect();
    let rationale = if matching_provider.is_empty() {
        format!("no eligible account for provider {}", cand.provider)
    } else if let Some(first_reason) = matching_provider[0].excluded_reason.as_ref()
        && matching_provider
            .iter()
            .all(|c| c.excluded_reason.as_ref() == Some(first_reason))
    {
        format!(
            "{}: {}",
            explanation.selection_reason,
            evaluate::exclusion_text(first_reason)
        )
    } else {
        explanation.selection_reason
    };

    ineligible(cand, rationale)
}

fn evaluate_sensor_candidate(
    sensors: &[ExternalSensorReading],
    reserve: &ReserveConfig,
    cand: &RoleCandidate,
    req: &OracleRequest,
    now: DateTime<Utc>,
) -> EvaluatedCandidate {
    let Some(sensor) = sensors
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(cand.provider.trim()))
    else {
        return ineligible(
            cand,
            format!("excluded: sensor '{}' not available", cand.provider),
        );
    };

    match sensor.status {
        SensorStatus::Ok => {}
        SensorStatus::AuthRequired => {
            return ineligible(cand, "excluded: sensor authentication required".to_string());
        }
        SensorStatus::NotInstalled => {
            return ineligible(cand, "excluded: sensor CLI not installed".to_string());
        }
        SensorStatus::Disabled => {
            return ineligible(cand, "excluded: sensor disabled".to_string());
        }
        SensorStatus::Error => {
            let detail = sensor
                .error
                .as_deref()
                .map(|e| format!("excluded: sensor error ({e})"))
                .unwrap_or_else(|| "excluded: sensor error".to_string());
            return ineligible(cand, detail);
        }
    }

    let Some(primary) = pick_sensor_primary_bucket(sensor, &cand.model, now) else {
        return ineligible(cand, "excluded: sensor reported no quota data".to_string());
    };
    let session = pick_sensor_session_bucket(sensor, &cand.model, now);

    let hours_to_reset = primary
        .reset_at
        .and_then(|r| (r > now).then(|| (r - now).num_seconds() as f64 / 3600.0));

    if primary.remaining_pct <= 0.0 {
        return EvaluatedCandidate {
            provider: cand.provider.clone(),
            model: cand.model.clone(),
            eligible: false,
            account_id: None,
            score: 0.0,
            weekly_remaining_pct: Some(0.0),
            session_5h_remaining_pct: session.as_ref().map(|s| s.remaining_pct),
            hours_to_reset,
            rationale: format!(
                "excluded: sensor {} ({}) quota exhausted",
                sensor.id, primary.label
            ),
        };
    }

    if req.background && reserve.enabled {
        const EPS: f64 = 1e-6;
        let wake = next_wake_at(now, reserve);
        let weekly_floor_pct = reserve.wake_reserve_floor.clamp(0.0, 1.0) * 100.0;
        let weekly_resets_before_wake = primary.reset_at.is_some_and(|r| r <= wake);
        if !weekly_resets_before_wake
            && weekly_floor_pct > 0.0
            && primary.remaining_pct <= weekly_floor_pct + EPS
        {
            return EvaluatedCandidate {
                provider: cand.provider.clone(),
                model: cand.model.clone(),
                eligible: false,
                account_id: None,
                score: 0.0,
                weekly_remaining_pct: Some(primary.remaining_pct),
                session_5h_remaining_pct: session.as_ref().map(|s| s.remaining_pct),
                hours_to_reset,
                rationale: "excluded: protected by wake-time reserve floor".to_string(),
            };
        }

        if let Some(sess) = &session {
            let session_floor_pct = reserve.session_reserve_floor.clamp(0.0, 1.0) * 100.0;
            let session_resets_before_wake = sess.reset_at.is_some_and(|r| r <= wake);
            if !session_resets_before_wake
                && session_floor_pct > 0.0
                && sess.remaining_pct <= session_floor_pct + EPS
            {
                return EvaluatedCandidate {
                    provider: cand.provider.clone(),
                    model: cand.model.clone(),
                    eligible: false,
                    account_id: None,
                    score: 0.0,
                    weekly_remaining_pct: Some(primary.remaining_pct),
                    session_5h_remaining_pct: Some(sess.remaining_pct),
                    hours_to_reset,
                    rationale: "excluded: protected by wake-time reserve floor".to_string(),
                };
            }
        }
    }

    // Score on the exact same pacing-surplus scale as pooled accounts in `drain-expiring`
    // (using a neutral default capacity weight of 10.0) so sensor-backed providers and
    // pooled providers compete apples-to-apples rather than sensors dominating unconditionally.
    const DEFAULT_SENSOR_WEIGHT: f64 = 10.0;
    let remaining_frac = (primary.remaining_pct / 100.0).clamp(0.0, 1.0);
    let hours_left = hours_to_reset.unwrap_or(WEEK_HOURS).max(1.0);
    let linear_remaining = (hours_left / WEEK_HOURS).clamp(0.0, 1.0);
    let pacing_surplus = remaining_frac - linear_remaining;
    let effective_5h_util = session
        .as_ref()
        .map_or(0.0, |s| (1.0 - s.remaining_pct / 100.0).clamp(0.0, 1.0));
    let score = if pacing_surplus > 0.0 {
        SURPLUS_SCORE_OFFSET + (pacing_surplus * DEFAULT_SENSOR_WEIGHT / hours_left) * 100.0
    } else {
        (remaining_frac * DEFAULT_SENSOR_WEIGHT / hours_left) * (1.0 - 0.5 * effective_5h_util)
    };

    let rationale = match hours_to_reset {
        Some(h) => format!(
            "sensor {} ({}): {:.1}% left vs {:.1}% linear, {:.1}h to reset, surplus {:+.3}",
            sensor.id,
            primary.label,
            primary.remaining_pct,
            linear_remaining * 100.0,
            h,
            pacing_surplus
        ),
        None => format!(
            "sensor {} ({}): {:.1}% left",
            sensor.id, primary.label, primary.remaining_pct
        ),
    };

    EvaluatedCandidate {
        provider: cand.provider.clone(),
        model: cand.model.clone(),
        eligible: true,
        account_id: None,
        score,
        weekly_remaining_pct: Some(primary.remaining_pct),
        session_5h_remaining_pct: session.map(|s| s.remaining_pct),
        hours_to_reset,
        rationale,
    }
}

struct SelectedSensorBucket {
    label: String,
    remaining_pct: f64,
    reset_at: Option<DateTime<Utc>>,
}

fn effective_bucket_remaining(bucket: &SensorBucket, now: DateTime<Utc>) -> f64 {
    if bucket.reset_at.is_some_and(|r| now >= r) {
        100.0
    } else {
        bucket.remaining_pct.clamp(0.0, 100.0)
    }
}

fn pick_sensor_primary_bucket(
    sensor: &ExternalSensorReading,
    model: &str,
    now: DateTime<Utc>,
) -> Option<SelectedSensorBucket> {
    let model_tokens = significant_tokens(model);
    let non_session: Vec<&SensorBucket> = sensor
        .buckets
        .iter()
        .filter(|b| !is_session_bucket_name(&b.name))
        .collect();

    // 1. Prefer a non-session bucket matching the model family (weekly preferred on ties).
    if let Some(best) = non_session
        .iter()
        .filter_map(|b| {
            let overlap = token_overlap(&model_tokens, &significant_tokens(&b.name));
            (overlap > 0).then_some((overlap, is_weekly_bucket_name(&b.name), *b))
        })
        .max_by(|(ov_a, wk_a, _), (ov_b, wk_b, _)| ov_a.cmp(ov_b).then_with(|| wk_a.cmp(wk_b)))
        .map(|(_, _, b)| b)
    {
        return Some(SelectedSensorBucket {
            label: best.name.clone(),
            remaining_pct: effective_bucket_remaining(best, now),
            reset_at: best.reset_at,
        });
    }

    // 2. Prefer an explicit weekly or overall bucket.
    if let Some(weekly) = non_session
        .iter()
        .find(|b| is_weekly_bucket_name(&b.name) || b.name.to_ascii_lowercase().contains("overall"))
    {
        return Some(SelectedSensorBucket {
            label: weekly.name.clone(),
            remaining_pct: effective_bucket_remaining(weekly, now),
            reset_at: weekly.reset_at,
        });
    }

    // 3. Fall back to sensor overall_remaining_pct if present.
    if let Some(overall) = sensor.overall_remaining_pct {
        let reset_at = non_session.first().and_then(|b| b.reset_at);
        return Some(SelectedSensorBucket {
            label: "overall".to_string(),
            remaining_pct: overall.clamp(0.0, 100.0),
            reset_at,
        });
    }

    // 4. Last resort: first non-session bucket, or first bucket overall.
    non_session
        .first()
        .copied()
        .or_else(|| sensor.buckets.first())
        .map(|b| SelectedSensorBucket {
            label: b.name.clone(),
            remaining_pct: effective_bucket_remaining(b, now),
            reset_at: b.reset_at,
        })
}

fn pick_sensor_session_bucket(
    sensor: &ExternalSensorReading,
    model: &str,
    now: DateTime<Utc>,
) -> Option<SelectedSensorBucket> {
    let model_tokens = significant_tokens(model);
    let session_buckets: Vec<&SensorBucket> = sensor
        .buckets
        .iter()
        .filter(|b| is_session_bucket_name(&b.name))
        .collect();
    if session_buckets.is_empty() {
        return None;
    }
    let chosen = session_buckets
        .iter()
        .max_by_key(|b| token_overlap(&model_tokens, &significant_tokens(&b.name)))
        .copied()
        .unwrap_or(session_buckets[0]);
    Some(SelectedSensorBucket {
        label: chosen.name.clone(),
        remaining_pct: effective_bucket_remaining(chosen, now),
        reset_at: chosen.reset_at,
    })
}

fn is_session_bucket_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("5h")
        || lower.contains("5-h")
        || lower.contains("5 hour")
        || lower.contains("five_hour")
        || lower.contains("five-hour")
        || lower.contains("session")
}

fn is_weekly_bucket_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("weekly")
        || lower.contains("7d")
        || lower.contains("7-d")
        || lower.contains("seven_day")
        || lower.contains("7 day")
}

fn significant_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .filter(|tok| tok.chars().any(|c| c.is_ascii_alphabetic()) && tok.len() >= 2)
        .collect()
}

fn token_overlap(a: &[String], b: &[String]) -> usize {
    a.iter().filter(|tok| b.contains(tok)).count()
}

fn parse_provider_kind(raw: &str) -> Option<ProviderKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "anthropic" => Some(ProviderKind::Anthropic),
        "openai" => Some(ProviderKind::OpenAi),
        "gemini" => Some(ProviderKind::Gemini),
        "xai" => Some(ProviderKind::Xai),
        "openrouter" => Some(ProviderKind::OpenRouter),
        "vercel" => Some(ProviderKind::Vercel),
        "typesafe" => Some(ProviderKind::Typesafe),
        "openai-compat" => Some(ProviderKind::OpenAiCompat),
        _ => None,
    }
}

fn ineligible(cand: &RoleCandidate, rationale: String) -> EvaluatedCandidate {
    EvaluatedCandidate {
        provider: cand.provider.clone(),
        model: cand.model.clone(),
        eligible: false,
        account_id: None,
        score: 0.0,
        weekly_remaining_pct: None,
        session_5h_remaining_pct: None,
        hours_to_reset: None,
        rationale,
    }
}
