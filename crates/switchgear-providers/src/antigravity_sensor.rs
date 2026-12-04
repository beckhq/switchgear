//! Section-6-compliant read-only external CLI usage sensor for Google Antigravity (`agy`).
//!
//! Invokes ONLY the documented, unmodified `agy` CLI subprocess:
//! `agy -p "/usage" --output-format json --print-timeout <timeout>s`
//!
//! Never reads, extracts, caches, or proxies Antigravity OAuth tokens, and never calls
//! undocumented internal endpoints. Any OAuth URLs or Bearer tokens appearing in CLI
//! output are redacted before surfacing summaries or errors.

use crate::openai_compat::parse_duration_str;
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::io::ErrorKind;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use switchgear_core::{AntigravitySensorConfig, ExternalSensorReading, SensorBucket, SensorStatus};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Notify;

/// Stable sensor identifier reported in [`ExternalSensorReading::id`].
pub const ANTIGRAVITY_SENSOR_ID: &str = "antigravity";

/// Maximum number of characters preserved in [`ExternalSensorReading::raw_summary`].
const MAX_RAW_SUMMARY_CHARS: usize = 1024;

/// Polls the local unmodified `agy` CLI for read-only quota usage.
pub async fn poll_antigravity_sensor(cfg: &AntigravitySensorConfig) -> ExternalSensorReading {
    let timeout_secs = cfg.timeout_secs.max(5);
    poll_antigravity_sensor_with_timeout(cfg, timeout_secs, Duration::from_secs(timeout_secs)).await
}

async fn poll_antigravity_sensor_with_timeout(
    cfg: &AntigravitySensorConfig,
    print_timeout_secs: u64,
    hard_timeout: Duration,
) -> ExternalSensorReading {
    let observed_at = Utc::now();
    let binary = resolved_binary(cfg);
    let label = resolved_label(cfg);
    let source = sensor_source(binary);

    if !cfg.enabled {
        return ExternalSensorReading {
            id: ANTIGRAVITY_SENSOR_ID.to_string(),
            label,
            source,
            status: SensorStatus::Disabled,
            overall_remaining_pct: None,
            buckets: Vec::new(),
            raw_summary: None,
            error: None,
            observed_at: Some(observed_at),
        };
    }

    let print_timeout_arg = format!("{print_timeout_secs}s");

    let mut cmd = Command::new(binary);
    cmd.args([
        "-p",
        "/usage",
        "--output-format",
        "json",
        "--print-timeout",
        &print_timeout_arg,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return ExternalSensorReading {
                id: ANTIGRAVITY_SENSOR_ID.to_string(),
                label,
                source,
                status: SensorStatus::NotInstalled,
                overall_remaining_pct: None,
                buckets: Vec::new(),
                raw_summary: None,
                error: Some(format!(
                    "Antigravity CLI `{binary}` was not found; install `agy` or set [sensors.antigravity].binary"
                )),
                observed_at: Some(observed_at),
            };
        }
        Err(err) => {
            return ExternalSensorReading {
                id: ANTIGRAVITY_SENSOR_ID.to_string(),
                label,
                source,
                status: SensorStatus::Error,
                overall_remaining_pct: None,
                buckets: Vec::new(),
                raw_summary: None,
                error: Some(format!("failed to start `{binary}`: {err}")),
                observed_at: Some(observed_at),
            };
        }
    };

    const MAX_CAPTURE_BYTES: usize = 256 * 1024;
    let auth_notify = Arc::new(Notify::new());
    let stdout_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));

    let spawn_reader = |stream: Option<tokio::process::ChildStdout>,
                        buf: Arc<Mutex<Vec<u8>>>,
                        notify: Arc<Notify>| {
        tokio::spawn(async move {
            let Some(mut stream) = stream else { return };
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let mut guard = buf.lock().unwrap_or_else(|e| e.into_inner());
                let avail = MAX_CAPTURE_BYTES.saturating_sub(guard.len());
                if avail > 0 {
                    guard.extend_from_slice(&chunk[..n.min(avail)]);
                }
                if contains_auth_required(&String::from_utf8_lossy(&guard)) {
                    notify.notify_waiters();
                }
            }
        })
    };
    let spawn_err_reader = |stream: Option<tokio::process::ChildStderr>,
                            buf: Arc<Mutex<Vec<u8>>>,
                            notify: Arc<Notify>| {
        tokio::spawn(async move {
            let Some(mut stream) = stream else { return };
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let mut guard = buf.lock().unwrap_or_else(|e| e.into_inner());
                let avail = MAX_CAPTURE_BYTES.saturating_sub(guard.len());
                if avail > 0 {
                    guard.extend_from_slice(&chunk[..n.min(avail)]);
                }
                if contains_auth_required(&String::from_utf8_lossy(&guard)) {
                    notify.notify_waiters();
                }
            }
        })
    };

    let out_task = spawn_reader(child.stdout.take(), stdout_buf.clone(), auth_notify.clone());
    let err_task = spawn_err_reader(child.stderr.take(), stderr_buf.clone(), auth_notify.clone());

    let wait_outcome = tokio::select! {
        res = tokio::time::timeout(hard_timeout, child.wait()) => res,
        _ = auth_notify.notified() => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            out_task.abort();
            err_task.abort();
            return auth_required_reading(cfg, observed_at);
        }
    };

    let status = match wait_outcome {
        Ok(Ok(status)) => status,
        Ok(Err(err)) => {
            out_task.abort();
            err_task.abort();
            return ExternalSensorReading {
                id: ANTIGRAVITY_SENSOR_ID.to_string(),
                label,
                source,
                status: SensorStatus::Error,
                overall_remaining_pct: None,
                buckets: Vec::new(),
                raw_summary: None,
                error: Some(format!("failed reading `{binary}` output: {err}")),
                observed_at: Some(observed_at),
            };
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = tokio::time::timeout(Duration::from_millis(200), out_task).await;
            let _ = tokio::time::timeout(Duration::from_millis(200), err_task).await;
            let partial_out =
                String::from_utf8_lossy(&stdout_buf.lock().unwrap_or_else(|e| e.into_inner()))
                    .into_owned();
            let partial_err =
                String::from_utf8_lossy(&stderr_buf.lock().unwrap_or_else(|e| e.into_inner()))
                    .into_owned();
            if contains_auth_required(&partial_out) || contains_auth_required(&partial_err) {
                return auth_required_reading(cfg, observed_at);
            }
            return ExternalSensorReading {
                id: ANTIGRAVITY_SENSOR_ID.to_string(),
                label,
                source,
                status: SensorStatus::Error,
                overall_remaining_pct: None,
                buckets: Vec::new(),
                raw_summary: None,
                error: Some(format!(
                    "Antigravity CLI timed out after {print_timeout_secs}s"
                )),
                observed_at: Some(observed_at),
            };
        }
    };

    let _ = tokio::time::timeout(Duration::from_secs(1), out_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), err_task).await;
    let stdout =
        String::from_utf8_lossy(&stdout_buf.lock().unwrap_or_else(|e| e.into_inner())).into_owned();
    let stderr =
        String::from_utf8_lossy(&stderr_buf.lock().unwrap_or_else(|e| e.into_inner())).into_owned();

    if contains_auth_required(&stdout) || contains_auth_required(&stderr) {
        return auth_required_reading(cfg, observed_at);
    }

    if !stdout.trim().is_empty() {
        let reading = parse_antigravity_usage_output(&stdout, cfg, observed_at);
        if reading.status != SensorStatus::Error || status.success() {
            return reading;
        }
    }

    if !status.success() {
        let detail = sanitize_summary(&stderr)
            .or_else(|| sanitize_summary(&stdout))
            .unwrap_or_else(|| format!("exited with status {status}"));
        return ExternalSensorReading {
            id: ANTIGRAVITY_SENSOR_ID.to_string(),
            label,
            source,
            status: SensorStatus::Error,
            overall_remaining_pct: None,
            buckets: Vec::new(),
            raw_summary: None,
            error: Some(detail),
            observed_at: Some(observed_at),
        };
    }

    parse_antigravity_usage_output(&stdout, cfg, observed_at)
}

/// Pure, testable parser for `agy -p "/usage" --output-format json` output.
pub fn parse_antigravity_usage_output(
    raw: &str,
    cfg: &AntigravitySensorConfig,
    observed_at: DateTime<Utc>,
) -> ExternalSensorReading {
    let binary = resolved_binary(cfg);
    let label = resolved_label(cfg);
    let source = sensor_source(binary);
    let trimmed = raw.trim();

    if trimmed.is_empty() {
        return ExternalSensorReading {
            id: ANTIGRAVITY_SENSOR_ID.to_string(),
            label,
            source,
            status: SensorStatus::Error,
            overall_remaining_pct: None,
            buckets: Vec::new(),
            raw_summary: None,
            error: Some("Antigravity CLI returned empty output".into()),
            observed_at: Some(observed_at),
        };
    }

    if contains_auth_required(trimmed) {
        return auth_required_reading(cfg, observed_at);
    }

    let mut buckets = Vec::new();
    let mut explicit_overall: Option<f64> = None;
    let mut summary_source: String = trimmed.to_string();

    if let Ok(json) = serde_json::from_str::<Value>(trimmed) {
        // Check explicit status/error fields in the JSON envelope.
        if let Some(status) = json.get("status").and_then(Value::as_str) {
            let lower = status.to_ascii_lowercase();
            if lower == "auth_required" || lower == "unauthenticated" {
                return auth_required_reading(cfg, observed_at);
            }
            if matches!(lower.as_str(), "error" | "failed" | "failure") {
                let err_text = json
                    .get("error")
                    .and_then(Value::as_str)
                    .or_else(|| json.get("message").and_then(Value::as_str))
                    .or_else(|| json.get("response").and_then(Value::as_str))
                    .unwrap_or("Antigravity CLI returned an error");
                if contains_auth_required(err_text) {
                    return auth_required_reading(cfg, observed_at);
                }
                let sanitized = sanitize_summary(err_text)
                    .unwrap_or_else(|| "Antigravity CLI returned an error".into());
                return ExternalSensorReading {
                    id: ANTIGRAVITY_SENSOR_ID.to_string(),
                    label,
                    source,
                    status: SensorStatus::Error,
                    overall_remaining_pct: None,
                    buckets: Vec::new(),
                    raw_summary: None,
                    error: Some(sanitized),
                    observed_at: Some(observed_at),
                };
            }
        }

        // Extract top-level overall remaining percentage if present.
        explicit_overall = extract_overall_remaining(&json);

        // Extract structured quota/buckets/models arrays if present.
        buckets.extend(extract_structured_buckets(&json, observed_at));

        // Unwrap text response from `{ "status": "SUCCESS", "response": "..." }`.
        if let Some(resp_text) = extract_response_text(&json) {
            if contains_auth_required(resp_text) {
                return auth_required_reading(cfg, observed_at);
            }
            if buckets.is_empty() {
                buckets.extend(parse_usage_text_lines(resp_text, observed_at));
            }
            summary_source = resp_text.to_string();
        } else if buckets.is_empty() {
            // Try scanning any nested string values if no structured buckets matched.
            if let Some(s) = json.as_str() {
                if contains_auth_required(s) {
                    return auth_required_reading(cfg, observed_at);
                }
                buckets.extend(parse_usage_text_lines(s, observed_at));
                summary_source = s.to_string();
            }
        }
    } else {
        buckets.extend(parse_usage_text_lines(trimmed, observed_at));
    }

    let overall_remaining_pct = explicit_overall.or_else(|| compute_overall_remaining(&buckets));
    let raw_summary = sanitize_summary(&summary_source);

    ExternalSensorReading {
        id: ANTIGRAVITY_SENSOR_ID.to_string(),
        label,
        source,
        status: SensorStatus::Ok,
        overall_remaining_pct,
        buckets,
        raw_summary,
        error: None,
        observed_at: Some(observed_at),
    }
}

fn resolved_binary(cfg: &AntigravitySensorConfig) -> &str {
    cfg.binary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("agy")
}

fn resolved_label(cfg: &AntigravitySensorConfig) -> String {
    let trimmed = cfg.label.trim();
    if trimmed.is_empty() {
        ANTIGRAVITY_SENSOR_ID.to_string()
    } else {
        trimmed.to_string()
    }
}

fn sensor_source(binary: &str) -> String {
    format!("{binary} -p \"/usage\" --output-format json")
}

fn auth_required_reading(
    cfg: &AntigravitySensorConfig,
    observed_at: DateTime<Utc>,
) -> ExternalSensorReading {
    ExternalSensorReading {
        id: ANTIGRAVITY_SENSOR_ID.to_string(),
        label: resolved_label(cfg),
        source: sensor_source(resolved_binary(cfg)),
        status: SensorStatus::AuthRequired,
        overall_remaining_pct: None,
        buckets: Vec::new(),
        raw_summary: None,
        error: Some(
            "Antigravity CLI authentication required; run `agy` interactively to sign in".into(),
        ),
        observed_at: Some(observed_at),
    }
}

fn contains_auth_required(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("authentication required")
        || lower.contains("not authenticated")
        || lower.contains("not logged in")
        || lower.contains("login required")
        || lower.contains("please sign in")
        || lower.contains("accounts.google.com/o/oauth")
        || (lower.contains("oauth") && lower.contains("https://"))
}

/// Strips any line containing URLs or `Bearer` tokens, trims whitespace, and caps to 1024 chars.
fn sanitize_summary(text: &str) -> Option<String> {
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            !lower.contains("http://")
                && !lower.contains("https://")
                && !lower.contains("bearer ")
                && !lower.contains("bearer:")
        })
        .collect();
    let joined = kept.join("\n").trim().to_string();
    if joined.is_empty() {
        return None;
    }
    Some(truncate_chars(&joined, MAX_RAW_SUMMARY_CHARS))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => text[..idx].to_string(),
        None => text.to_string(),
    }
}

fn extract_response_text(json: &Value) -> Option<&str> {
    for key in ["response", "text", "output", "summary", "message"] {
        if let Some(s) = json.get(key).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return Some(s);
        }
    }
    None
}

fn extract_overall_remaining(json: &Value) -> Option<f64> {
    for key in [
        "overall_remaining_pct",
        "overallRemainingPct",
        "remaining_pct",
        "remainingPercent",
    ] {
        if let Some(v) = json.get(key).and_then(Value::as_f64)
            && v.is_finite()
        {
            return Some(v.clamp(0.0, 100.0));
        }
    }
    if let Some(quota) = json.get("quota").filter(|v| v.is_object()) {
        return extract_overall_remaining(quota);
    }
    None
}

fn extract_structured_buckets(json: &Value, observed_at: DateTime<Utc>) -> Vec<SensorBucket> {
    let mut out = Vec::new();

    // First check `agy 1.5+` grouped schema: `{ command: { data: { groups: [{ name, buckets }] } } }`
    // (also tolerating `data.groups` or top-level `groups`).
    let grouped_arrays = [
        json.pointer("/command/data/groups")
            .and_then(Value::as_array),
        json.pointer("/data/groups").and_then(Value::as_array),
        json.get("groups").and_then(Value::as_array),
    ];
    for groups in grouped_arrays.into_iter().flatten() {
        for group in groups {
            let group_name = group
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(group_buckets) = group.get("buckets").and_then(Value::as_array) else {
                continue;
            };
            for item in group_buckets {
                if let Some(mut bucket) = parse_structured_bucket(item, observed_at) {
                    if let Some(g) = group_name {
                        let win_label = item
                            .get("window")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(format_window_label)
                            .unwrap_or_else(|| bucket.name.clone());
                        bucket.name = format!("{g} · {win_label}");
                    }
                    out.push(bucket);
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    let candidate_arrays: Vec<&Vec<Value>> = [
        json.get("buckets").and_then(Value::as_array),
        json.get("quota").and_then(Value::as_array),
        json.get("quotas").and_then(Value::as_array),
        json.get("models").and_then(Value::as_array),
        json.get("limits").and_then(Value::as_array),
        json.get("quota")
            .and_then(|q| q.get("buckets"))
            .and_then(Value::as_array),
        json.get("quota")
            .and_then(|q| q.get("models"))
            .and_then(Value::as_array),
        json.get("usage")
            .and_then(|u| u.get("buckets"))
            .and_then(Value::as_array),
        json.get("usage")
            .and_then(|u| u.get("models"))
            .and_then(Value::as_array),
    ]
    .into_iter()
    .flatten()
    .collect();

    for arr in candidate_arrays {
        for item in arr {
            if let Some(bucket) = parse_structured_bucket(item, observed_at) {
                out.push(bucket);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

fn format_window_label(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "weekly" | "7d" | "seven_day" => "Weekly".to_string(),
        "5h" | "five_hour" | "session" => "5h".to_string(),
        other => other.to_string(),
    }
}

fn parse_structured_bucket(item: &Value, observed_at: DateTime<Utc>) -> Option<SensorBucket> {
    let obj = item.as_object()?;
    let name = ["name", "model", "label", "tier", "window", "id"]
        .into_iter()
        .find_map(|k| obj.get(k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();

    let remaining_pct = if let Some(v) = [
        "remaining_pct",
        "remainingPercent",
        "remaining_percent",
        "remaining",
    ]
    .into_iter()
    .find_map(|k| obj.get(k).and_then(Value::as_f64))
    .filter(|v| v.is_finite())
    {
        v.clamp(0.0, 100.0)
    } else if let Some(f) = ["remaining_fraction", "remainingFraction"]
        .into_iter()
        .find_map(|k| obj.get(k).and_then(Value::as_f64))
        .filter(|v| v.is_finite())
    {
        (f * 100.0).clamp(0.0, 100.0)
    } else if let Some(used) = ["used_pct", "usedPercent", "used_percent"]
        .into_iter()
        .find_map(|k| obj.get(k).and_then(Value::as_f64))
        .filter(|v| v.is_finite())
    {
        (100.0 - used).clamp(0.0, 100.0)
    } else {
        let util = obj
            .get("utilization")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())?;
        if util <= 1.0 {
            ((1.0 - util) * 100.0).clamp(0.0, 100.0)
        } else {
            (100.0 - util).clamp(0.0, 100.0)
        }
    };

    let raw_reset_at = [
        "reset_at",
        "resets_at",
        "resetAt",
        "resetsAt",
        "reset_time",
        "resetTime",
    ]
    .into_iter()
    .find_map(|k| obj.get(k).and_then(Value::as_str))
    .map(str::trim)
    .filter(|s| !s.is_empty());

    let raw_reset_hint = [
        "reset_hint",
        "resetHint",
        "reset_in",
        "resets_in",
        "resetIn",
    ]
    .into_iter()
    .find_map(|k| obj.get(k).and_then(Value::as_str))
    .map(str::trim)
    .filter(|s| !s.is_empty());

    // Treat epoch sentinel values like `1970-01-01T00:00:00Z` as absent (no active reset window).
    let parsed_reset_at = raw_reset_at
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let is_epoch_sentinel = parsed_reset_at.is_some_and(|dt| dt.timestamp() <= 0);
    let mut reset_at = parsed_reset_at.filter(|dt| dt.timestamp() > 0);
    let reset_hint = if is_epoch_sentinel {
        raw_reset_hint.map(str::to_string)
    } else {
        raw_reset_hint.or(raw_reset_at).map(str::to_string)
    };

    if reset_at.is_none()
        && let Some(hint) = reset_hint.as_deref()
    {
        reset_at = parse_reset_time_from_hint(hint, observed_at);
    }

    Some(SensorBucket {
        name,
        remaining_pct,
        reset_hint,
        reset_at,
    })
}

fn compute_overall_remaining(buckets: &[SensorBucket]) -> Option<f64> {
    if buckets.is_empty() {
        return None;
    }
    let sum: f64 = buckets.iter().map(|b| b.remaining_pct).sum();
    Some((sum / buckets.len() as f64).clamp(0.0, 100.0))
}

/// Parses human-readable `/usage` text lines into [`SensorBucket`]s.
///
/// Handles common CLI formats:
/// - `"Gemini 4 Neon: 82% remaining (resets in 3h 15m)"`
/// - `"Claude Sonnet 4.5 — 64% left · resets 4h"`
/// - `"Gemini Pro: [████████░░] 20% used (resets in 1d 4h)"` -> `80% remaining`
/// - `"| Gemini 4 Neon | 82% remaining | in 3h 15m |"`
fn parse_usage_text_lines(text: &str, observed_at: DateTime<Utc>) -> Vec<SensorBucket> {
    let mut buckets = Vec::new();
    for raw_line in text.lines() {
        let lower = raw_line.to_ascii_lowercase();
        if lower.contains("http://") || lower.contains("https://") || lower.contains("bearer ") {
            continue;
        }
        if let Some(bucket) = parse_usage_line(raw_line, observed_at) {
            buckets.push(bucket);
        }
    }
    buckets
}

fn parse_usage_line(line: &str, observed_at: DateTime<Utc>) -> Option<SensorBucket> {
    let (num_start, pct_pos, pct_val) = find_percentage(line)?;
    let before = &line[..num_start];
    let after = &line[pct_pos + 1..];

    let name = clean_bucket_name(before)?;

    let after_lower = after.trim_start().to_ascii_lowercase();
    let is_used = after_lower.starts_with("used")
        || after_lower.starts_with("consumed")
        || after_lower.starts_with("spent");

    let remaining_pct = if is_used {
        (100.0 - pct_val).clamp(0.0, 100.0)
    } else {
        pct_val.clamp(0.0, 100.0)
    };

    let (reset_hint, reset_at) = extract_reset_from_tail(after, observed_at);

    Some(SensorBucket {
        name,
        remaining_pct,
        reset_hint,
        reset_at,
    })
}

/// Finds the first `<number>%` token in `line`, returning `(number_start_byte, percent_byte, value)`.
fn find_percentage(line: &str) -> Option<(usize, usize, f64)> {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'%' || idx == 0 {
            continue;
        }
        let mut start = idx;
        let mut saw_digit = false;
        let mut saw_dot = false;
        while start > 0 {
            let prev = bytes[start - 1];
            if prev.is_ascii_digit() {
                saw_digit = true;
                start -= 1;
            } else if prev == b'.' && !saw_dot {
                saw_dot = true;
                start -= 1;
            } else {
                break;
            }
        }
        if !saw_digit {
            continue;
        }
        if let Ok(val) = line[start..idx].parse::<f64>()
            && val.is_finite()
            && (0.0..=100.0).contains(&val)
        {
            return Some((start, idx, val));
        }
    }
    None
}

fn clean_bucket_name(before: &str) -> Option<String> {
    // Strip bracketed progress bars like `[████████░░]` or `[====----]`.
    let mut cleaned = String::with_capacity(before.len());
    let mut in_brackets = false;
    for ch in before.chars() {
        match ch {
            '[' => in_brackets = true,
            ']' if in_brackets => in_brackets = false,
            _ if in_brackets => {}
            // Strip Unicode block/shade progress-bar glyphs.
            '█' | '▉' | '▊' | '▋' | '▌' | '▍' | '▎' | '▏' | '▓' | '▒' | '░' | '■' | '□' | '▪'
            | '▫' | '●' | '○' | '━' | '─' => {}
            _ => cleaned.push(ch),
        }
    }

    let trimmed = cleaned
        .trim()
        .trim_start_matches(['|', '•', '-', '*', '>', ' '])
        .trim_end_matches([':', '—', '–', '-', '·', '|', '(', ' '])
        .trim();

    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_ascii_alphabetic()) {
        return None;
    }

    // Collapse repeated internal spaces (from table padding or stripped progress bars).
    let normalized = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(normalized)
}

fn extract_reset_from_tail(
    after: &str,
    observed_at: DateTime<Utc>,
) -> (Option<String>, Option<DateTime<Utc>>) {
    let lower = after.to_ascii_lowercase();
    let keyword_end = ["resets", "reset", "refreshes", "refresh", "renews", "renew"]
        .into_iter()
        .find_map(|kw| lower.find(kw).map(|idx| idx + kw.len()));

    let candidate = if let Some(pos) = keyword_end {
        after[pos..]
            .trim()
            .trim_start_matches([':', ' '])
            .trim_end_matches([')', '|', '.', ' '])
            .trim()
    } else if let Some(pipe_pos) = after.find('|') {
        after[pipe_pos + 1..]
            .trim()
            .trim_end_matches(['|', ' '])
            .trim()
    } else {
        return (None, None);
    };

    if candidate.is_empty() {
        return (None, None);
    }

    let reset_at = parse_reset_time_from_hint(candidate, observed_at);
    (Some(candidate.to_string()), reset_at)
}

fn parse_reset_time_from_hint(hint: &str, observed_at: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let trimmed = hint.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    let dur_str = trimmed
        .strip_prefix("in ")
        .or_else(|| trimmed.strip_prefix("In "))
        .or_else(|| trimmed.strip_prefix("at "))
        .unwrap_or(trimmed)
        .trim();
    let dur = parse_duration_str(dur_str)?;
    let delta = chrono::Duration::from_std(dur).ok()?;
    Some(observed_at + delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn enabled_cfg() -> AntigravitySensorConfig {
        AntigravitySensorConfig {
            enabled: true,
            binary: Some("agy".into()),
            label: "Antigravity".into(),
            interval_secs: 300,
            timeout_secs: 20,
        }
    }

    #[test]
    fn parses_json_envelope_with_human_readable_usage_lines() {
        let now = Utc.with_ymd_and_hms(2026, 12, 2, 12, 0, 0).unwrap();
        let response_text = concat!(
            "Antigravity Usage\n",
            "• Gemini 4 Neon: 82% remaining (resets in 3h 15m)\n",
            "• Claude Sonnet 4.5 — 64% left · resets 4h\n",
            "• Gemini Flash: [████████░░] 20% used (resets in 1d 2h)\n",
        );
        let raw = json!({
            "status": "SUCCESS",
            "response": response_text,
        })
        .to_string();

        let reading = parse_antigravity_usage_output(&raw, &enabled_cfg(), now);
        assert_eq!(reading.status, SensorStatus::Ok);
        assert_eq!(reading.id, "antigravity");
        assert_eq!(reading.label, "Antigravity");
        assert_eq!(reading.buckets.len(), 3);

        assert_eq!(reading.buckets[0].name, "Gemini 4 Neon");
        assert!((reading.buckets[0].remaining_pct - 82.0).abs() < 1e-6);
        assert_eq!(reading.buckets[0].reset_hint.as_deref(), Some("in 3h 15m"));
        assert_eq!(
            reading.buckets[0].reset_at,
            Some(now + chrono::Duration::seconds(3 * 3600 + 15 * 60))
        );

        assert_eq!(reading.buckets[1].name, "Claude Sonnet 4.5");
        assert!((reading.buckets[1].remaining_pct - 64.0).abs() < 1e-6);
        assert_eq!(reading.buckets[1].reset_hint.as_deref(), Some("4h"));
        assert_eq!(
            reading.buckets[1].reset_at,
            Some(now + chrono::Duration::hours(4))
        );

        assert_eq!(reading.buckets[2].name, "Gemini Flash");
        // "20% used" -> 80% remaining
        assert!((reading.buckets[2].remaining_pct - 80.0).abs() < 1e-6);
        assert_eq!(
            reading.buckets[2].reset_at,
            Some(now + chrono::Duration::hours(26))
        );

        // Mean of (82, 64, 80) = 75.3333...
        let overall = reading.overall_remaining_pct.unwrap();
        assert!((overall - ((82.0 + 64.0 + 80.0) / 3.0)).abs() < 1e-6);
        assert!(
            reading
                .raw_summary
                .as_deref()
                .unwrap()
                .contains("Gemini 4 Neon")
        );
    }

    #[test]
    fn parses_structured_json_buckets_and_rfc3339_resets() {
        let now = Utc.with_ymd_and_hms(2026, 12, 2, 12, 0, 0).unwrap();
        let raw = json!({
            "status": "SUCCESS",
            "buckets": [
                {
                    "name": "Gemini 4 Neon",
                    "remaining_pct": 91.5,
                    "resets_at": "2026-12-03T00:00:00Z"
                },
                {
                    "name": "Claude",
                    "used_pct": 35.0,
                    "reset_in": "2h 30m"
                }
            ]
        })
        .to_string();

        let reading = parse_antigravity_usage_output(&raw, &enabled_cfg(), now);
        assert_eq!(reading.status, SensorStatus::Ok);
        assert_eq!(reading.buckets.len(), 2);
        assert_eq!(reading.buckets[0].name, "Gemini 4 Neon");
        assert!((reading.buckets[0].remaining_pct - 91.5).abs() < 1e-6);
        assert_eq!(
            reading.buckets[0].reset_at,
            Some(Utc.with_ymd_and_hms(2026, 12, 3, 0, 0, 0).unwrap())
        );
        assert_eq!(reading.buckets[1].name, "Claude");
        assert!((reading.buckets[1].remaining_pct - 65.0).abs() < 1e-6);
        assert_eq!(
            reading.buckets[1].reset_at,
            Some(now + chrono::Duration::minutes(150))
        );
    }

    #[test]
    fn detects_auth_required_and_redacts_oauth_urls_and_tokens() {
        let now = Utc.with_ymd_and_hms(2026, 12, 2, 12, 0, 0).unwrap();
        let raw = json!({
            "status": "ERROR",
            "response": "Authentication required. Open https://accounts.google.com/o/oauth2/auth?code_challenge=secret123&client_id=abc\nAuthorization: Bearer ya29.supersecret"
        })
        .to_string();

        let reading = parse_antigravity_usage_output(&raw, &enabled_cfg(), now);
        assert_eq!(reading.status, SensorStatus::AuthRequired);
        assert!(reading.raw_summary.is_none());
        let err = reading.error.unwrap();
        assert!(!err.contains("https://"));
        assert!(!err.contains("secret123"));
        assert!(!err.contains("ya29.supersecret"));

        // Summary sanitizer strips URLs/Bearer lines and caps at 1024 chars.
        let noisy = format!(
            "Gemini 4 Neon: 70% remaining\nVisit https://example.com/secret\nAuthorization: Bearer tok_123\n{}",
            "x".repeat(2000)
        );
        let reading = parse_antigravity_usage_output(&noisy, &enabled_cfg(), now);
        assert_eq!(reading.status, SensorStatus::Ok);
        let summary = reading.raw_summary.unwrap();
        assert!(!summary.contains("https://"));
        assert!(!summary.contains("Bearer"));
        assert!(summary.chars().count() <= MAX_RAW_SUMMARY_CHARS);
    }

    #[tokio::test]
    async fn disabled_and_missing_binary_and_error_handling() {
        // Disabled.
        let mut cfg = enabled_cfg();
        cfg.enabled = false;
        let reading = poll_antigravity_sensor(&cfg).await;
        assert_eq!(reading.status, SensorStatus::Disabled);

        // Missing binary -> NotInstalled.
        let mut missing = enabled_cfg();
        missing.binary = Some("/nonexistent/path/to/switchgear-missing-agy-binary".into());
        let reading = poll_antigravity_sensor(&missing).await;
        assert_eq!(reading.status, SensorStatus::NotInstalled);
        assert!(reading.error.unwrap().contains("not found"));

        // Non-zero exit code -> Error.
        let mut failing = enabled_cfg();
        failing.binary = Some("false".into());
        let reading = poll_antigravity_sensor(&failing).await;
        assert_eq!(reading.status, SensorStatus::Error);
        assert!(reading.error.is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn subprocess_json_auth_required_and_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("switchgear-agy-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let write_script = |name: &str, body: &str| {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
            path
        };

        // 1. Valid JSON output and CLI argument verification.
        let ok_script = write_script(
            "agy-ok.sh",
            "#!/bin/sh\n\
             if [ \"$1\" != \"-p\" ] || [ \"$2\" != \"/usage\" ] || [ \"$3\" != \"--output-format\" ] || [ \"$4\" != \"json\" ]; then\n\
               echo 'bad args' >&2\n\
               exit 2\n\
             fi\n\
             printf '%s\n' '{\"status\":\"SUCCESS\",\"response\":\"Gemini 4 Neon: 88% remaining (resets in 2h)\"}'\n",
        );
        let mut cfg = enabled_cfg();
        cfg.binary = Some(ok_script.to_string_lossy().into_owned());
        let reading = poll_antigravity_sensor(&cfg).await;
        assert_eq!(reading.status, SensorStatus::Ok);
        assert_eq!(reading.buckets.len(), 1);
        assert_eq!(reading.buckets[0].name, "Gemini 4 Neon");
        assert!((reading.buckets[0].remaining_pct - 88.0).abs() < 1e-6);

        // 2. Auth-required on stderr with OAuth URL never leaks URL into reading.
        let auth_script = write_script(
            "agy-auth.sh",
            "#!/bin/sh\n\
             echo 'Authentication required: https://accounts.google.com/o/oauth2/auth?state=leak123' >&2\n\
             exit 1\n",
        );
        cfg.binary = Some(auth_script.to_string_lossy().into_owned());
        let reading = poll_antigravity_sensor(&cfg).await;
        assert_eq!(reading.status, SensorStatus::AuthRequired);
        assert!(reading.raw_summary.is_none());
        assert!(!reading.error.unwrap().contains("leak123"));

        // 3. Hanging subprocess is timed out and killed cleanly.
        let slow_script = write_script("agy-slow.sh", "#!/bin/sh\nsleep 10\n");
        cfg.binary = Some(slow_script.to_string_lossy().into_owned());
        let reading =
            poll_antigravity_sensor_with_timeout(&cfg, 5, Duration::from_millis(120)).await;
        assert_eq!(reading.status, SensorStatus::Error);
        assert!(reading.error.unwrap().contains("timed out"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_agy_15_grouped_command_data_and_drops_epoch_sentinels() {
        let raw = r#"{
            "status": "SUCCESS",
            "response": "Gemini Models\tWeekly Limit Remaining\t94%\t2026-12-08T06:30:49Z\n",
            "command": {
                "name": "usage",
                "data": {
                    "groups": [
                        {
                            "name": "Gemini Models",
                            "buckets": [
                                {
                                    "id": "gemini-weekly",
                                    "name": "Weekly Limit Remaining",
                                    "window": "weekly",
                                    "remaining_fraction": 0.941365,
                                    "reset_time": "2026-12-08T06:30:49Z"
                                },
                                {
                                    "id": "gemini-5h",
                                    "name": "Five Hour Limit Remaining",
                                    "window": "5h",
                                    "remaining_fraction": 0.977223,
                                    "reset_time": "2026-12-04T10:01:05Z"
                                }
                            ]
                        },
                        {
                            "name": "Claude and GPT models",
                            "buckets": [
                                {
                                    "id": "3p-weekly",
                                    "name": "Weekly Limit Remaining",
                                    "window": "weekly",
                                    "remaining_fraction": 1,
                                    "reset_time": "1970-01-01T00:00:00Z"
                                }
                            ]
                        }
                    ]
                }
            }
        }"#;
        let reading = parse_antigravity_usage_output(raw, &enabled_cfg(), Utc::now());
        assert_eq!(reading.status, SensorStatus::Ok);
        assert_eq!(reading.buckets.len(), 3);
        assert_eq!(reading.buckets[0].name, "Gemini Models · Weekly");
        assert!((reading.buckets[0].remaining_pct - 94.1365).abs() < 1e-4);
        assert!(reading.buckets[0].reset_at.is_some());
        assert_eq!(reading.buckets[1].name, "Gemini Models · 5h");
        assert!((reading.buckets[1].remaining_pct - 97.7223).abs() < 1e-4);
        assert_eq!(reading.buckets[2].name, "Claude and GPT models · Weekly");
        assert!((reading.buckets[2].remaining_pct - 100.0).abs() < 1e-6);
        assert!(reading.buckets[2].reset_at.is_none());
        assert!(reading.buckets[2].reset_hint.is_none());
    }
}
