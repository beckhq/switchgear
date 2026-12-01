//! Non-invasive token-usage tap for Anthropic Messages SSE streams.
//!
//! [`SseUsageTap`] is fed every chunk exactly as it leaves the upstream connection and
//! never alters, delays or buffers the bytes the client receives: it keeps only the
//! incomplete trailing line of the current chunk (at most [`MAX_LINE_BYTES`]) and the
//! `data:` lines of the event being assembled (at most [`MAX_EVENT_DATA_BYTES`]). Both caps
//! apply the same way however the stream is split into chunks. It reads `message_start` (input + prompt-cache tokens) and
//! `message_delta` (cumulative output tokens) and ignores every other event.

use bytes::Bytes;
use futures_util::Stream;
use serde_json::Value;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use switchgear_core::{ProviderError, ProxyBodyStream, SseUsageEvent, UsageTotals};

/// Longest single SSE line (excluding its newline) the tap will hold. Longer lines (huge
/// content deltas) are skipped, along with the rest of their event: they can't be the small
/// `message_start` / `message_delta` events it reads.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// Most `data:` bytes the tap will accumulate for one event across repeated `data:` lines.
/// An event over this is discarded whole.
pub const MAX_EVENT_DATA_BYTES: usize = 256 * 1024;

/// Stateful, incremental SSE parser that extracts [`UsageTotals`] from Anthropic streams.
#[derive(Debug, Default, Clone)]
pub struct SseUsageTap {
    /// Bytes of a line that hasn't ended yet.
    partial: Vec<u8>,
    /// The current line is over [`MAX_LINE_BYTES`]; drop bytes until its newline.
    skipping_line: bool,
    /// `event:` field of the event being assembled.
    event_name: Option<String>,
    /// `data:` lines of the event being assembled, newline-joined.
    data: Vec<u8>,
    /// The event being assembled lost a line or outgrew [`MAX_EVENT_DATA_BYTES`]: ignore
    /// the rest of its `data:` and don't parse it.
    discard_event: bool,
    usage: UsageTotals,
    model: Option<String>,
    message_id: Option<String>,
    stop_reason: Option<String>,
    saw_message_start: bool,
    saw_message_stop: bool,
    events_seen: u64,
}

impl SseUsageTap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds the next chunk of the stream. Chunks may split lines and events anywhere.
    ///
    /// A line longer than [`MAX_LINE_BYTES`] is dropped (and its event discarded) whether it
    /// arrives whole in one chunk or spread over many, so results never depend on chunking.
    pub fn feed(&mut self, chunk: &[u8]) {
        let mut rest = chunk;
        while let Some(pos) = rest.iter().position(|&b| b == b'\n') {
            let (head, tail) = rest.split_at(pos);
            rest = &tail[1..];
            if self.skipping_line {
                self.skipping_line = false;
                continue;
            }
            if self.partial.len() + head.len() > MAX_LINE_BYTES {
                self.drop_oversized_line();
                self.skipping_line = false;
                continue;
            }
            if self.partial.is_empty() {
                self.process_line(head);
            } else {
                bounded_extend(&mut self.partial, head, MAX_LINE_BYTES);
                let line = std::mem::take(&mut self.partial);
                self.process_line(&line);
                // Reuse the allocation for the next line.
                self.partial = line;
                self.partial.clear();
            }
        }
        if !rest.is_empty() && !self.skipping_line {
            if self.partial.len() + rest.len() > MAX_LINE_BYTES {
                self.drop_oversized_line();
            } else {
                bounded_extend(&mut self.partial, rest, MAX_LINE_BYTES);
            }
        }
    }

    /// Forgets the current over-long line and the event it belongs to; bytes up to its
    /// newline are skipped.
    fn drop_oversized_line(&mut self) {
        self.partial.clear();
        self.skipping_line = true;
        self.discard_data();
    }

    /// Marks the current event discarded and frees its `data:` buffer.
    fn discard_data(&mut self) {
        self.discard_event = true;
        self.data = Vec::new();
    }

    /// Dispatches an event left without its terminating blank line (stream ended early).
    pub fn finish(&mut self) {
        if !self.skipping_line && !self.partial.is_empty() {
            let line = std::mem::take(&mut self.partial);
            self.process_line(&line);
        }
        self.dispatch();
    }

    /// Token totals seen so far.
    pub fn usage(&self) -> &UsageTotals {
        &self.usage
    }

    /// Model reported by `message_start`.
    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    pub fn message_id(&self) -> Option<&str> {
        self.message_id.as_deref()
    }

    /// `stop_reason` from the last `message_delta`.
    pub fn stop_reason(&self) -> Option<&str> {
        self.stop_reason.as_deref()
    }

    /// True once any usage-bearing event has been seen.
    pub fn has_usage(&self) -> bool {
        self.saw_message_start
    }

    /// True once `message_stop` has been seen (the stream completed normally).
    pub fn is_complete(&self) -> bool {
        self.saw_message_stop
    }

    /// Number of SSE events dispatched.
    pub fn events_seen(&self) -> u64 {
        self.events_seen
    }

    /// Snapshot as the core [`SseUsageEvent`].
    pub fn event(&self) -> SseUsageEvent {
        SseUsageEvent {
            model: self.model.clone(),
            usage: self.usage.clone(),
        }
    }

    fn process_line(&mut self, line: &[u8]) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            self.dispatch();
            return;
        }
        if line[0] == b':' {
            return; // comment / keep-alive
        }
        let (field, value) = match line.iter().position(|&b| b == b':') {
            Some(i) => {
                let value = &line[i + 1..];
                (&line[..i], value.strip_prefix(b" ").unwrap_or(value))
            }
            None => (line, &b""[..]),
        };
        match field {
            b"event" => self.event_name = Some(String::from_utf8_lossy(value).into_owned()),
            b"data" => {
                if self.discard_event || !self.wants_data() {
                    return;
                }
                let sep = usize::from(!self.data.is_empty());
                if self.data.len() + sep + value.len() > MAX_EVENT_DATA_BYTES {
                    self.discard_data();
                    return;
                }
                if sep == 1 {
                    bounded_extend(&mut self.data, b"\n", MAX_EVENT_DATA_BYTES);
                }
                bounded_extend(&mut self.data, value, MAX_EVENT_DATA_BYTES);
            }
            _ => {}
        }
    }

    /// Only `message_*` events carry usage; skip storing `content_block_delta` payloads.
    fn wants_data(&self) -> bool {
        match self.event_name.as_deref() {
            None => true,
            Some(name) => name.starts_with("message_"),
        }
    }

    fn dispatch(&mut self) {
        let name = self.event_name.take();
        let data = std::mem::take(&mut self.data);
        let discarded = std::mem::take(&mut self.discard_event);
        if name.is_none() && data.is_empty() && !discarded {
            return;
        }
        self.events_seen += 1;
        if discarded {
            return;
        }
        if data.is_empty() {
            if name.as_deref() == Some("message_stop") {
                self.saw_message_stop = true;
            }
            return;
        }
        let Ok(json) = serde_json::from_slice::<Value>(&data) else {
            return;
        };
        // The JSON `type` is authoritative; the `event:` name is a fallback.
        let kind = json
            .get("type")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or(name);
        match kind.as_deref() {
            Some("message_start") => {
                if let Some(message) = json.get("message") {
                    self.saw_message_start = true;
                    if let Some(model) = message.get("model").and_then(Value::as_str) {
                        self.model = Some(model.to_string());
                    }
                    if let Some(id) = message.get("id").and_then(Value::as_str) {
                        self.message_id = Some(id.to_string());
                    }
                    if let Some(usage) = message.get("usage") {
                        merge_usage(&mut self.usage, usage);
                    }
                }
            }
            Some("message_delta") => {
                self.saw_message_start = true;
                if let Some(usage) = json.get("usage") {
                    merge_usage(&mut self.usage, usage);
                }
                if let Some(reason) = json
                    .get("delta")
                    .and_then(|d| d.get("stop_reason"))
                    .and_then(Value::as_str)
                {
                    self.stop_reason = Some(reason.to_string());
                }
            }
            Some("message_stop") => self.saw_message_stop = true,
            _ => {}
        }
    }
}

/// Appends `bytes` to `buf` without letting its capacity pass `limit`. Callers check that
/// `buf.len() + bytes.len() <= limit`. Growth is still geometric, so byte-at-a-time feeds
/// stay linear.
fn bounded_extend(buf: &mut Vec<u8>, bytes: &[u8], limit: usize) {
    let needed = buf.len() + bytes.len();
    debug_assert!(needed <= limit);
    if needed > buf.capacity() {
        let target = (buf.capacity() * 2)
            .max(needed)
            .max(64)
            .min(limit.max(needed));
        buf.reserve_exact(target - buf.len());
    }
    buf.extend_from_slice(bytes);
}

/// Anthropic usage counts are cumulative: a field present in a later event replaces the
/// earlier value (`message_delta.usage.output_tokens` is the running total, not an increment).
fn merge_usage(totals: &mut UsageTotals, usage: &Value) {
    let field = |name: &str| usage.get(name).and_then(Value::as_u64);
    if let Some(v) = field("input_tokens") {
        totals.input_tokens = v;
    }
    if let Some(v) = field("output_tokens") {
        totals.output_tokens = v;
    }
    if let Some(v) = field("cache_creation_input_tokens") {
        totals.cache_creation_input_tokens = v;
    }
    if let Some(v) = field("cache_read_input_tokens") {
        totals.cache_read_input_tokens = v;
    }
}

/// Usage from a non-streaming Messages response body (`{"model":…, "usage":{…}}`).
pub fn usage_from_message_json(body: &[u8]) -> Option<SseUsageEvent> {
    let json: Value = serde_json::from_slice(body).ok()?;
    let usage_json = json.get("usage")?;
    let mut usage = UsageTotals::default();
    merge_usage(&mut usage, usage_json);
    Some(SseUsageEvent {
        model: json
            .get("model")
            .and_then(Value::as_str)
            .map(str::to_string),
        usage,
    })
}

/// Shared handle to the tap behind a [`TappedBody`].
#[derive(Debug, Clone, Default)]
pub struct UsageHandle(Arc<Mutex<SseUsageTap>>);

impl UsageHandle {
    /// Locks the tap to read it. A poisoned lock still returns the data.
    pub fn lock(&self) -> MutexGuard<'_, SseUsageTap> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Current totals.
    pub fn snapshot(&self) -> SseUsageEvent {
        self.lock().event()
    }
}

/// Body stream that hands every chunk to an [`SseUsageTap`] and yields it unchanged.
pub struct TappedBody {
    inner: ProxyBodyStream,
    tap: UsageHandle,
    finished: bool,
}

impl TappedBody {
    pub fn new(inner: ProxyBodyStream) -> (Self, UsageHandle) {
        let tap = UsageHandle::default();
        (
            Self {
                inner,
                tap: tap.clone(),
                finished: false,
            },
            tap,
        )
    }
}

impl Stream for TappedBody {
    type Item = Result<Bytes, ProviderError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        match this.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                this.tap.lock().feed(&chunk);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(None) => {
                if !this.finished {
                    this.finished = true;
                    this.tap.lock().finish();
                }
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

/// Wraps a proxied body so its usage can be read while (and after) it streams to the client.
pub fn tap_usage(body: ProxyBodyStream) -> (ProxyBodyStream, UsageHandle) {
    let (tapped, handle) = TappedBody::new(body);
    (Box::pin(tapped), handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STREAM: &str = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"usage\":{\"input_tokens\":25,\"cache_creation_input_tokens\":1200,\"cache_read_input_tokens\":3400,\"output_tokens\":1}}}\n",
        "\n",
        ": keep-alive comment\n",
        "event: ping\n",
        "data: {\"type\":\"ping\"}\n",
        "\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}\n",
        "\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":15}}\n",
        "\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n",
        "\n",
    );

    fn assert_totals(tap: &SseUsageTap) {
        let u = tap.usage();
        assert_eq!(u.input_tokens, 25);
        assert_eq!(u.output_tokens, 15);
        assert_eq!(u.cache_creation_input_tokens, 1200);
        assert_eq!(u.cache_read_input_tokens, 3400);
        assert_eq!(tap.model(), Some("claude-opus-5-5"));
        assert_eq!(tap.message_id(), Some("msg_01"));
        assert_eq!(tap.stop_reason(), Some("end_turn"));
        assert!(tap.is_complete());
    }

    #[test]
    fn whole_stream_in_one_chunk() {
        let mut tap = SseUsageTap::new();
        tap.feed(STREAM.as_bytes());
        assert_totals(&tap);
        assert_eq!(tap.events_seen(), 5);
    }

    #[test]
    fn every_split_point_gives_same_totals() {
        let bytes = STREAM.as_bytes();
        for split in 0..bytes.len() {
            let mut tap = SseUsageTap::new();
            tap.feed(&bytes[..split]);
            tap.feed(&bytes[split..]);
            assert_totals(&tap);
        }
        let mut tap = SseUsageTap::new();
        for b in bytes {
            tap.feed(std::slice::from_ref(b));
        }
        assert_totals(&tap);
    }

    #[test]
    fn crlf_lines_and_missing_final_blank_line() {
        let crlf = STREAM.replace('\n', "\r\n");
        let trimmed = crlf.trim_end_matches("\r\n");
        let mut tap = SseUsageTap::new();
        tap.feed(trimmed.as_bytes());
        assert!(!tap.is_complete());
        tap.finish();
        assert_totals(&tap);
    }

    #[test]
    fn oversized_lines_are_skipped_without_losing_usage() {
        let huge = "x".repeat(MAX_LINE_BYTES + 10);
        let stream = STREAM.replace("Hello", &huge);
        let mut tap = SseUsageTap::new();
        for chunk in stream.as_bytes().chunks(64 * 1024) {
            tap.feed(chunk);
        }
        assert_totals(&tap);
        assert!(tap.partial.capacity() <= MAX_LINE_BYTES);
    }

    /// Everything the tap reports, for comparing runs.
    #[derive(Debug, PartialEq)]
    struct Outcome {
        /// `UsageTotals` as (input, output, cache creation, cache read).
        usage: (u64, u64, u64, u64),
        model: Option<String>,
        message_id: Option<String>,
        stop_reason: Option<String>,
        complete: bool,
        events_seen: u64,
    }

    fn run_chunked(stream: &[u8], chunk: usize) -> (Outcome, SseUsageTap) {
        let mut tap = SseUsageTap::new();
        for piece in stream.chunks(chunk) {
            tap.feed(piece);
            assert!(tap.partial.capacity() <= MAX_LINE_BYTES, "partial over cap");
            assert!(tap.data.capacity() <= MAX_EVENT_DATA_BYTES, "data over cap");
        }
        tap.finish();
        let outcome = Outcome {
            usage: {
                let u = tap.usage();
                (
                    u.input_tokens,
                    u.output_tokens,
                    u.cache_creation_input_tokens,
                    u.cache_read_input_tokens,
                )
            },
            model: tap.model().map(str::to_string),
            message_id: tap.message_id().map(str::to_string),
            stop_reason: tap.stop_reason().map(str::to_string),
            complete: tap.is_complete(),
            events_seen: tap.events_seen(),
        };
        (outcome, tap)
    }

    fn message_delta(output_tokens: u64, stop_reason: &str, pad: &str) -> String {
        format!(
            "event: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"{stop_reason}\"}},\"usage\":{{\"output_tokens\":{output_tokens}}},\"pad\":\"{pad}\"}}\n\n"
        )
    }

    /// A multi-event stream with an oversized `message_delta` line (would claim 999 output
    /// tokens) and an oversized multi-line `message_delta` event (would claim 888), each
    /// followed by valid events that must still parse.
    fn hostile_stream() -> String {
        let mut stream = STREAM.replace(
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            "",
        );
        stream.push_str(&message_delta(
            999,
            "max_tokens",
            &"x".repeat(MAX_LINE_BYTES + 10),
        ));
        stream.push_str(&message_delta(20, "end_turn", ""));
        // Many small data lines: each fits, together they exceed the event cap.
        stream.push_str("event: message_delta\n");
        stream.push_str(
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":888},\"pad\":\"\n",
        );
        let filler = format!("data: {}\n", "y".repeat(8 * 1024));
        for _ in 0..(MAX_EVENT_DATA_BYTES / (8 * 1024) + 4) {
            stream.push_str(&filler);
        }
        stream.push_str("data: \"}\n\n");
        stream.push_str(&message_delta(42, "end_turn", ""));
        stream.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
        stream
    }

    #[test]
    fn results_do_not_depend_on_chunk_size() {
        for stream in [STREAM.to_string(), hostile_stream()] {
            let bytes = stream.as_bytes();
            let (whole, _) = run_chunked(bytes, bytes.len());
            for chunk in [1, 7, 31] {
                let (outcome, _) = run_chunked(bytes, chunk);
                assert_eq!(outcome, whole, "chunk size {chunk}");
            }
        }
        let (hostile, _) = run_chunked(hostile_stream().as_bytes(), usize::MAX);
        assert_eq!(hostile.usage, (25, 42, 1200, 3400));
        assert_eq!(hostile.model.as_deref(), Some("claude-opus-5-5"));
        assert_eq!(hostile.stop_reason.as_deref(), Some("end_turn"));
        assert!(hostile.complete);
    }

    #[test]
    fn oversized_line_in_one_chunk_is_dropped_and_buffers_stay_bounded() {
        let mut stream = message_delta(999, "max_tokens", &"x".repeat(MAX_LINE_BYTES + 10));
        stream.push_str(&message_delta(7, "end_turn", ""));
        let mut tap = SseUsageTap::new();
        tap.feed(stream.as_bytes());
        assert!(tap.partial.capacity() <= MAX_LINE_BYTES);
        assert!(tap.data.capacity() <= MAX_EVENT_DATA_BYTES);
        assert_eq!(tap.usage().output_tokens, 7);
        assert_eq!(tap.stop_reason(), Some("end_turn"));
        assert_eq!(tap.events_seen(), 2);
    }

    #[test]
    fn event_data_over_cap_is_discarded_and_buffers_stay_bounded() {
        let mut tap = SseUsageTap::new();
        tap.feed(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":888},\"pad\":\"\n");
        let line = format!("data: {}\n", "y".repeat(64 * 1024));
        for _ in 0..(4 * MAX_EVENT_DATA_BYTES / (64 * 1024)) {
            tap.feed(line.as_bytes());
            assert!(tap.data.capacity() <= MAX_EVENT_DATA_BYTES);
        }
        tap.feed(b"data: \"}\n\n");
        assert_eq!(
            tap.usage().output_tokens,
            0,
            "oversized event is not parsed"
        );
        assert!(tap.data.is_empty());
        tap.feed(message_delta(11, "end_turn", "").as_bytes());
        assert_eq!(tap.usage().output_tokens, 11);
        assert_eq!(tap.stop_reason(), Some("end_turn"));
        assert_eq!(tap.events_seen(), 2);
    }

    #[test]
    fn non_streaming_usage() {
        let body = br#"{"id":"msg_02","model":"claude-sonnet-5-5","usage":{"input_tokens":7,"output_tokens":3,"cache_read_input_tokens":9}}"#;
        let event = usage_from_message_json(body).unwrap();
        assert_eq!(event.model.as_deref(), Some("claude-sonnet-5-5"));
        assert_eq!(event.usage.input_tokens, 7);
        assert_eq!(event.usage.output_tokens, 3);
        assert_eq!(event.usage.cache_read_input_tokens, 9);
        assert_eq!(event.usage.cache_creation_input_tokens, 0);
        assert!(usage_from_message_json(b"not json").is_none());
    }
}
