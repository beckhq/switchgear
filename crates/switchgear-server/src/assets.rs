//! Embedded web console (`web/dist`), served as the router fallback.

use crate::error::not_found;
use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, Method, StatusCode, Uri, header};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct WebAssets;

/// Path prefixes owned by APIs; the console never answers them.
const RESERVED_PREFIXES: [&str; 6] = [
    "/api/",
    "/v0/",
    "/v1/",
    "/v1beta/",
    "/internal/",
    "/healthz",
];

pub(crate) async fn fallback(method: Method, uri: Uri) -> Response {
    let path = uri.path();
    if RESERVED_PREFIXES
        .iter()
        .any(|p| path.starts_with(p) || path == p.trim_end_matches('/'))
    {
        return not_found(format!("no route for {path}"));
    }
    if method != Method::GET && method != Method::HEAD {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response();
    }
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    if let Some(resp) = asset(rel) {
        return resp;
    }
    // Client-side routes (no file extension) get the console shell.
    let last = rel.rsplit('/').next().unwrap_or(rel);
    if !last.contains('.')
        && let Some(resp) = asset("index.html")
    {
        return resp;
    }
    not_found("not found")
}

fn asset(rel: &str) -> Option<Response> {
    if rel.split('/').any(|seg| seg == "..") {
        return None;
    }
    let file = WebAssets::get(rel)?;
    let mime = mime_guess::from_path(rel).first_or_octet_stream();
    let mut resp = Response::new(Body::from(file.data.into_owned()));
    let headers = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(mime.essence_str()) {
        headers.insert(header::CONTENT_TYPE, v);
    }
    // Static bundled fonts are immutable; HTML/JS/CSS are tiny and always revalidate.
    let cache_control = if rel.ends_with(".woff2") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Some(resp)
}
