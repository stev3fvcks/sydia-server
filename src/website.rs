//! Optional repository website served at `/` to web clients.
//!
//! The website is **off by default** and enabled with a `[website]` table in
//! the server configuration (`enabled = true`). It is a server-rendered,
//! read-only catalogue of the configured repositories and their packages:
//!
//! * every dynamic value (config text, repository metadata and package control
//!   fields) passes through [`html_escape`] before it reaches the document;
//! * the page contains no scripts, no forms, no inline styles and no inline
//!   event handlers — the only stylesheet is `/assets/website.css`, served by
//!   this server, and the CSP locks the page down accordingly;
//! * clients that do not send `Accept: text/html` (curl, API clients) receive a
//!   small JSON index instead, so `/` is never HTML for non-web clients.

use crate::config::{RepoConfig, WebsiteConfig};
use crate::deb822;
use crate::error::ApiError;
use crate::model::PackageMeta;
use crate::state::AppState;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::fmt::Write as _;

/// Content-Security-Policy for the website HTML document. Replaces the
/// stricter API/APT default CSP for this response only.
pub const WEBSITE_CSP: &str =
    "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Path of the website stylesheet.
pub const STYLESHEET_PATH: &str = "/assets/website.css";

/// HTML-escape untrusted text for use in element content or quoted attribute
/// values. `&`, `<`, `>`, `"` and `'` are encoded; control characters other
/// than newline and tab are replaced with U+FFFD.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' | '\t' => out.push(ch),
            c if c.is_control() => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

/// True when the `Accept` header asks for an HTML document.
pub fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .map(|accept| {
            accept.split(',').any(|part| {
                let lower = part.trim().to_ascii_lowercase();
                lower.starts_with("text/html") && !lower.contains("q=0")
            })
        })
        .unwrap_or(false)
}

fn html_response(body: String) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(WEBSITE_CSP),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET /` — the repository website for web clients, a JSON index otherwise.
/// Returns a JSON 404 when the website is disabled.
pub async fn root(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let config = state.config();
    if !config.website.enabled {
        return ApiError::not_found().into_response();
    }
    let store = state.store();
    let signed = config.signing.is_some();

    if accepts_html(&headers) {
        let repos: Vec<(&RepoConfig, Vec<PackageMeta>)> = store
            .repos()
            .iter()
            .map(|repo| (repo.config(), repo.list_packages()))
            .collect();
        return html_response(render_page(&config.website, signed, &repos));
    }

    let repos: Vec<Value> = store
        .repos()
        .iter()
        .map(|repo| {
            let cfg = repo.config();
            json!({
                "name": cfg.name,
                "origin": cfg.origin,
                "label": cfg.label,
                "description": cfg.description,
                "suites": cfg.suites,
                "components": cfg.components,
                "architectures": cfg.architectures,
                "packages": repo.list_packages().len(),
            })
        })
        .collect();
    let body = json!({
        "name": "sydia-server",
        "version": env!("CARGO_PKG_VERSION"),
        "website": config.website.title,
        "signed": signed,
        "repos": repos,
    });
    (StatusCode::OK, Json(body)).into_response()
}

/// `GET /assets/website.css` — the only stylesheet the website loads.
pub async fn stylesheet(State(state): State<AppState>) -> Response {
    if !state.config().website.enabled {
        return ApiError::not_found().into_response();
    }
    let mut response = Response::new(Body::from(WEBSITE_CSS));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    response
}

fn repo_base(website: &WebsiteConfig, repo: &str) -> String {
    match &website.base_url {
        Some(base) => format!("{base}/{repo}"),
        None => format!("/{repo}"),
    }
}

fn package_title(meta: &PackageMeta) -> String {
    deb822::field_first_line(&meta.fields, "Name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&meta.name)
        .to_string()
}

fn package_long_description(meta: &PackageMeta) -> Option<String> {
    let raw = deb822::field(&meta.fields, "Description")?;
    let mut lines = raw.lines();
    lines.next()?;
    let rest: Vec<&str> = lines.collect();
    if rest.is_empty() {
        None
    } else {
        Some(rest.join("\n"))
    }
}

fn render_chips(label: &str, values: &[String]) -> String {
    let mut out = String::new();
    for value in values {
        let _ = write!(
            out,
            r#"<span class="chip"><span class="chip-key">{}</span>{}</span>"#,
            html_escape(label),
            html_escape(value)
        );
    }
    out
}

fn render_repo(
    out: &mut String,
    website: &WebsiteConfig,
    signed: bool,
    repo: &RepoConfig,
    packages: &[PackageMeta],
) {
    let name = html_escape(&repo.name);
    let base = repo_base(website, &repo.name);
    let base_escaped = html_escape(&base);
    let components = repo.components.join(" ");

    let _ = write!(
        out,
        r#"<article class="repo" id="repo-{}">
<div class="repo-head"><div><h2>{}</h2><p class="repo-origin">origin {} · repo <code>{}</code></p></div><span class="chip mono">{} {}</span></div>
<p class="muted">{}</p>
<div class="chips">"#,
        name,
        html_escape(&repo.label),
        html_escape(&repo.origin),
        name,
        packages.len(),
        if packages.len() == 1 {
            "package"
        } else {
            "packages"
        },
        html_escape(&repo.description),
    );
    out.push_str(&render_chips("suite", &repo.suites));
    out.push_str(&render_chips("component", &repo.components));
    out.push_str(&render_chips("arch", &repo.architectures));
    out.push_str("</div>\n");

    // Instructions panel.
    out.push_str(r#"<section class="panel"><h3>Use this repository</h3>"#);
    if website.base_url.is_none() {
        out.push_str(
            r#"<p class="muted">Set <code>website.base_url</code> in the server configuration to show full https:// URLs.</p>"#,
        );
    }
    if signed {
        let keyring_path = format!("/{}/{}", repo.name, crate::index::KEYRING_FILE_NAME);
        let keyring_href = html_escape(&keyring_path);
        out.push_str(r#"<p class="muted">This repository is GPG-signed. Import the archive keyring, then add the source:</p><pre><code>"#);
        let _ = write!(
            out,
            "curl -fsSL {}/{} -o /etc/apt/keyrings/sydia.gpg",
            base_escaped,
            html_escape(crate::index::KEYRING_FILE_NAME)
        );
        for suite in &repo.suites {
            let _ = write!(
                out,
                "\ndeb [signed-by=/etc/apt/keyrings/sydia.gpg] {}/ {} {}",
                base_escaped,
                html_escape(suite),
                html_escape(&components)
            );
        }
        out.push_str("</code></pre>");
        let _ = write!(
            out,
            r#"<p class="muted">Archive keyring: <a href="{}">{}</a> · In Sydia, open Sources, tap + and paste <code>{}</code> (suite <code>{}</code>, component <code>{}</code>).</p>"#,
            keyring_href,
            html_escape(crate::index::KEYRING_FILE_NAME),
            base_escaped,
            html_escape(&repo.suites[0]),
            html_escape(&components)
        );
    } else {
        out.push_str(r#"<p class="muted">This repository is not GPG-signed yet. APT clients need <code>trusted=yes</code> over HTTPS:</p><pre><code>"#);
        for (index, suite) in repo.suites.iter().enumerate() {
            if index > 0 {
                out.push('\n');
            }
            let _ = write!(
                out,
                "deb [trusted=yes] {}/ {} {}",
                base_escaped,
                html_escape(suite),
                html_escape(&components)
            );
        }
        let _ = write!(
            out,
            r#"</code></pre><p class="muted">In Sydia, open Sources, tap + and paste <code>{}</code> (suite <code>{}</code>, component <code>{}</code>).</p>"#,
            base_escaped,
            html_escape(&repo.suites[0]),
            html_escape(&components)
        );
    }
    out.push_str("</section>\n");

    // Packages panel.
    let _ = write!(
        out,
        r#"<section class="panel"><h3>Packages <span class="count">{}</span></h3>"#,
        packages.len()
    );
    if packages.is_empty() {
        out.push_str(
            r#"<p class="muted">No packages have been published to this repository yet.</p>"#,
        );
    } else {
        out.push_str(r#"<ul class="packages">"#);
        for meta in packages {
            let summary = meta.summary();
            let title = package_title(meta);
            let href = html_escape(&format!("/{}/{}", repo.name, meta.filename));
            let _ = write!(
                out,
                r#"<li class="package">
<div class="pkg-line"><span class="pkg-title">{}</span><code class="pkg-id">{} {} · {}</code></div>
<p class="pkg-synopsis">{}</p>
<div class="pkg-meta"><span>section: {}</span><span>size: {} bytes</span>"#,
                html_escape(&title),
                html_escape(&meta.name),
                html_escape(&meta.version),
                html_escape(&meta.architecture),
                html_escape(&summary.description),
                html_escape(&summary.section),
                meta.size,
            );
            if let Some(installed) = meta.installed_size {
                let _ = write!(out, "<span>installed: {} KiB</span>", installed);
            }
            if let Some(maintainer) = &meta.maintainer {
                let _ = write!(out, "<span>maintainer: {}</span>", html_escape(maintainer));
            }
            out.push_str("</div>");
            if !summary.depends.is_empty() {
                let _ = write!(
                    out,
                    r#"<p class="pkg-deps">depends: <code>{}</code></p>"#,
                    html_escape(&summary.depends)
                );
            }
            if let Some(long) = package_long_description(meta) {
                let _ = write!(
                    out,
                    r#"<details><summary>Full description</summary><pre class="desc">{}</pre></details>"#,
                    html_escape(&long)
                );
            }
            let _ = write!(
                out,
                r#"<p class="pkg-actions"><a class="button" href="{}">Download .deb</a> <code class="pkg-path">{}</code></p>
</li>"#,
                href,
                html_escape(&meta.filename)
            );
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>\n</article>\n");
}

/// Render the complete HTML page. Pure function so it can be unit tested with
/// hostile inputs.
pub fn render_page(
    website: &WebsiteConfig,
    signed: bool,
    repos: &[(&RepoConfig, Vec<PackageMeta>)],
) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = write!(
        out,
        "<title>{} · sydia-server</title>\n<link rel=\"stylesheet\" href=\"{}\">\n</head>\n<body>\n",
        html_escape(&website.title),
        STYLESHEET_PATH
    );
    out.push_str("<header class=\"site-header\"><div class=\"wrap header-inner\"><div class=\"brand\"><span class=\"brand-mark\" aria-hidden=\"true\">S</span><div>");
    let _ = write!(
        out,
        "<p class=\"eyebrow\">APT repository · sydia-server {}</p><h1>{}</h1>",
        env!("CARGO_PKG_VERSION"),
        html_escape(&website.title)
    );
    if let Some(description) = &website.description {
        let _ = write!(out, "<p class=\"tagline\">{}</p>", html_escape(description));
    }
    out.push_str("</div></div>");
    let _ = write!(
        out,
        "<span class=\"pill{}\">{}</span></div></header>\n<main class=\"wrap\">\n",
        if signed { " pill-ok" } else { "" },
        if signed {
            "signed repository"
        } else {
            "unsigned repository"
        }
    );
    if repos.is_empty() {
        out.push_str(
            "<section class=\"panel\"><p class=\"muted\">No repositories are configured.</p></section>\n",
        );
    }
    for (repo, packages) in repos {
        render_repo(&mut out, website, signed, repo, packages);
    }
    let _ = write!(
        out,
        "</main>\n<footer class=\"site-footer\"><div class=\"wrap footer-inner\"><p>Powered by <strong>sydia-server {}</strong> · <a href=\"/healthz\">healthz</a> · <a href=\"/\">JSON index</a></p></div></footer>\n</body>\n</html>\n",
        env!("CARGO_PKG_VERSION")
    );
    out
}

/// The single stylesheet used by the website. Plain CSS only: no imports, no
/// `url()`, no external fonts.
pub const WEBSITE_CSS: &str = r#"/* sydia-server repository website — self-contained stylesheet. */
:root {
  --ink: #07070b; --surface: #0d0d13; --graphite: #1b1b22; --hairline: rgba(255,255,255,0.1);
  --steel: #9898a2; --silver: #d0d0d6; --white: #fff; --accent: #8060fb; --accent-2: #a85cf2;
  --ok: #74e2a6; --radius: 16px;
}
* { box-sizing: border-box; }
html { color-scheme: dark; }
body {
  margin: 0; color: var(--white); line-height: 1.6; font-size: 16px;
  font-family: ui-rounded, "SF Pro Rounded", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: radial-gradient(ellipse 60% 40% at 80% 0%, rgba(128,96,251,0.22), transparent 65%), radial-gradient(ellipse 40% 30% at 10% 0%, rgba(255,255,255,0.06), transparent 70%), var(--ink);
}
a { color: var(--silver); text-decoration-color: rgba(255,255,255,0.25); text-underline-offset: 3px; }
a:hover { color: var(--white); text-decoration-color: var(--accent); }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; border-radius: 6px; }
code, pre, .mono { font-family: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace; }
.wrap { width: min(100% - 40px, 960px); margin-inline: auto; }
.site-header { padding: 40px 0 26px; border-bottom: 1px solid var(--hairline); }
.header-inner { display: flex; align-items: flex-start; gap: 16px; justify-content: space-between; flex-wrap: wrap; }
.brand { display: flex; align-items: center; gap: 14px; }
.brand-mark {
  display: grid; place-items: center; width: 48px; height: 48px; border-radius: 13px; flex: none;
  font-weight: 800; font-size: 22px; background: linear-gradient(135deg, #7a5cff, #a85cf2);
  box-shadow: 0 8px 26px rgba(128,96,251,0.4);
}
.eyebrow { margin: 0 0 4px; font-family: ui-monospace, Menlo, monospace; font-size: 10.5px; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; color: var(--steel); }
h1 { margin: 0; font-size: clamp(26px, 4vw, 34px); font-weight: 800; letter-spacing: -0.02em; line-height: 1.1; }
.tagline { margin: 6px 0 0; color: var(--steel); }
.pill { display: inline-flex; align-items: center; gap: 7px; padding: 6px 12px; border-radius: 999px; border: 1px solid var(--hairline); background: rgba(27,27,34,0.6); font-family: ui-monospace, Menlo, monospace; font-size: 10px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; color: var(--steel); white-space: nowrap; }
.pill::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: var(--steel); }
.pill-ok { color: var(--ok); border-color: rgba(116,226,166,0.35); }
.pill-ok::before { background: var(--ok); }
main { padding: 30px 0 44px; display: grid; gap: 34px; }
.repo { display: grid; gap: 14px; }
.repo-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.repo h2 { margin: 0; font-size: clamp(22px, 3vw, 28px); font-weight: 800; letter-spacing: -0.02em; }
.repo-origin { margin: 3px 0 0; color: var(--steel); font-size: 13px; }
.muted { color: var(--steel); margin: 0; font-size: 14.5px; }
.chips { display: flex; flex-wrap: wrap; gap: 7px; }
.chip { display: inline-flex; gap: 6px; padding: 4px 10px; border-radius: 999px; border: 1px solid var(--hairline); background: rgba(27,27,34,0.55); font-size: 12px; color: var(--silver); }
.chip-key { font-family: ui-monospace, Menlo, monospace; font-size: 10px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--steel); }
.panel { border: 1px solid var(--hairline); border-radius: var(--radius); background: rgba(27,27,34,0.55); padding: 18px 20px; display: grid; gap: 12px; }
.panel h3 { margin: 0; font-size: 17px; font-weight: 800; display: flex; align-items: center; gap: 8px; }
.count { font-family: ui-monospace, Menlo, monospace; font-size: 10.5px; font-weight: 700; color: var(--steel); border: 1px solid var(--hairline); border-radius: 999px; padding: 2px 8px; }
pre { margin: 0; padding: 14px 16px; border-radius: 12px; border: 1px solid var(--hairline); background: rgba(0,0,0,0.55); overflow-x: auto; font-size: 12.5px; line-height: 1.65; color: var(--white); }
code { font-size: 0.92em; }
.packages { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
.package { border: 1px solid var(--hairline); border-radius: 14px; background: rgba(13,13,19,0.6); padding: 14px 16px; display: grid; gap: 7px; }
.pkg-line { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.pkg-title { font-weight: 800; font-size: 16px; }
.pkg-id { color: var(--steel); font-size: 11.5px; }
.pkg-synopsis { margin: 0; color: var(--silver); font-size: 14.5px; }
.pkg-meta { display: flex; flex-wrap: wrap; gap: 4px 14px; color: var(--steel); font-size: 12px; }
.pkg-deps { margin: 0; color: var(--steel); font-size: 12px; }
.pkg-actions { margin: 2px 0 0; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.pkg-path { color: var(--steel); font-size: 11px; word-break: break-all; }
.button { display: inline-flex; align-items: center; min-height: 34px; padding: 0 14px; border-radius: 10px; text-decoration: none; font-size: 12.5px; font-weight: 700; color: var(--white); border: 1px solid var(--hairline-strong, rgba(255,255,255,0.22)); background: rgba(27,27,34,0.8); }
.button:hover { color: var(--white); border-color: var(--accent); text-decoration: none; }
details { border-top: 1px solid var(--hairline); padding-top: 8px; }
summary { cursor: pointer; color: var(--silver); font-size: 12.5px; font-weight: 600; }
pre.desc { margin-top: 8px; white-space: pre-wrap; }
.site-footer { border-top: 1px solid var(--hairline); padding: 22px 0 34px; color: var(--steel); font-size: 12.5px; }
.footer-inner p { margin: 0; }
@media (max-width: 640px) { .panel { padding: 15px 14px; } .wrap { width: min(100% - 28px, 960px); } }
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_every_markup_character() {
        assert_eq!(
            html_escape(r#"<script>alert("x" & 'y')</script>"#),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;"
        );
        assert_eq!(html_escape("plain text"), "plain text");
        assert_eq!(html_escape("line\nbreak\ttab"), "line\nbreak\ttab");
        // Control characters cannot smuggle markup or break documents.
        assert_eq!(html_escape("a\u{0000}b\u{001b}c"), "a\u{FFFD}b\u{FFFD}c");
    }

    #[test]
    fn accept_header_detection() {
        let mut h = HeaderMap::new();
        assert!(!accepts_html(&h));
        h.insert(
            header::ACCEPT,
            HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
        );
        assert!(accepts_html(&h));
        h.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert!(!accepts_html(&h));
        h.insert(header::ACCEPT, HeaderValue::from_static("*/*"));
        assert!(!accepts_html(&h));
        h.insert(header::ACCEPT, HeaderValue::from_static("text/html;q=0"));
        assert!(!accepts_html(&h));
    }

    #[test]
    fn css_has_no_external_references() {
        let lower = WEBSITE_CSS.to_ascii_lowercase();
        assert!(!lower.contains("url("));
        assert!(!lower.contains("@import"));
        assert!(!lower.contains("<script"));
    }
}
