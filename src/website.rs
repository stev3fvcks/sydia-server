//! Optional repository website served at `/` to web clients.
//!
//! The website is **off by default** and enabled with a `[website]` table in
//! the server configuration (`enabled = true`). It is a server-rendered,
//! read-only catalogue of the configured repositories and their packages:
//!
//! * every dynamic value (config text, repository metadata and package control
//!   fields) passes through [`html_escape`] before it reaches the document;
//! * e-mail addresses are never rendered (maintainers are shown by display
//!   name only), so edge features such as Cloudflare Email Address Obfuscation
//!   have nothing to rewrite and the page stays clean under a script-free CSP;
//! * the page contains no scripts, no forms, no inline styles and no inline
//!   event handlers — the only stylesheet is `/assets/website.css`, served by
//!   this server, and the CSP locks the page down accordingly;
//! * clients that do not send `Accept: text/html` (curl, API clients) receive a
//!   small JSON index instead, so `/` is never HTML for non-web clients.
//!
//! The page links into Sydia with the `sydia://` URL scheme:
//! `sydia://source?…` (add repository, with in-app confirmation),
//! `sydia://queue?install=…` (queue an install for review) and
//! `sydia://package?name=…` (open a package page).

use crate::config::{RepoConfig, WebsiteConfig};
use crate::deb822;
use crate::error::ApiError;
use crate::model::PackageMeta;
use crate::state::AppState;
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Content-Security-Policy for the website HTML document. Replaces the
/// stricter API/APT default CSP for this response only.
pub const WEBSITE_CSP: &str =
    "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Path of the website stylesheet.
pub const STYLESHEET_PATH: &str = "/assets/website.css";

/// Versioned stylesheet URL. The query string busts HTTP caches (browsers and
/// edges) whenever the server version changes; the route matches on the path.
pub fn stylesheet_href() -> String {
    format!("{STYLESHEET_PATH}?v={}", env!("CARGO_PKG_VERSION"))
}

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

/// Percent-encode a query-string value (RFC 3986 unreserved characters stay
/// literal, everything else becomes `%XX`). Unlike form encoding, spaces become
/// `%20` rather than `+`, so `URLComponents`-based clients such as Sydia decode
/// the value correctly.
pub fn query_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Deep link that asks Sydia to add this repository. Sydia shows a
/// confirmation sheet with the parsed repository before anything happens.
fn sydia_source_href(base: &str, repo: &RepoConfig) -> String {
    let mut href = format!("sydia://source?url={}", query_encode(base));
    if let Some(suite) = repo.suites.first() {
        let _ = write!(href, "&suite={}", query_encode(suite));
    }
    if !repo.components.is_empty() {
        let _ = write!(
            href,
            "&components={}",
            query_encode(&repo.components.join(","))
        );
    }
    if !repo.label.is_empty() {
        let _ = write!(href, "&label={}", query_encode(&repo.label));
    }
    href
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

/// Maintainer display name without any e-mail address.
///
/// `"Name <user@example.com>"` becomes `"Name"`; an address-only maintainer
/// yields `None` so nothing is rendered. Values without an e-mail-like
/// `<...>` part are returned untouched (and escaped later), which keeps
/// hostile control-field fixtures observable in tests.
pub fn display_maintainer(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(open) = trimmed.find('<') {
        if let Some(close_rel) = trimmed[open..].find('>') {
            let inside = &trimmed[open + 1..open + close_rel];
            if inside.contains('@') {
                let name = trimmed[..open].trim();
                return if name.is_empty() {
                    None
                } else {
                    Some(name.to_string())
                };
            }
        }
    }
    // A bare address (no angle brackets) is never shown either.
    if trimmed.contains('@') && !trimmed.contains(char::is_whitespace) {
        return None;
    }
    Some(trimmed.to_string())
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
        let commerce = state.commerce();
        let mut prices: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        for (repo, _) in &repos {
            let map: BTreeMap<String, u64> = commerce
                .list_products(&repo.name)
                .into_iter()
                .map(|p| (p.name, p.price_cents))
                .collect();
            if !map.is_empty() {
                prices.insert(repo.name.clone(), map);
            }
        }
        return html_response(render_page(
            &config.website,
            signed,
            config.root_repo.as_deref(),
            commerce.currency(),
            &prices,
            &repos,
        ));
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

/// URL path prefix of a repository: empty for the `root_repo` (served at the
/// host root), `/<repo>` for every other repository.
/// `GET /packages/{name}` — one page per package with its version history,
/// or a JSON summary for non-HTML clients. Returns a JSON 404 when the website
/// is disabled or the package does not exist.
pub async fn package_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let config = state.config();
    if !config.website.enabled {
        return ApiError::not_found().into_response();
    }
    let Path(name) = match path {
        Ok(path) => path,
        Err(_) => return ApiError::invalid_path().into_response(),
    };
    if !crate::deb::is_valid_package_name(&name) {
        return ApiError::not_found().into_response();
    }

    let store = state.store();
    let repos: Vec<(&RepoConfig, Vec<PackageMeta>)> = store
        .repos()
        .iter()
        .map(|repo| (repo.config(), repo.list_packages()))
        .collect();
    let root_repo = config.root_repo.as_deref();

    // Prefer the root_repo when it publishes the package, then configured order.
    let mut chosen: Option<(&RepoConfig, Vec<&PackageMeta>)> = None;
    for (repo, packages) in &repos {
        let versions = versions_of(packages, &name);
        if versions.is_empty() {
            continue;
        }
        let is_root = root_repo == Some(repo.name.as_str());
        if chosen.is_none() || is_root {
            chosen = Some((repo, versions));
        }
        if is_root {
            break;
        }
    }
    let Some((repo, versions)) = chosen else {
        return ApiError::not_found().into_response();
    };

    if accepts_html(&headers) {
        let price = state
            .commerce()
            .product(&repo.name, &name)
            .map(|p| p.price_cents);
        html_response(render_package_page(
            &config.website,
            config.signing.is_some(),
            root_repo,
            state.commerce().currency(),
            price,
            repo,
            &versions,
        ))
    } else {
        (StatusCode::OK, Json(package_json(repo, &versions))).into_response()
    }
}

fn repo_path_prefix(root_repo: Option<&str>, repo: &str) -> String {
    if root_repo == Some(repo) {
        String::new()
    } else {
        format!("/{repo}")
    }
}

/// Public base URL of a repository, without a trailing slash.
fn repo_base(website: &WebsiteConfig, root_repo: Option<&str>, repo: &str) -> String {
    let prefix = repo_path_prefix(root_repo, repo);
    match &website.base_url {
        Some(base) => format!("{base}{prefix}"),
        None => {
            if prefix.is_empty() {
                "/".to_string()
            } else {
                prefix
            }
        }
    }
}

/// Base URL with exactly one trailing slash, ready for `deb ... <base> <suite>`.
fn base_with_slash(base: &str) -> String {
    if base.ends_with('/') {
        base.to_string()
    } else {
        format!("{base}/")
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
    // In deb822 control fields a blank continuation line is encoded as ".";
    // turn it back into an empty line for HTML rendering.
    let rest: Vec<&str> = lines
        .map(|line| {
            if line.trim() == "." {
                ""
            } else {
                line.trim_end()
            }
        })
        .collect();
    if rest.iter().all(|line| line.is_empty()) {
        None
    } else {
        Some(rest.join("\n"))
    }
}

/// Human-friendly byte size: `980 bytes`, `512 KB`, `2.3 MB`.
fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        let tenths = (bytes * 10 + 512 * 1024) / (1024 * 1024);
        format!("{}.{} MB", tenths / 10, tenths % 10)
    } else if bytes >= 1024 {
        format!("{} KB", bytes.div_ceil(1024))
    } else {
        format!("{bytes} bytes")
    }
}

/// Human-friendly price: `$2.99` for USD, `2.99 EUR` otherwise.
fn format_price(cents: u64, currency: &str) -> String {
    let whole = cents / 100;
    let frac = cents % 100;
    if currency == "USD" {
        format!("${whole}.{frac:02}")
    } else {
        format!("{whole}.{frac:02} {currency}")
    }
}

fn render_chips(out: &mut String, chips: &[(&str, String)]) {
    for (key, value) in chips {
        let _ = write!(
            out,
            r#"<span class="chip"><span class="chip-key">{}</span>{}</span>"#,
            html_escape(key),
            html_escape(value)
        );
    }
}

/// Latest record per package name, in index order (newest version first).
fn latest_packages(packages: &[PackageMeta]) -> Vec<&PackageMeta> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for meta in packages {
        if seen.insert(meta.name.as_str()) {
            out.push(meta);
        }
    }
    out
}

/// Every record for one package name, in index order (newest version first,
/// then architecture ascending). `packages` is expected to be sorted by
/// `index::compare_packages`, as returned by `list_packages()`.
fn versions_of<'a>(packages: &'a [PackageMeta], name: &str) -> Vec<&'a PackageMeta> {
    packages.iter().filter(|meta| meta.name == name).collect()
}

/// URL of the package page for `name`.
fn package_page_href(name: &str) -> String {
    format!("/packages/{}", query_encode(name))
}

fn sydia_package_href(name: &str) -> String {
    format!("sydia://package?name={}", query_encode(name))
}

fn sydia_install_href(name: &str) -> String {
    format!("sydia://queue?install={}", query_encode(name))
}

/// Collapsible technical details for one package record (never contains
/// e-mail addresses; all values are escaped).
fn render_tech_details(out: &mut String, meta: &PackageMeta, show_file: bool) {
    let summary = meta.summary();
    let _ = write!(
        out,
        r#"<details class="tech"><summary>Technical details</summary><dl><dt>Package</dt><dd><code>{}</code></dd><dt>Version</dt><dd><code>{}</code></dd><dt>Architecture</dt><dd><code>{}</code></dd><dt>Section</dt><dd>{}</dd><dt>Download size</dt><dd>{}</dd>"#,
        html_escape(&meta.name),
        html_escape(&meta.version),
        html_escape(&meta.architecture),
        html_escape(&summary.section),
        html_escape(&format_size(meta.size)),
    );
    if let Some(installed) = meta.installed_size {
        let _ = write!(out, "<dt>Installed size</dt><dd>{} KB</dd>", installed);
    }
    if let Some(maintainer) = meta.maintainer.as_deref().and_then(display_maintainer) {
        let _ = write!(
            out,
            "<dt>Maintainer</dt><dd>{}</dd>",
            html_escape(&maintainer)
        );
    }
    if !summary.depends.is_empty() {
        let _ = write!(
            out,
            "<dt>Depends</dt><dd><code>{}</code></dd>",
            html_escape(&summary.depends)
        );
    }
    if show_file {
        let _ = write!(
            out,
            "<dt>File</dt><dd><code>{}</code></dd>",
            html_escape(&meta.filename)
        );
    }
    out.push_str("</dl>");
    if let Some(long) = package_long_description(meta) {
        let _ = write!(out, r#"<pre class="desc">{}</pre>"#, html_escape(&long));
    }
    out.push_str("</details>\n");
}

/// One card on the repository home page: the latest version of a package,
/// linking to its dedicated page with the full version history.
fn render_package_card(
    out: &mut String,
    meta: &PackageMeta,
    version_count: usize,
    price: Option<u64>,
    currency: &str,
) {
    let summary = meta.summary();
    let title = package_title(meta);
    let page_href = html_escape(&package_page_href(&meta.name));
    let versions_note = if version_count > 1 {
        format!(" · {version_count} versions")
    } else {
        String::new()
    };
    let price_badge = match price {
        Some(cents) => format!(
            r#"<span class="badge badge-price">{}</span>"#,
            html_escape(&format_price(cents, currency))
        ),
        None => String::new(),
    };
    let actions = match price {
        Some(_) => format!(r#"<a class="button" href="{page_href}">Details &amp; versions</a>"#),
        None => format!(
            r#"<a class="button button-accent" href="{}">Install with Sydia</a><a class="button" href="{page_href}">Details &amp; versions</a>"#,
            html_escape(&sydia_install_href(&meta.name))
        ),
    };
    let _ = write!(
        out,
        r#"<li class="package">
<div class="pkg-head"><h3 class="pkg-title"><a href="{}">{}</a></h3><span class="badge">v{}</span>{}</div>
<p class="pkg-synopsis">{}</p>
<p class="pkg-sub">{} · {}{}</p>
<div class="pkg-actions">{}</div>
</li>
"#,
        page_href,
        html_escape(&title),
        html_escape(&meta.version),
        price_badge,
        html_escape(&summary.description),
        html_escape(&summary.section),
        html_escape(&format_size(meta.size)),
        html_escape(&versions_note),
        actions,
    );
}

/// JSON representation of a package page for non-HTML clients.
fn package_json(repo: &RepoConfig, versions: &[&PackageMeta]) -> Value {
    let latest = versions[0];
    let items: Vec<Value> = versions
        .iter()
        .map(|meta| {
            let summary = meta.summary();
            json!({
                "version": meta.version,
                "architecture": meta.architecture,
                "filename": meta.filename,
                "size": meta.size,
                "section": summary.section,
                "description": summary.description,
                "depends": summary.depends,
                "sha256": meta.sha256,
            })
        })
        .collect();
    json!({
        "name": latest.name,
        "repository": repo.name,
        "latest": latest.version,
        "versions": items,
    })
}

/// Render the dedicated HTML page for one package: latest version first and
/// the complete version history below it.
pub fn render_package_page(
    website: &WebsiteConfig,
    signed: bool,
    root_repo: Option<&str>,
    currency: &str,
    price: Option<u64>,
    repo: &RepoConfig,
    versions: &[&PackageMeta],
) -> String {
    let latest = versions[0];
    let latest_summary = latest.summary();
    let title = package_title(latest);
    let prefix = repo_path_prefix(root_repo, &repo.name);
    let repo_label = html_escape(&repo.label);
    let paid = price.is_some();
    let price_badge = price
        .map(|cents| {
            format!(
                r#"<span class="badge badge-price">{}</span>"#,
                html_escape(&format_price(cents, currency))
            )
        })
        .unwrap_or_default();

    let mut out = String::with_capacity(4096);
    out.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = write!(
        out,
        "<title>{} · {} · repository</title>\n<link rel=\"stylesheet\" href=\"{}\">\n</head>\n<body>\n",
        html_escape(&title),
        html_escape(&website.title),
        stylesheet_href()
    );
    out.push_str("<header class=\"hero hero-compact\"><div class=\"wrap hero-inner\"><span class=\"brand-mark\" aria-hidden=\"true\">S</span><div class=\"hero-text\">");
    let _ = write!(
        out,
        "<p class=\"eyebrow\">Package · {} repository</p><h1>{}</h1><p class=\"tagline\">{}</p>",
        repo_label,
        html_escape(&title),
        html_escape(&latest_summary.description)
    );
    let _ = write!(
        out,
        "<div class=\"hero-pills\"><span class=\"badge\">v{}</span>{}<span class=\"chip\"><span class=\"chip-key\">arch</span>{}</span><span class=\"chip\"><span class=\"chip-key\">size</span>{}</span><span class=\"pill{}\">{}</span></div>",
        html_escape(&latest.version),
        price_badge,
        html_escape(&latest.architecture),
        html_escape(&format_size(latest.size)),
        if signed { " pill-ok" } else { " pill-warn" },
        if signed {
            "Signed repository"
        } else {
            "Unsigned repository"
        }
    );
    out.push_str("</div></div></header>\n<main class=\"wrap\">\n");
    let _ = writeln!(
        out,
        "<p class=\"crumbs\"><a href=\"/#repo-{}\">← Back to {} packages</a></p>",
        html_escape(&repo.name),
        repo_label
    );

    // Featured latest version.
    out.push_str("<section class=\"panel pkg-detail\">");
    if let Some(cents) = price {
        let _ = write!(
            out,
            r#"<div class="pkg-actions"><span class="badge badge-price">{}</span><span class="muted">Paid package — buy it in Sydia to unlock the download.</span></div>"#,
            html_escape(&format_price(cents, currency))
        );
    } else {
        let _ = write!(
            out,
            r#"<div class="pkg-actions"><a class="button button-accent button-large" href="{}">Install with Sydia</a><a class="button button-large" href="{}">View in Sydia</a><a class="link" href="{}/{}">Download .deb</a></div>"#,
            html_escape(&sydia_install_href(&latest.name)),
            html_escape(&sydia_package_href(&latest.name)),
            html_escape(&prefix),
            html_escape(&latest.filename)
        );
    }
    if let Some(long) = package_long_description(latest) {
        let _ = write!(out, r#"<p class="long-desc">{}</p>"#, html_escape(&long));
    }
    render_tech_details(&mut out, latest, !paid);
    out.push_str("</section>\n");

    // Version history (newest first).
    let _ = write!(
        out,
        "<section class=\"versions\"><div class=\"versions-head\"><h2>Version history</h2><span class=\"count\">{} {}</span></div><ul class=\"version-list\">",
        versions.len(),
        if versions.len() == 1 {
            "version"
        } else {
            "versions"
        }
    );
    for meta in versions {
        let is_latest = meta.version == latest.version;
        let summary = meta.summary();
        out.push_str("<li class=\"version\"><div class=\"version-head\">");
        let _ = write!(
            out,
            r#"<span class="version-num">v{}</span>"#,
            html_escape(&meta.version)
        );
        if is_latest {
            out.push_str(r#"<span class="badge badge-latest">Latest</span>"#);
        }
        let _ = write!(
            out,
            r#"<span class="chip"><span class="chip-key">arch</span>{}</span><span class="chip"><span class="chip-key">size</span>{}</span></div><p class="pkg-sub">{} · {}</p><div class="pkg-actions">"#,
            html_escape(&meta.architecture),
            html_escape(&format_size(meta.size)),
            html_escape(&summary.section),
            html_escape(&format!("{} {}", meta.name, meta.version)),
        );
        if !paid {
            if is_latest {
                let _ = write!(
                    out,
                    r#"<a class="button button-accent" href="{}">Install with Sydia</a><a class="button" href="{}">View in Sydia</a>"#,
                    html_escape(&sydia_install_href(&meta.name)),
                    html_escape(&sydia_package_href(&meta.name))
                );
            }
            let _ = write!(
                out,
                r#"<a class="button" href="{}/{}">Download .deb</a>"#,
                html_escape(&prefix),
                html_escape(&meta.filename)
            );
        } else if is_latest {
            let _ = write!(
                out,
                r#"<a class="button" href="{}">View in Sydia</a>"#,
                html_escape(&sydia_package_href(&meta.name))
            );
        }
        out.push_str("</div>");
        render_tech_details(&mut out, meta, !paid);
        out.push_str("</li>");
    }
    out.push_str("</ul></section>\n");

    let _ = write!(
        out,
        "</main>\n<footer class=\"site-footer\"><div class=\"wrap footer-inner\"><p>Powered by <strong>sydia-server {}</strong> · <a href=\"/healthz\">healthz</a> · <a href=\"/\">All packages</a></p></div></footer>\n</body>\n</html>\n",
        env!("CARGO_PKG_VERSION")
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn render_repo(
    out: &mut String,
    website: &WebsiteConfig,
    root_repo: Option<&str>,
    signed: bool,
    currency: &str,
    prices: &BTreeMap<String, u64>,
    repo: &RepoConfig,
    packages: &[PackageMeta],
) {
    let name = html_escape(&repo.name);
    let prefix = repo_path_prefix(root_repo, &repo.name);
    let base = repo_base(website, root_repo, &repo.name);
    let base_escaped = html_escape(&base_with_slash(&base));
    let components = repo.components.join(" ");
    let package_count = packages.len();

    let _ = write!(
        out,
        r#"<article class="repo" id="repo-{}">
<div class="repo-head"><div><p class="kicker">Repository · {}</p><h2>{}</h2><p class="repo-desc">{}</p></div>"#,
        name,
        name,
        html_escape(&repo.label),
        html_escape(&repo.description),
    );
    if let Some(base_url) = &website.base_url {
        let href = sydia_source_href(&format!("{base_url}{prefix}"), repo);
        let _ = write!(
            out,
            r#"<a class="button button-accent button-large" href="{}">Add to Sydia</a>"#,
            html_escape(&href)
        );
    }
    out.push_str("</div>\n<div class=\"chips\">");
    let mut chips: Vec<(&str, String)> = vec![("packages", package_count.to_string())];
    for arch in &repo.architectures {
        chips.push(("for", arch.clone()));
    }
    if let Some(suite) = repo.suites.first() {
        chips.push(("suite", suite.clone()));
    }
    render_chips(out, &chips);
    out.push_str("</div>\n");
    if website.base_url.is_none() {
        out.push_str(
            r#"<p class="note">Set <code>website.base_url</code> in the server configuration to show full https:// URLs and the Add to Sydia button.</p>"#,
        );
    }
    if website.base_url.is_some() {
        out.push_str(
            r#"<p class="note">Tap <strong>Add to Sydia</strong> on an iPhone or iPad with Sydia installed. Nothing is added until you confirm inside the app; this page only sends a <code>sydia://</code> link.</p>"#,
        );
    }

    // Packages: friendly cards first, raw metadata behind "Technical details".
    out.push_str("<section class=\"packages\">");
    if packages.is_empty() {
        out.push_str(
            r#"<div class="empty"><p class="empty-title">No packages yet</p><p class="note">This repository has not published any packages. Check back soon.</p></div>"#,
        );
    } else {
        out.push_str("<ul class=\"package-grid\">");
        for meta in latest_packages(packages) {
            let version_count = versions_of(packages, &meta.name).len();
            let price = prices.get(&meta.name).copied();
            render_package_card(out, meta, version_count, price, currency);
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>\n");

    // Everything technical lives in a collapsed panel below the cards.
    out.push_str(
        r#"<details class="tech-panel"><summary>Use this repository with APT or other package managers</summary><div class="tech-body">"#,
    );
    if signed {
        let keyring_href = html_escape(&format!("{}/{}", prefix, crate::index::KEYRING_FILE_NAME));
        out.push_str(r#"<p class="note">This is a signed repository: the indexes are GPG-signed and the archive keyring is published alongside them. Install the keyring, then add the source:</p><pre><code>"#);
        let _ = write!(
            out,
            "curl -fsSL {}{} -o /etc/apt/keyrings/sydia.gpg",
            base_escaped,
            html_escape(crate::index::KEYRING_FILE_NAME)
        );
        for suite in &repo.suites {
            let _ = write!(
                out,
                "\ndeb [signed-by=/etc/apt/keyrings/sydia.gpg] {} {} {}",
                base_escaped,
                html_escape(suite),
                html_escape(&components)
            );
        }
        out.push_str("</code></pre>");
        let _ = write!(
            out,
            r#"<p class="note">Archive keyring: <a href="{}">{}</a>. In Sydia you can also open Sources, tap + and paste <code>{}</code> (suite <code>{}</code>, component <code>{}</code>).</p>"#,
            keyring_href,
            html_escape(crate::index::KEYRING_FILE_NAME),
            base_escaped,
            html_escape(&repo.suites[0]),
            html_escape(&components)
        );
    } else {
        out.push_str(r#"<p class="note">This repository is not GPG-signed yet, so APT clients need <code>trusted=yes</code> over HTTPS:</p><pre><code>"#);
        for (index, suite) in repo.suites.iter().enumerate() {
            if index > 0 {
                out.push('\n');
            }
            let _ = write!(
                out,
                "deb [trusted=yes] {} {} {}",
                base_escaped,
                html_escape(suite),
                html_escape(&components)
            );
        }
        let _ = write!(
            out,
            r#"</code></pre><p class="note">In Sydia you can also open Sources, tap + and paste <code>{}</code> (suite <code>{}</code>, component <code>{}</code>).</p>"#,
            base_escaped,
            html_escape(&repo.suites[0]),
            html_escape(&components)
        );
    }
    let _ = write!(
        out,
        r#"<p class="meta-links"><a href="{prefix}/dists/{suite}/Release">Release file</a> · <a href="{prefix}/dists/{suite}/{comp}/binary-{arch}/Packages">Packages index</a> · <a href="/healthz">healthz</a></p>"#,
        prefix = html_escape(&prefix),
        suite = html_escape(&repo.suites[0]),
        comp = html_escape(&repo.components[0]),
        arch = html_escape(&repo.architectures[0]),
    );
    out.push_str("</div></details>\n</article>\n");
}

/// Render the complete HTML page. Pure function so it can be unit tested with
/// hostile inputs.
pub fn render_page(
    website: &WebsiteConfig,
    signed: bool,
    root_repo: Option<&str>,
    currency: &str,
    prices: &BTreeMap<String, BTreeMap<String, u64>>,
    repos: &[(&RepoConfig, Vec<PackageMeta>)],
) -> String {
    let total_packages: usize = repos.iter().map(|(_, packages)| packages.len()).sum();
    let mut out = String::with_capacity(4096);
    out.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = write!(
        out,
        "<title>{} · repository</title>\n<link rel=\"stylesheet\" href=\"{}\">\n</head>\n<body>\n",
        html_escape(&website.title),
        stylesheet_href()
    );
    out.push_str("<header class=\"hero\"><div class=\"wrap hero-inner\"><span class=\"brand-mark\" aria-hidden=\"true\">S</span><div class=\"hero-text\">");
    let _ = write!(
        out,
        "<p class=\"eyebrow\">Package repository · powered by sydia-server {}</p><h1>{}</h1>",
        env!("CARGO_PKG_VERSION"),
        html_escape(&website.title)
    );
    if let Some(description) = &website.description {
        let _ = write!(out, "<p class=\"tagline\">{}</p>", html_escape(description));
    }
    let _ = write!(
        out,
        "<div class=\"hero-pills\"><span class=\"pill{}\">{}</span><span class=\"pill\">{} {}</span><span class=\"pill\">{} {}</span></div>",
        if signed { " pill-ok" } else { " pill-warn" },
        if signed {
            "Signed repository"
        } else {
            "Unsigned repository"
        },
        total_packages,
        if total_packages == 1 { "package" } else { "packages" },
        repos.len(),
        if repos.len() == 1 {
            "repository"
        } else {
            "repositories"
        }
    );
    out.push_str("</div></div></header>\n<main class=\"wrap\">\n");
    if repos.is_empty() {
        out.push_str(
            "<div class=\"empty\"><p class=\"empty-title\">No repositories yet</p><p class=\"note\">No repositories are configured on this server.</p></div>\n",
        );
    }
    let empty_prices = BTreeMap::new();
    for (repo, packages) in repos {
        let repo_prices = prices.get(&repo.name).unwrap_or(&empty_prices);
        render_repo(
            &mut out,
            website,
            root_repo,
            signed,
            currency,
            repo_prices,
            repo,
            packages,
        );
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
  --hairline-strong: rgba(255,255,255,0.22); --steel: #9898a2; --silver: #d0d0d6; --white: #fff;
  --accent: #8060fb; --accent-2: #a85cf2; --ok: #74e2a6; --warn: #ffb85c; --radius: 18px;
}
* { box-sizing: border-box; }
html { color-scheme: dark; scroll-behavior: smooth; }
body {
  margin: 0; color: var(--white); line-height: 1.6; font-size: 16px; overflow-x: hidden;
  font-family: ui-rounded, "SF Pro Rounded", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background:
    radial-gradient(ellipse 55% 38% at 82% 0%, rgba(128,96,251,0.26), transparent 65%),
    radial-gradient(ellipse 40% 30% at 8% 0%, rgba(255,255,255,0.07), transparent 70%),
    var(--ink);
}
a { color: var(--silver); text-decoration-color: rgba(255,255,255,0.25); text-underline-offset: 3px; }
a:hover { color: var(--white); text-decoration-color: var(--accent); }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; border-radius: 6px; }
code, pre, .mono { font-family: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace; }
.wrap { width: min(100% - 40px, 980px); margin-inline: auto; }
.hero { padding: 56px 0 34px; border-bottom: 1px solid var(--hairline); }
.hero-inner { display: flex; align-items: center; gap: 18px; }
.brand-mark {
  display: grid; place-items: center; width: 64px; height: 64px; border-radius: 18px; flex: none;
  font-weight: 800; font-size: 30px; background: linear-gradient(135deg, #7a5cff, #a85cf2);
  box-shadow: 0 12px 36px rgba(128,96,251,0.42);
}
.hero-text { min-width: 0; }
.eyebrow { margin: 0 0 6px; font-family: ui-monospace, Menlo, monospace; font-size: 10.5px; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; color: var(--steel); }
h1 { margin: 0; font-size: clamp(30px, 5vw, 46px); font-weight: 800; letter-spacing: -0.03em; line-height: 1.05; }
.tagline { margin: 10px 0 0; color: var(--silver); font-size: clamp(16px, 2vw, 18px); max-width: 620px; }
.hero-pills { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 16px; }
.pill { display: inline-flex; align-items: center; gap: 7px; padding: 6px 12px; border-radius: 999px; border: 1px solid var(--hairline); background: rgba(27,27,34,0.6); font-family: ui-monospace, Menlo, monospace; font-size: 10px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; color: var(--steel); white-space: nowrap; }
.pill::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: var(--steel); }
.pill-ok { color: var(--ok); border-color: rgba(116,226,166,0.35); }
.pill-ok::before { background: var(--ok); box-shadow: 0 0 10px rgba(116,226,166,0.7); }
.pill-warn { color: var(--warn); border-color: rgba(255,184,92,0.35); }
.pill-warn::before { background: var(--warn); }
main { padding: 34px 0 56px; display: grid; gap: 40px; }
.repo { display: grid; gap: 16px; }
.repo-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 18px; flex-wrap: wrap; }
.kicker { margin: 0 0 4px; font-family: ui-monospace, Menlo, monospace; font-size: 10.5px; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; color: var(--accent); }
.repo h2 { margin: 0; font-size: clamp(26px, 3.6vw, 36px); font-weight: 800; letter-spacing: -0.028em; line-height: 1.08; }
.repo-desc { margin: 8px 0 0; color: var(--silver); font-size: 16px; max-width: 560px; }
.note { color: var(--steel); margin: 0; font-size: 13.5px; }
.chips { display: flex; flex-wrap: wrap; gap: 7px; }
.chip { display: inline-flex; gap: 6px; padding: 5px 11px; border-radius: 999px; border: 1px solid var(--hairline); background: rgba(27,27,34,0.55); font-size: 12px; color: var(--silver); }
.chip-key { font-family: ui-monospace, Menlo, monospace; font-size: 9.5px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; color: var(--steel); }
.packages { display: grid; gap: 14px; }
.package-grid { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 14px; }
.package {
  border: 1px solid var(--hairline); border-radius: var(--radius); background: rgba(27,27,34,0.6);
  padding: 18px 18px 16px; display: flex; flex-direction: column; gap: 10px; min-width: 0;
  transition: border-color 0.2s ease, transform 0.2s ease;
}
.package:hover { border-color: rgba(128,96,251,0.45); transform: translateY(-2px); }
.pkg-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
.pkg-title { margin: 0; font-size: 19px; font-weight: 800; letter-spacing: -0.01em; line-height: 1.25; overflow-wrap: anywhere; }
.badge { flex: none; font-family: ui-monospace, Menlo, monospace; font-size: 10.5px; font-weight: 700; padding: 3px 9px; border-radius: 999px; border: 1px solid rgba(128,96,251,0.4); background: rgba(128,96,251,0.16); color: #c3b2ff; white-space: nowrap; }
.pkg-synopsis { margin: 0; color: var(--silver); font-size: 14.5px; overflow-wrap: anywhere; }
.pkg-sub { margin: 0; color: var(--steel); font-size: 12px; font-family: ui-monospace, Menlo, monospace; overflow-wrap: anywhere; }
.pkg-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: auto; padding-top: 4px; }
.button { display: inline-flex; align-items: center; justify-content: center; gap: 6px; min-height: 38px; padding: 0 14px; border-radius: 12px; text-decoration: none; font-size: 13px; font-weight: 700; color: var(--silver); border: 1px solid var(--hairline); background: rgba(27,27,34,0.75); transition: transform 0.12s ease, border-color 0.15s ease, background 0.15s ease; }
.button:hover { color: var(--white); border-color: var(--hairline-strong); text-decoration: none; }
.button:active { transform: scale(0.98); }
.button-accent { background: linear-gradient(135deg, #7a5cff, #a85cf2); border-color: rgba(255,255,255,0.2); color: var(--white); box-shadow: 0 8px 24px rgba(128,96,251,0.32); }
.button-accent:hover { background: linear-gradient(135deg, #8a6eff, #b46df8); color: var(--white); border-color: rgba(255,255,255,0.3); }
.button-large { min-height: 48px; padding: 0 22px; border-radius: 14px; font-size: 14.5px; }
.link { color: var(--steel); font-size: 12.5px; font-weight: 600; margin-left: 4px; }
.tech { margin-top: 4px; border-top: 1px solid var(--hairline); padding-top: 10px; }
summary { cursor: pointer; color: var(--steel); font-size: 12.5px; font-weight: 600; list-style: none; display: flex; align-items: center; gap: 7px; }
summary::-webkit-details-marker { display: none; }
summary::after { content: "+"; font-family: ui-monospace, Menlo, monospace; font-weight: 700; color: var(--steel); }
details[open] > summary::after { content: "−"; }
summary:hover { color: var(--white); }
.tech dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 5px 12px; margin: 12px 0 0; font-size: 12.5px; }
.tech dt { color: var(--steel); font-family: ui-monospace, Menlo, monospace; font-size: 10.5px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase; padding-top: 2px; }
.tech dd { margin: 0; color: var(--silver); overflow-wrap: anywhere; }
.tech dd code { font-size: 11.5px; color: var(--white); }
pre { margin: 0; padding: 14px 16px; border-radius: 12px; border: 1px solid var(--hairline); background: rgba(0,0,0,0.55); overflow-x: auto; font-size: 12.5px; line-height: 1.65; color: var(--white); }
pre.desc { margin-top: 10px; white-space: pre-wrap; color: var(--silver); font-size: 12px; }
.tech-panel { border: 1px solid var(--hairline); border-radius: var(--radius); background: rgba(27,27,34,0.4); padding: 15px 18px; }
.tech-panel > summary { font-size: 13px; }
.tech-body { display: grid; gap: 12px; margin-top: 12px; }
.meta-links { margin: 0; font-size: 12.5px; color: var(--steel); }
.empty { border: 1px dashed var(--hairline-strong); border-radius: var(--radius); padding: 30px 22px; text-align: center; display: grid; gap: 6px; }
.empty-title { margin: 0; font-size: 19px; font-weight: 800; }
.hero-compact { padding: 40px 0 26px; }
.crumbs { margin: 0 0 2px; font-size: 13px; }
.crumbs a { color: var(--steel); text-decoration: none; }
.crumbs a:hover { color: var(--white); }
.pkg-title a { color: inherit; text-decoration: none; }
.pkg-title a:hover { color: var(--white); text-decoration: underline; text-decoration-color: var(--accent); }
.pkg-detail { padding: 20px 22px 18px; display: grid; gap: 14px; }
.long-desc { margin: 0; color: var(--silver); font-size: 15px; line-height: 1.65; white-space: pre-line; }
.versions { display: grid; gap: 12px; margin-top: 22px; }
.versions-head { display: flex; align-items: center; gap: 10px; }
.versions-head h2 { margin: 0; font-size: 22px; font-weight: 800; letter-spacing: -0.02em; }
.version-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 12px; }
.version { border: 1px solid var(--hairline); border-radius: var(--radius); background: rgba(27,27,34,0.5); padding: 16px 18px; display: grid; gap: 8px; }
.version-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.version-num { font-family: ui-monospace, Menlo, monospace; font-size: 15px; font-weight: 800; color: var(--white); margin-right: 2px; }
.badge-latest { border-color: rgba(116,226,166,0.4); background: rgba(116,226,166,0.14); color: var(--ok); }
.badge-price { border-color: rgba(255,200,90,0.45); background: rgba(255,200,90,0.14); color: #ffd479; }
.site-footer { border-top: 1px solid var(--hairline); padding: 24px 0 38px; color: var(--steel); font-size: 12.5px; }
.footer-inner p { margin: 0; }
@media (max-width: 640px) {
  .wrap { width: min(100% - 28px, 980px); }
  .hero { padding-top: 36px; }
  .brand-mark { width: 50px; height: 50px; border-radius: 14px; font-size: 24px; }
  .hero-inner { align-items: flex-start; gap: 13px; }
  .package-grid { grid-template-columns: 1fr; }
  .repo-head .button-large { width: 100%; }
}
@media (prefers-reduced-motion: reduce) {
  html { scroll-behavior: auto; }
  *, *::before, *::after { transition-duration: 0.001ms !important; }
}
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
    fn query_encoding_is_percent_rfc3986() {
        assert_eq!(
            query_encode("https://repo.sydia.dev/main"),
            "https%3A%2F%2Frepo.sydia.dev%2Fmain"
        );
        assert_eq!(query_encode("Sydia Official"), "Sydia%20Official");
        assert_eq!(query_encode("a&b=c+d"), "a%26b%3Dc%2Bd");
        assert_eq!(query_encode("main,testing.-_~"), "main%2Ctesting.-_~");
    }

    #[test]
    fn source_deep_link_encodes_every_parameter() {
        let repo = RepoConfig {
            name: "main".into(),
            origin: "Sydia".into(),
            label: "Sydia Official".into(),
            description: "d".into(),
            suites: vec!["stable".into()],
            components: vec!["main".into(), "testing".into()],
            architectures: vec!["iphoneos-arm64".into()],
        };
        let href = sydia_source_href("https://repo.sydia.dev/main", &repo);
        assert_eq!(
            href,
            "sydia://source?url=https%3A%2F%2Frepo.sydia.dev%2Fmain&suite=stable&components=main%2Ctesting&label=Sydia%20Official"
        );
        // No raw spaces, quotes or angle brackets can reach the attribute.
        assert!(!href.contains(' ') && !href.contains('"') && !href.contains('<'));
    }

    #[test]
    fn maintainer_display_hides_email_addresses() {
        assert_eq!(
            display_maintainer("stev3fvcks <hello@sydia.dev>").as_deref(),
            Some("stev3fvcks")
        );
        assert_eq!(
            display_maintainer("Sydia Tests <tests@example.invalid>").as_deref(),
            Some("Sydia Tests")
        );
        assert_eq!(display_maintainer("<only@example.invalid>"), None);
        assert_eq!(display_maintainer("only@example.invalid"), None);
        assert_eq!(display_maintainer("   "), None);
        // No e-mail-like <> part: returned untouched (escaped later).
        assert_eq!(
            display_maintainer(r#""><img src=x onerror=alert(1)>"#).as_deref(),
            Some(r#""><img src=x onerror=alert(1)>"#)
        );
        assert_eq!(
            display_maintainer("Plain Name").as_deref(),
            Some("Plain Name")
        );
    }

    #[test]
    fn long_description_restores_blank_paragraphs() {
        let meta = PackageMeta {
            name: "demo".into(),
            version: "1.0".into(),
            architecture: "iphoneos-arm64".into(),
            component: "main".into(),
            filename: "pool/main/d/demo/demo_1.0_iphoneos-arm64.deb".into(),
            size: 1,
            md5: String::new(),
            sha1: String::new(),
            sha256: String::new(),
            sha512: String::new(),
            installed_size: None,
            section: None,
            description_synopsis: "Short".into(),
            maintainer: None,
            depends: String::new(),
            fields: vec![deb822::ControlField::new(
                "Description",
                "Short\nFirst paragraph.\n.\nSecond paragraph.",
            )],
        };
        assert_eq!(
            package_long_description(&meta).as_deref(),
            Some("First paragraph.\n\nSecond paragraph.")
        );
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!(format_size(980), "980 bytes");
        assert_eq!(format_size(1024), "1 KB");
        assert_eq!(format_size(625_000), "611 KB");
        assert_eq!(format_size(2_400_000), "2.3 MB");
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
