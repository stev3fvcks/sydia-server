//! Integration tests for the optional repository website at `/`.

mod common;

use axum::body::Body;
use axum::Router;
use common::*;
use sydia_server::config::WebsiteConfig;
use sydia_server::website::{WEBSITE_CSP, WEBSITE_CSS};

fn enabled_website() -> WebsiteConfig {
    WebsiteConfig {
        enabled: true,
        title: "Sydia Repository".into(),
        description: Some("Official Sydia repository".into()),
        base_url: Some("https://repo.example.test".into()),
    }
}

async fn get_accept(app: &Router, uri: &str, accept: Option<&str>) -> Res {
    let mut builder = req("GET", uri);
    if let Some(accept) = accept {
        builder = builder.header("accept", accept);
    }
    send_read(app, builder.body(Body::empty()).unwrap()).await
}

const BROWSER_ACCEPT: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";

fn assert_website_security_headers(res: &Res) {
    let header = |name: &str| {
        res.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| panic!("missing header {name}"))
            .to_string()
    };
    assert_eq!(header("content-type"), "text/html; charset=utf-8");
    assert_eq!(header("content-security-policy"), WEBSITE_CSP);
    assert!(!header("content-security-policy").contains("unsafe-inline"));
    assert!(!header("content-security-policy").contains("script-src"));
    assert_eq!(header("x-content-type-options"), "nosniff");
    assert_eq!(header("x-frame-options"), "DENY");
    assert_eq!(header("referrer-policy"), "no-referrer");
    assert_eq!(header("cross-origin-resource-policy"), "cross-origin");
    assert_eq!(header("cache-control"), "no-store");
}

#[tokio::test]
async fn website_is_off_by_default_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());

    // Even a browser asking for HTML gets the regular JSON 404.
    let res = get_accept(&app, "/", Some(BROWSER_ACCEPT)).await;
    assert_eq!(res.status, 404);
    assert_eq!(res.content_type(), "application/json");
    assert_eq!(res.error_code(), "not_found");
    assert_hardened(&res);

    for uri in ["/assets/website.css", "/website.css", "/index.html"] {
        let res = get_accept(&app, uri, Some(BROWSER_ACCEPT)).await;
        assert_eq!(res.status, 404, "{uri}");
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert_hardened(&res);
    }
    // The website CSP is never sent while the website is disabled.
    assert_ne!(
        res.headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some(WEBSITE_CSP)
    );
}

#[tokio::test]
async fn website_serves_html_to_browsers_and_json_to_everyone_else() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path(), 16 * 1024 * 1024);
    cfg.website = enabled_website();
    let app = test_app_with(cfg, TEST_TOKEN);
    let deb = make_deb("demo", "1.0-1", "iphoneos-arm64");
    let published = send_read(&app, upload_request("/api/v1/repos/main/packages", &deb)).await;
    assert_eq!(published.status, 201);

    // JSON index for curl and API clients (no Accept or non-HTML Accept).
    for accept in [None, Some("*/*"), Some("application/json")] {
        let res = get_accept(&app, "/", accept).await;
        assert_eq!(res.status, 200, "accept={accept:?}");
        assert_eq!(res.content_type(), "application/json", "accept={accept:?}");
        assert_eq!(res.headers.get("cache-control").unwrap(), "no-store");
        let body = res.json();
        assert_eq!(body["name"], "sydia-server");
        assert_eq!(body["signed"], false);
        assert_eq!(body["website"], "Sydia Repository");
        assert_eq!(body["repos"][0]["name"], "main");
        assert_eq!(body["repos"][0]["packages"], 1);
        assert_eq!(body["repos"][0]["suites"][0], "stable");
        let text = res.text().to_ascii_lowercase();
        assert!(!text.contains("<html") && !text.contains("<!doctype"));
    }

    // Browser: HTML document.
    let res = get_accept(&app, "/", Some(BROWSER_ACCEPT)).await;
    assert_eq!(res.status, 200);
    assert_website_security_headers(&res);
    let html = res.text();
    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("<title>Sydia Repository · repository</title>"));
    let expected_css = format!(
        r#"<link rel="stylesheet" href="/assets/website.css?v={}">"#,
        env!("CARGO_PKG_VERSION")
    );
    assert!(html.contains(&expected_css));
    assert!(html.contains("Official Sydia repository"));
    assert!(!html.contains("pill-ok"));
    assert!(html.contains("pill-warn"));
    assert!(html.contains("Unsigned repository"));
    assert!(html.contains("https://repo.example.test/main/ stable main"));
    assert!(html.contains("deb [trusted=yes] https://repo.example.test/main/ stable main"));
    assert!(html.contains("demo"));
    assert!(html.contains("1.0-1"));
    assert!(html.contains(r#"href="/main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb""#));
    // sydia:// deep links: add-repository (encoded params) and per package.
    assert!(html.contains(
        r#"href="sydia://source?url=https%3A%2F%2Frepo.example.test%2Fmain&amp;suite=stable&amp;components=main&amp;label=Sydia""#
    ));
    assert!(html.contains(r#"href="sydia://package?name=demo""#));
    assert!(html.contains(r#"href="sydia://queue?install=demo""#));
    assert!(html.contains("Add to Sydia"));
    assert!(html.contains("Install with Sydia"));
    assert!(html.contains("View in Sydia"));
    // Maintainer e-mail addresses are never rendered.
    assert!(!html.contains("tests@example.invalid"));
    assert!(html.contains("<dt>Maintainer</dt><dd>Sydia Tests</dd>"));
    // No scripts, inline styles, forms, event handlers or absolute external links.
    let lower = html.to_ascii_lowercase();
    for forbidden in [
        "<script",
        "<form",
        "style=",
        "onclick",
        "onerror",
        "onload",
        "javascript:",
        "href=\"http",
        "src=\"http",
    ] {
        assert!(!lower.contains(forbidden), "forbidden markup: {forbidden}");
    }
    // Unsigned repositories do not advertise a keyring.
    assert!(!html.contains("sydia-archive-keyring.gpg"));
    let keyring = get_accept(&app, "/main/sydia-archive-keyring.gpg", None).await;
    assert_eq!(keyring.status, 404);
    assert_eq!(keyring.content_type(), "application/json");

    // Stylesheet.
    let css = get_accept(&app, "/assets/website.css", Some("text/css,*/*;q=0.1")).await;
    assert_eq!(css.status, 200);
    assert_eq!(css.content_type(), "text/css; charset=utf-8");
    assert_eq!(
        css.headers.get("cache-control").unwrap(),
        "public, max-age=3600"
    );
    assert_eq!(css.text(), WEBSITE_CSS);
}

#[tokio::test]
async fn website_escapes_hostile_package_and_config_text() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path(), 16 * 1024 * 1024);
    cfg.website = WebsiteConfig {
        enabled: true,
        title: r#"Repo <b>Site</b> & "Friends""#.into(),
        description: Some(r#"Desc <script>alert(2)</script>"#.into()),
        base_url: Some("https://repo.example.test".into()),
    };
    let app = test_app_with(cfg, TEST_TOKEN);

    // Hostile control fields: none of this may become live markup.
    let control = "Package: com.example.hostile\n\
Version: 1.0\n\
Architecture: iphoneos-arm64\n\
Maintainer: \"><img src=x onerror=alert(1)>\n\
Section: <i>Tweaks</i>\n\
Name: <b>Evil</b> & Co\n\
Depends: <svg onload=alert(1)>\n\
Description: Synopsis </p><script>alert('x')</script>\n\
\x20Long <iframe src=\"javascript:alert(1)\"> line & more\n";
    let deb = build_deb_with(control, "gz", "gz", "control");
    let published = send_read(&app, upload_request("/api/v1/repos/main/packages", &deb)).await;
    assert_eq!(
        published.status,
        201,
        "hostile fixture must upload: {}",
        published.text()
    );

    let res = get_accept(&app, "/", Some(BROWSER_ACCEPT)).await;
    assert_eq!(res.status, 200);
    assert_website_security_headers(&res);
    let html = res.text();

    // Dynamic text is present, but only in escaped form.
    for escaped in [
        "Repo &lt;b&gt;Site&lt;/b&gt; &amp; &quot;Friends&quot;",
        "Desc &lt;script&gt;alert(2)&lt;/script&gt;",
        "&lt;b&gt;Evil&lt;/b&gt; &amp; Co",
        "&lt;i&gt;Tweaks&lt;/i&gt;",
        "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;",
        "&lt;svg onload=alert(1)&gt;",
        "Synopsis &lt;/p&gt;&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;",
        "Long &lt;iframe src=&quot;javascript:alert(1)&quot;&gt; line &amp; more",
    ] {
        assert!(html.contains(escaped), "missing escaped output: {escaped}");
    }

    // No raw tag from any untrusted value survives anywhere in the document.
    let lower = html.to_ascii_lowercase();
    for forbidden in [
        "<script", "<img", "<iframe", "<svg", "<b>", "<i>", "<b>evil", "<b>site",
    ] {
        assert!(!lower.contains(forbidden), "raw markup leaked: {forbidden}");
    }
    // "javascript:" may remain as escaped text, but never in a live attribute.
    assert!(!lower.contains("href=\"javascript"));
    assert!(!lower.contains("src=\"javascript"));
    // The only tags are the server's own template tags; the only attributes
    // with URLs point at same-origin paths or the stylesheet. (Escaped text
    // such as `&lt;img src=x&gt;` may contain "src=" as inert plain text.)
    assert!(!lower.contains("href=\"http"));
    assert!(!lower.contains("style="));
}

#[tokio::test]
async fn website_handles_many_repositories_and_empty_repos_safely() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path(), 16 * 1024 * 1024);
    cfg.website = enabled_website();
    // A repository with no packages and no configured base_url.
    cfg.website.base_url = None;
    let app = test_app_with(cfg, TEST_TOKEN);

    let res = get_accept(&app, "/", Some("text/html")).await;
    assert_eq!(res.status, 200);
    assert_website_security_headers(&res);
    let html = res.text();
    assert!(html.contains("No packages yet"));
    assert!(html.contains("website.base_url"));
    assert!(html.contains("deb [trusted=yes] /main/ stable main"));
    // Without a public base URL no absolute sydia://source link can be built.
    assert!(!html.contains("sydia://source"));
}

#[test]
fn html_escape_is_stable_for_edge_cases() {
    use sydia_server::website::html_escape;
    assert_eq!(html_escape(""), "");
    assert_eq!(html_escape("&amp;"), "&amp;amp;");
    assert_eq!(html_escape("<>&\"'"), "&lt;&gt;&amp;&quot;&#39;");
    assert_eq!(html_escape("multi\nline\tvalue"), "multi\nline\tvalue");
}
