//! Integration tests for the optional repository website (`/`, `/packages/{name}`
//! and `/assets/website.css`).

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

/// Markup that must never appear raw in a rendered page.
fn assert_no_live_markup(html: &str) {
    let lower = html.to_ascii_lowercase();
    // (Escaped text may contain inert words such as "onerror="; the dangerous
    // part is the raw tag, which the "no live tag" checks cover.)
    for forbidden in [
        "<script",
        "<form",
        "style=",
        "href=\"http",
        "src=\"http",
        "href=\"javascript",
        "src=\"javascript",
    ] {
        assert!(!lower.contains(forbidden), "forbidden markup: {forbidden}");
    }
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

    for uri in [
        "/assets/website.css",
        "/website.css",
        "/index.html",
        "/packages/demo",
    ] {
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

    // Browser: home page HTML.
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
    assert!(html.contains("deb [trusted=yes] https://repo.example.test/main/ stable main"));
    // One card per package, linking to its dedicated page and version history.
    assert!(html.contains("demo"));
    assert!(html.contains("v1.0-1"));
    assert!(html.contains(r#"href="/packages/demo""#));
    assert!(html.contains("Details &amp; versions"));
    assert!(html.contains(r#"href="sydia://queue?install=demo""#));
    assert!(html.contains("Install with Sydia"));
    assert!(html.contains(
        r#"href="sydia://source?url=https%3A%2F%2Frepo.example.test%2Fmain&amp;suite=stable&amp;components=main&amp;label=Sydia""#
    ));
    assert!(html.contains("Add to Sydia"));
    // Technical metadata and Sydia package links live on the package page.
    assert!(!html.contains("<dt>"));
    assert!(!html.contains("sydia://package"));
    assert!(!html.contains("demo_1.0-1_iphoneos-arm64.deb"));
    assert_no_live_markup(&html);
    // Maintainer e-mail addresses are never rendered.
    assert!(!html.contains("tests@example.invalid"));
    // Unsigned repositories do not advertise a keyring.
    assert!(!html.contains("sydia-archive-keyring.gpg"));
    let keyring = get_accept(&app, "/main/sydia-archive-keyring.gpg", None).await;
    assert_eq!(keyring.status, 404);
    assert_eq!(keyring.content_type(), "application/json");

    // Browser: dedicated package page with version history.
    let page = get_accept(&app, "/packages/demo", Some(BROWSER_ACCEPT)).await;
    assert_eq!(page.status, 200);
    assert_website_security_headers(&page);
    let phtml = page.text();
    assert!(phtml.starts_with("<!doctype html>"));
    assert!(phtml.contains("<title>demo · Sydia Repository · repository</title>"));
    assert!(phtml.contains("Version history"));
    assert!(phtml.contains("1 version"));
    assert!(phtml.contains("v1.0-1"));
    assert!(phtml.contains("badge-latest"));
    assert!(phtml.contains(">Latest<"));
    assert!(phtml.contains(r#"href="/main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb""#));
    assert!(phtml.contains(r#"href="sydia://queue?install=demo""#));
    assert!(phtml.contains(r#"href="sydia://package?name=demo""#));
    assert!(phtml.contains("Install with Sydia"));
    assert!(phtml.contains("View in Sydia"));
    assert!(phtml.contains("Download .deb"));
    assert!(phtml.contains("<dt>Maintainer</dt><dd>Sydia Tests</dd>"));
    assert!(phtml.contains("Architecture"));
    assert!(!phtml.contains("tests@example.invalid"));
    assert!(phtml.contains(r#"href="/#repo-main""#));
    assert_no_live_markup(&phtml);

    // Non-HTML clients get a JSON summary of the same package.
    for accept in [None, Some("application/json")] {
        let json_res = get_accept(&app, "/packages/demo", accept).await;
        assert_eq!(json_res.status, 200, "accept={accept:?}");
        assert_eq!(json_res.content_type(), "application/json");
        assert_eq!(json_res.headers.get("cache-control").unwrap(), "no-store");
        let body = json_res.json();
        assert_eq!(body["name"], "demo");
        assert_eq!(body["repository"], "main");
        assert_eq!(body["latest"], "1.0-1");
        assert_eq!(body["versions"][0]["version"], "1.0-1");
        assert_eq!(body["versions"][0]["architecture"], "iphoneos-arm64");
        assert_eq!(
            body["versions"][0]["filename"],
            "pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb"
        );
        assert_eq!(body["versions"].as_array().unwrap().len(), 1);
        let text = json_res.text().to_ascii_lowercase();
        assert!(!text.contains("<html") && !text.contains("<!doctype"));
    }

    // Unknown, invalid and traversal-shaped package names are JSON 404s.
    for uri in [
        "/packages/nope",
        "/packages/Bad_Name",
        "/packages/demo%2f..%2fdemo",
        "/packages/..%2f..%2fetc%2fpasswd",
    ] {
        let res = get_accept(&app, uri, Some(BROWSER_ACCEPT)).await;
        assert!(
            matches!(res.status.as_u16(), 400 | 404),
            "{uri} returned {}",
            res.status
        );
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert_hardened(&res);
    }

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
async fn package_page_groups_versions_and_shows_history() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path(), 16 * 1024 * 1024);
    cfg.website = enabled_website();
    let app = test_app_with(cfg, TEST_TOKEN);

    // Two versions of the same package: the home page lists it once (latest),
    // the package page lists the full history, newest first.
    for version in ["1.0.0", "1.0.1"] {
        let deb = make_deb("demo", version, "iphoneos-arm64");
        let res = send_read(&app, upload_request("/api/v1/repos/main/packages", &deb)).await;
        assert_eq!(res.status, 201);
    }
    // A different package stays on its own card.
    let other = make_deb("other", "2.0", "iphoneos-arm64");
    assert_eq!(
        send_read(&app, upload_request("/api/v1/repos/main/packages", &other))
            .await
            .status,
        201
    );

    let home = get_accept(&app, "/", Some(BROWSER_ACCEPT)).await;
    assert_eq!(home.status, 200);
    let html = home.text();
    assert_eq!(
        html.matches(r#"<li class="package">"#).count(),
        2,
        "one card per package, not per version"
    );
    assert_eq!(
        html.matches(r#"href="/packages/demo""#).count(),
        2,
        "title link + button"
    );
    assert!(html.contains("v1.0.1"));
    assert!(html.contains("2 versions"));
    assert!(
        !html.contains("v1.0.0"),
        "home shows only the latest version"
    );
    assert!(html.contains("v2.0"));
    assert!(!html.contains("demo_1.0.0_iphoneos-arm64.deb"));

    let page = get_accept(&app, "/packages/demo", Some(BROWSER_ACCEPT)).await;
    assert_eq!(page.status, 200);
    assert_website_security_headers(&page);
    let phtml = page.text();
    assert!(phtml.contains("Version history"));
    assert!(phtml.contains("2 versions"));
    let newer = phtml.find("v1.0.1").expect("newer version");
    let older = phtml.find("v1.0.0").expect("older version");
    assert!(newer < older, "version history must be newest first");
    assert_eq!(phtml.matches("badge-latest").count(), 1, "one Latest badge");
    assert!(phtml.contains(r#"href="/main/pool/main/d/demo/demo_1.0.1_iphoneos-arm64.deb""#));
    assert!(phtml.contains(r#"href="/main/pool/main/d/demo/demo_1.0.0_iphoneos-arm64.deb""#));
    assert!(phtml.contains(r#"href="sydia://queue?install=demo""#));
    assert!(phtml.contains(r#"href="sydia://package?name=demo""#));

    let json = get_accept(&app, "/packages/demo", Some("application/json")).await;
    assert_eq!(json.status, 200);
    let body = json.json();
    assert_eq!(body["latest"], "1.0.1");
    let versions: Vec<&str> = body["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_str().unwrap())
        .collect();
    assert_eq!(versions, ["1.0.1", "1.0.0"]);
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

    // Home page: config title/description, package title, synopsis and section.
    let res = get_accept(&app, "/", Some(BROWSER_ACCEPT)).await;
    assert_eq!(res.status, 200);
    assert_website_security_headers(&res);
    let html = res.text();
    for escaped in [
        "Repo &lt;b&gt;Site&lt;/b&gt; &amp; &quot;Friends&quot;",
        "Desc &lt;script&gt;alert(2)&lt;/script&gt;",
        "&lt;b&gt;Evil&lt;/b&gt; &amp; Co",
        "&lt;i&gt;Tweaks&lt;/i&gt;",
        "Synopsis &lt;/p&gt;&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;",
    ] {
        assert!(
            html.contains(escaped),
            "missing escaped output on home: {escaped}"
        );
    }
    for forbidden in [
        "<script", "<img", "<iframe", "<svg", "<b>", "<i>", "<b>evil", "<b>site",
    ] {
        assert!(
            !html.to_ascii_lowercase().contains(forbidden),
            "raw markup leaked on home: {forbidden}"
        );
    }
    assert_no_live_markup(&html);

    // Package page: maintainer, dependency and long description escape too.
    let page = get_accept(&app, "/packages/com.example.hostile", Some(BROWSER_ACCEPT)).await;
    assert_eq!(page.status, 200);
    assert_website_security_headers(&page);
    let phtml = page.text();
    for escaped in [
        "Repo &lt;b&gt;Site&lt;/b&gt; &amp; &quot;Friends&quot;",
        "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;",
        "&lt;svg onload=alert(1)&gt;",
        "Long &lt;iframe src=&quot;javascript:alert(1)&quot;&gt; line &amp; more",
        "Synopsis &lt;/p&gt;&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;",
    ] {
        assert!(
            phtml.contains(escaped),
            "missing escaped output on package page: {escaped}"
        );
    }
    for forbidden in [
        "<script", "<img", "<iframe", "<svg", "<b>", "<i>", "<b>evil", "<b>site",
    ] {
        assert!(
            !phtml.to_ascii_lowercase().contains(forbidden),
            "raw markup leaked on package page: {forbidden}"
        );
    }
    assert_no_live_markup(&phtml);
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
    let missing = get_accept(&app, "/packages/demo", Some(BROWSER_ACCEPT)).await;
    assert_eq!(missing.status, 404);
    assert_eq!(missing.content_type(), "application/json");
    assert_hardened(&missing);
}

#[tokio::test]
async fn root_repo_serves_apt_content_at_host_root() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path(), 16 * 1024 * 1024);
    cfg.root_repo = Some("main".into());
    cfg.website = enabled_website();
    let app = test_app_with(cfg, TEST_TOKEN);
    let deb = make_deb("demo", "1.0-1", "iphoneos-arm64");
    assert_eq!(
        send_read(&app, upload_request("/api/v1/repos/main/packages", &deb))
            .await
            .status,
        201
    );

    // Root-level APT paths mirror /main/... exactly.
    let release_root = get_accept(&app, "/dists/stable/Release", None).await;
    assert_eq!(release_root.status, 200);
    assert_eq!(release_root.content_type(), "text/plain; charset=utf-8");
    assert_hardened(&release_root);
    let release_named = get_accept(&app, "/main/dists/stable/Release", None).await;
    assert_eq!(
        release_root.body, release_named.body,
        "root and /main/ must match"
    );

    let packages = get_accept(
        &app,
        "/dists/stable/main/binary-iphoneos-arm64/Packages",
        None,
    )
    .await;
    assert_eq!(packages.status, 200);
    assert!(packages.text().contains("Package: demo"));
    assert_eq!(
        packages.body,
        get_accept(
            &app,
            "/main/dists/stable/main/binary-iphoneos-arm64/Packages",
            None
        )
        .await
        .body
    );

    let download = get_accept(
        &app,
        "/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb",
        None,
    )
    .await;
    assert_eq!(download.status, 200);
    assert_eq!(
        download.content_type(),
        "application/vnd.debian.binary-package"
    );
    assert_eq!(download.body, deb);

    // Unsigned repository: no root keyring and no root InRelease.
    for uri in ["/sydia-archive-keyring.gpg", "/dists/stable/InRelease"] {
        let res = get_accept(&app, uri, None).await;
        assert_eq!(res.status, 404, "{uri}");
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert_hardened(&res);
    }

    // Root-level traversal and directory probes stay rejected.
    for uri in [
        "/pool/",
        "/dists/stable/",
        "/pool/../.sydia/metadata/x.json",
        "/dists/../sydia-archive-keyring.gpg",
        "/dists/%2e%2e/%2e%2e/etc/passwd",
        "/pool/main/d/demo/..%2f..%2f..%2fetc/passwd",
    ] {
        let res = get_accept(&app, uri, None).await;
        assert!(
            matches!(res.status.as_u16(), 400 | 404),
            "{uri} returned {}",
            res.status
        );
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert_hardened(&res);
    }

    // Website now advertises the host root: no /main/ in source lines, deep
    // links or (unsigned) APT instructions.
    let page = get_accept(&app, "/", Some(BROWSER_ACCEPT)).await;
    assert_eq!(page.status, 200);
    let html = page.text();
    assert!(html.contains("deb [trusted=yes] https://repo.example.test/ stable main"));
    assert!(!html.contains("https://repo.example.test/main"));
    assert!(html.contains(
        r#"href="sydia://source?url=https%3A%2F%2Frepo.example.test&amp;suite=stable&amp;components=main&amp;label=Sydia""#
    ));
    assert!(html.contains(r#"href="/packages/demo""#));
    assert!(html.contains(r#"href="/dists/stable/Release""#));
    assert!(!html.contains(r#"href="/main/"#));

    // The package page links to root pool files too.
    let pkg_page = get_accept(&app, "/packages/demo", Some(BROWSER_ACCEPT)).await;
    assert_eq!(pkg_page.status, 200);
    let phtml = pkg_page.text();
    assert!(phtml.contains(r#"href="/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb""#));
    assert!(!phtml.contains("/main/pool/"));
    assert!(!phtml.contains("https://repo.example.test/main"));
}

#[tokio::test]
async fn root_level_paths_are_404_without_root_repo() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());
    let deb = make_deb("demo", "1.0-1", "iphoneos-arm64");
    assert_eq!(
        send_read(&app, upload_request("/api/v1/repos/main/packages", &deb))
            .await
            .status,
        201
    );
    for uri in [
        "/dists/stable/Release",
        "/dists/stable/main/binary-iphoneos-arm64/Packages",
        "/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb",
        "/sydia-archive-keyring.gpg",
    ] {
        let res = get_accept(&app, uri, None).await;
        assert_eq!(res.status, 404, "{uri} must be 404 without root_repo");
        assert_eq!(res.content_type(), "application/json", "{uri}");
        assert_eq!(res.error_code(), "not_found", "{uri}");
        assert_hardened(&res);
    }
    // Named paths keep working.
    let named = get_accept(&app, "/main/dists/stable/Release", None).await;
    assert_eq!(named.status, 200);
}

#[test]
fn html_escape_is_stable_for_edge_cases() {
    use sydia_server::website::html_escape;
    assert_eq!(html_escape(""), "");
    assert_eq!(html_escape("&amp;"), "&amp;amp;");
    assert_eq!(html_escape("<>&\"'"), "&lt;&gt;&amp;&quot;&#39;");
    assert_eq!(html_escape("multi\nline\tvalue"), "multi\nline\tvalue");
}
