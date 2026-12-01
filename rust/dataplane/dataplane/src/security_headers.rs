//! The response headers that harden what a browser does with this binary's
//! answers.
//!
//! Every response carries `X-Content-Type-Options: nosniff`, so a body is
//! never executed as a script or stylesheet its `Content-Type` does not
//! name; with `session_cookie_secure` on (the deployment is served over TLS)
//! it also carries `Strict-Transport-Security`.
//!
//! The two HTML surfaces — the admin SPA shell and the documentation site —
//! additionally get a Content-Security-Policy, `X-Frame-Options: DENY` and a
//! same-origin `Referrer-Policy`. They share the host, so the policies are
//! what separate them: the policy allows scripts from this origin and
//! exactly the inline scripts of the page being served, by hash, computed
//! from the bytes sent. A rebuild of the SPA or the docs therefore needs no
//! change here, and an inline script that is not in the file is refused.
//!
//! The docs page cannot reach the network at all (`connect-src 'none'`): the
//! VitePress build renders statically and loads its search index as scripts,
//! so a script injected into a docs page — the surface that still allows
//! inline *styles*, which is why it needs the tighter policy — cannot call
//! the admin API with the session cookie, exfiltrate `sessionStorage`, or
//! phone anywhere else. The SPA keeps `connect-src 'self'`, which it needs
//! for the API. Framing is refused on both, so the console cannot be
//! clickjacked.
//!
//! This is a response-header layer, not an access decision: auth stays in
//! the handlers.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header::{
    HeaderName, HeaderValue, CONTENT_SECURITY_POLICY, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::proxy::AppState;

/// One year, without `includeSubDomains`: other hosts under the same domain
/// are not this binary's to commit to HTTPS.
const HSTS: &str = "max-age=31536000";

/// The headers every response gets. Layered over the whole router.
pub async fn baseline(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if state.current_config().session_cookie_secure {
        headers.insert(STRICT_TRANSPORT_SECURITY, HeaderValue::from_static(HSTS));
    }
    resp
}

/// Which HTML surface a page belongs to.
#[derive(Clone, Copy)]
pub enum Document {
    /// The admin SPA: no inline styles in its markup (React sets styles
    /// through the CSSOM, which a policy does not govern), downloads are
    /// `blob:` URLs.
    Spa,
    /// The VitePress site: its markup carries `style` attributes.
    Docs,
}

/// The document headers for one HTML page, its inline scripts allowed by
/// hash.
pub fn document(html: &[u8], kind: Document) -> [(HeaderName, HeaderValue); 3] {
    let scripts: String = inline_script_hashes(html)
        .iter()
        .map(|hash| format!(" 'sha256-{hash}'"))
        .collect();
    let (style, img, connect) = match kind {
        Document::Spa => ("'self'", "'self' data: blob:", "'self'"),
        // The docs are a static site: every page inlines its route map
        // (`window.__VP_HASH_MAP__`), loads pages and the local-search index
        // as `<script src>`/dynamic imports, and never issues a same-origin
        // request. So its policy can refuse the network entirely — a script
        // that got into a page (the docs sidebar renders markdown from the
        // build, and `style-src` still allows inline attributes) then cannot
        // call `/admin/api` with the session cookie nor exfiltrate the
        // Playground key held in `sessionStorage`.
        Document::Docs => ("'self' 'unsafe-inline'", "'self' data:", "'none'"),
    };
    let csp = format!(
        "default-src 'self'; script-src 'self'{scripts}; style-src {style}; \
         img-src {img}; font-src 'self' data:; connect-src {connect}; object-src 'none'; \
         base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    );
    [
        (
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_str(&csp).expect("a policy of ASCII tokens and base64"),
        ),
        (X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
        (REFERRER_POLICY, HeaderValue::from_static("same-origin")),
    ]
}

/// The base64 SHA-256 of every inline `<script>` body in `html`, in order
/// and deduplicated: what a `'sha256-…'` source must match (the exact bytes
/// between the tags). A `<script src=…>` is covered by `'self'` instead.
fn inline_script_hashes(html: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(html);
    let lower = text.to_ascii_lowercase();
    let mut hashes = Vec::new();
    let mut at = 0;
    while let Some(open) = lower[at..].find("<script") {
        let open = at + open;
        let Some(tag_end) = lower[open..].find('>') else {
            break;
        };
        let tag_end = open + tag_end;
        let attrs = &lower[open + "<script".len()..tag_end];
        let body_start = tag_end + 1;
        let Some(close) = lower[body_start..].find("</script") else {
            break;
        };
        let body_end = body_start + close;
        let has_src = attrs
            .split(|c: char| c.is_ascii_whitespace())
            .any(|attr| attr.starts_with("src=") || attr == "src");
        if !has_src {
            let digest = Sha256::digest(text[body_start..body_end].as_bytes());
            let hash = base64::engine::general_purpose::STANDARD.encode(digest);
            if !hashes.contains(&hash) {
                hashes.push(hash);
            }
        }
        at = body_end;
    }
    hashes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(body: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body.as_bytes()))
    }

    #[test]
    fn inline_scripts_are_hashed_and_external_ones_are_not() {
        let html = "<html><head><script>var a = 1;</script>\
                    <script type=\"module\" crossorigin src=\"/admin/app/assets/x.js\"></script>\
                    <SCRIPT id=\"two\">\n  b();\n</SCRIPT>\
                    <script>var a = 1;</script></head></html>";
        assert_eq!(
            inline_script_hashes(html.as_bytes()),
            vec![sha("var a = 1;"), sha("\n  b();\n")]
        );
        // An attribute that merely contains "src" is not a source.
        assert_eq!(
            inline_script_hashes(b"<script data-srcmap=\"x\">c()</script>"),
            vec![sha("c()")]
        );
        assert!(inline_script_hashes(b"<p>no scripts</p>").is_empty());
        // An unterminated tag hashes nothing rather than guessing.
        assert!(inline_script_hashes(b"<script>never closed").is_empty());
    }

    #[test]
    fn the_spa_policy_is_strict_and_the_docs_allow_inline_styles_but_no_network() {
        let html = b"<script>boot()</script>";
        let [(_, spa), (_, frame), (_, referrer)] = document(html, Document::Spa);
        let spa = spa.to_str().unwrap();
        assert!(spa.contains(&format!("script-src 'self' 'sha256-{}';", sha("boot()"))));
        assert!(spa.contains("style-src 'self';"));
        assert!(spa.contains("connect-src 'self';"));
        assert!(spa.contains("frame-ancestors 'none'"));
        assert!(spa.contains("object-src 'none'"));
        assert!(!spa.contains("unsafe-inline") && !spa.contains("unsafe-eval"));
        assert_eq!(frame, "DENY");
        assert_eq!(referrer, "same-origin");
        let [(_, docs), _, _] = document(html, Document::Docs);
        let docs = docs.to_str().unwrap();
        // The markdown build sets `style` attributes, so inline styles stay;
        // scripts stay hash-pinned; the network is refused entirely, so a
        // docs-side injection cannot reach the admin API or exfiltrate the
        // Playground key from the shared origin's `sessionStorage`.
        assert!(docs.contains("style-src 'self' 'unsafe-inline';"));
        assert!(docs.contains(&format!("script-src 'self' 'sha256-{}';", sha("boot()"))));
        assert!(docs.contains("connect-src 'none';"));
        assert!(!docs.contains("unsafe-eval"));
        assert_ne!(
            docs, spa,
            "the two surfaces must not share one policy: the docs allow inline styles"
        );
    }
}
