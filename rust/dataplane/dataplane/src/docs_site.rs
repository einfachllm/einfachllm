//! The documentation site: the VitePress build under `/docs`.
//!
//! The build is `site/.vitepress/dist` in a checkout after `npm run build`
//! with `SITE_BASE=/docs/`, and `/app/static/docs` in the image. The first
//! directory holding an `index.html` wins, so `EINFACHLLM_DOCS_DIR` overrides
//! both. VitePress runs with `cleanUrls`, so the build emits `page.html` for
//! `page.md` while the rendered links point at `/docs/page`; a request is
//! resolved as the file itself, then with `.html`, then as a directory index.
//!
//! The request path comes from the URL, so its components are checked, not
//! trusted: only plain names survive. This is the second place in the binary
//! where a request string reaches the filesystem (the SPA is the first).

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path as UrlPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::proxy::AppState;

/// Where the build lands: `EINFACHLLM_DOCS_DIR` when set, else `static/docs`
/// beside the executable in a release archive, `site/.vitepress/dist` in a
/// checkout, else `/app/static/docs` in the image.
pub(crate) fn docs_dir() -> Option<PathBuf> {
    let configured = std::env::var("EINFACHLLM_DOCS_DIR")
        .ok()
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from);
    let executable = std::env::current_exe().ok();
    find_docs_dir(configured, executable.as_deref())
}

fn find_docs_dir(configured: Option<PathBuf>, executable: Option<&Path>) -> Option<PathBuf> {
    let packaged = executable
        .and_then(Path::parent)
        .map(|dir| dir.join("static/docs"));
    let mut candidates = configured.into_iter().chain(packaged).chain([
        PathBuf::from("site/.vitepress/dist"),
        PathBuf::from("/app/static/docs"),
    ]);
    candidates.find(|path| path.join("index.html").is_file())
}

/// Append a suffix to the last component; `PathBuf::with_extension` would
/// replace an existing one, and `access.md` must not become `access.html`.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut raw: OsString = path.as_os_str().to_owned();
    raw.push(suffix);
    PathBuf::from(raw)
}

/// Whether `candidate` canonically resolves to a file inside the canonical
/// `base`, so a symlink within the docs tree cannot escape it.
fn contained_file(base: &Path, candidate: &Path) -> bool {
    std::fs::canonicalize(candidate)
        .is_ok_and(|target| target.starts_with(base) && target.is_file())
}

/// The file a request maps to: itself, itself with `.html`, or its directory
/// index. An empty relative path is `/docs` itself and resolves only to the
/// root index (never to a sibling `<docs_dir>.html` in the parent directory).
fn resolve(dir: &Path, relative: &Path) -> Option<PathBuf> {
    let base = std::fs::canonicalize(dir).ok()?;
    if relative.as_os_str().is_empty() {
        let index = dir.join("index.html");
        return contained_file(&base, &index).then_some(index);
    }
    let root = dir.join(relative);
    [
        root.clone(),
        with_suffix(&root, ".html"),
        root.join("index.html"),
    ]
    .into_iter()
    .find(|candidate| candidate.starts_with(dir) && contained_file(&base, candidate))
}

/// The wildcard path as a relative path, or `None` when it could leave the
/// docs directory. `..`, `.`, an absolute path and a backslash are refused
/// outright; the build never emits one.
fn requested_path(raw: &str) -> Option<PathBuf> {
    if raw.contains('\\') {
        return None;
    }
    let mut out = PathBuf::new();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    Some(out)
}

/// Read the resolved file, off the runtime. Resolving the directory inside
/// the same hop keeps the lookup live: a site build that lands while the
/// server is up is picked up without a restart.
async fn read(relative: PathBuf) -> Option<(Vec<u8>, String)> {
    tokio::task::spawn_blocking(move || {
        let dir = docs_dir()?;
        let file = resolve(&dir, &relative)?;
        let name = file.file_name()?.to_string_lossy().into_owned();
        let bytes = std::fs::read(&file).ok()?;
        Some((bytes, name))
    })
    .await
    .ok()
    .flatten()
}

async fn serve(relative: PathBuf, headers: &HeaderMap) -> Response {
    let request_id = einfachllm_core::errors::request_id(headers);
    match read(relative).await {
        Some((bytes, name)) => {
            // Each page is a document with inline scripts of its own; the
            // policy allows exactly those (`security_headers`).
            let document = name.ends_with(".html").then(|| {
                crate::security_headers::document(&bytes, crate::security_headers::Document::Docs)
            });
            let mut resp = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, crate::spa::content_type(&name))],
                Body::from(bytes),
            )
                .into_response();
            for (name, value) in document.into_iter().flatten() {
                resp.headers_mut().insert(name, value);
            }
            resp
        }
        // The OpenAI-style envelope like every other admin error, not a bare
        // status with no body.
        None => not_found(&request_id),
    }
}

fn not_found(request_id: &str) -> Response {
    einfachllm_core::errors::detail_response(StatusCode::NOT_FOUND, "Not Found", request_id)
}

/// `GET /docs` and `/docs/` — the index.
pub async fn root(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let _ = state;
    serve(PathBuf::new(), &headers).await
}

/// `GET /docs/{*path}` — one page or asset.
pub async fn file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    UrlPath(path): UrlPath<String>,
) -> Response {
    let _ = state;
    match requested_path(&path) {
        Some(relative) => serve(relative, &headers).await,
        None => not_found(&einfachllm_core::errors::request_id(&headers)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docs_resolve_in_the_explicit_override_first_and_beside_the_executable_next() {
        let dir = std::env::temp_dir().join(format!("einfachllm-docs-{}", uuid::Uuid::new_v4()));
        let packaged = dir.join("static/docs");
        let configured = dir.join("custom");
        std::fs::create_dir_all(&packaged).unwrap();
        std::fs::create_dir_all(&configured).unwrap();
        std::fs::write(packaged.join("index.html"), "packaged").unwrap();
        std::fs::write(configured.join("index.html"), "configured").unwrap();
        let executable = dir.join("einfachllm");
        assert_eq!(
            find_docs_dir(None, Some(&executable)),
            Some(packaged.clone())
        );
        assert_eq!(
            find_docs_dir(Some(configured.clone()), Some(&executable)),
            Some(configured)
        );
        assert_eq!(
            find_docs_dir(Some(dir.join("missing")), Some(&executable)),
            Some(packaged)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_request_path_keeps_only_plain_names() {
        assert_eq!(requested_path(""), Some(PathBuf::new()));
        assert_eq!(
            requested_path("handbook/access"),
            Some(PathBuf::from("handbook/access"))
        );
        assert_eq!(requested_path("../config"), None);
        assert_eq!(requested_path("handbook/../../secret"), None);
        assert_eq!(requested_path("/etc/passwd"), None);
        assert_eq!(requested_path("handbook\\access"), None);
        assert_eq!(requested_path("."), None);
    }

    #[test]
    fn resolve_tries_the_file_then_html_then_a_directory_index() {
        let dir = std::env::temp_dir().join(format!("einfachllm-docs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("handbook")).unwrap();
        std::fs::create_dir_all(dir.join("reference")).unwrap();
        std::fs::write(dir.join("index.html"), "index").unwrap();
        std::fs::write(dir.join("vp-icons.css"), "css").unwrap();
        std::fs::write(dir.join("handbook/access.html"), "access").unwrap();
        std::fs::write(dir.join("reference/index.html"), "reference").unwrap();

        assert_eq!(resolve(&dir, Path::new("")), Some(dir.join("index.html")));
        assert_eq!(
            resolve(&dir, Path::new("vp-icons.css")),
            Some(dir.join("vp-icons.css"))
        );
        assert_eq!(
            resolve(&dir, Path::new("handbook/access")),
            Some(dir.join("handbook/access.html"))
        );
        assert_eq!(
            resolve(&dir, Path::new("reference")),
            Some(dir.join("reference/index.html"))
        );
        assert_eq!(resolve(&dir, Path::new("missing")), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn resolve_refuses_symlinks_that_leave_the_docs_dir() {
        use std::os::unix::fs::symlink;
        let parent =
            std::env::temp_dir().join(format!("einfachllm-docs-link-{}", uuid::Uuid::new_v4()));
        let dir = parent.join("docs");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(parent.join("secret.html"), "secret").unwrap();
        symlink(parent.join("secret.html"), dir.join("leak.html")).unwrap();
        symlink(&parent, dir.join("outside")).unwrap();
        std::fs::write(dir.join("real.html"), "real").unwrap();
        assert_eq!(
            resolve(&dir, Path::new("real")),
            Some(dir.join("real.html"))
        );
        assert_eq!(resolve(&dir, Path::new("leak")), None);
        assert_eq!(resolve(&dir, Path::new("outside/secret")), None);
        std::fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn root_request_never_resolves_a_sibling_html_outside_the_docs_dir() {
        let parent =
            std::env::temp_dir().join(format!("einfachllm-docs-sibling-{}", uuid::Uuid::new_v4()));
        let dir = parent.join("docs");
        std::fs::create_dir_all(&dir).unwrap();
        // A sibling `<docs_dir>.html` next to `dir` must never be served on `/docs`.
        std::fs::write(parent.join("docs.html"), "secret sibling").unwrap();
        assert_eq!(resolve(&dir, Path::new("")), None);
        std::fs::write(dir.join("index.html"), "real index").unwrap();
        assert_eq!(resolve(&dir, Path::new("")), Some(dir.join("index.html")));
        std::fs::remove_dir_all(parent).unwrap();
    }
}
