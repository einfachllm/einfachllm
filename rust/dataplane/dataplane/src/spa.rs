//! The admin SPA.
//!
//! Two routes: the hashed asset files under `/admin/app/assets`, and the
//! shell at `/admin/app` and everything below it, since client-side routing
//! owns those paths. The build is absent from a source checkout until
//! `npm run build` produces it (`frontend/dist`); a missing `index.html` is
//! a 404.
//!
//! Asset paths come from the URL, so the join is checked rather than trusted:
//! a component that is not a plain file name is refused outright. Serving
//! files by name is the one place in this binary where a request string
//! reaches the filesystem.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path as UrlPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::proxy::AppState;
use crate::security_headers::Document;

/// Where the Vite build lands: `EINFACHLLM_SPA_DIR` when set, else
/// `static/app` beside the executable in a release archive, `frontend/dist`
/// in a checkout, else `/app/static/app` in the image.
pub(crate) fn spa_dir() -> Option<PathBuf> {
    let configured = std::env::var("EINFACHLLM_SPA_DIR")
        .ok()
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from);
    let executable = std::env::current_exe().ok();
    find_spa_dir(configured, executable.as_deref())
}

fn find_spa_dir(configured: Option<PathBuf>, executable: Option<&Path>) -> Option<PathBuf> {
    let packaged = executable
        .and_then(Path::parent)
        .map(|dir| dir.join("static/app"));
    let mut candidates = configured.into_iter().chain(packaged).chain([
        PathBuf::from("frontend/dist"),
        PathBuf::from("/app/static/app"),
    ]);
    candidates.find(|path| path.join("index.html").is_file())
}

/// Shared with the documentation site (`docs_site.rs`), whose VitePress build
/// adds fonts, icons and a handful of image formats to the SPA's set.
pub(crate) fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or_default() {
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        "json" | "map" | "webmanifest" => "application/json",
        "md" | "txt" => "text/markdown; charset=utf-8",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/vnd.microsoft.icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Resolve `relative` under `dir` to a canonical file only when the
/// canonical target stays inside the canonical directory, so a symlink in the
/// build tree cannot point outside it.
fn canonical_spa_file(dir: &Path, relative: &Path) -> Option<PathBuf> {
    let base = std::fs::canonicalize(dir).ok()?;
    let target = std::fs::canonicalize(base.join(relative)).ok()?;
    target.starts_with(&base).then_some(target)
}

/// Read one file of the built SPA, off the runtime.
///
/// Both halves are blocking: `spa_dir` stats the filesystem and the read is
/// a file read. Resolving the directory inside the same hop keeps the lookup
/// live, so a `npm run build` that lands while the server is up is picked up
/// without a restart.
async fn read_from_spa(relative: PathBuf) -> Option<Vec<u8>> {
    tokio::task::spawn_blocking(move || {
        let dir = spa_dir()?;
        let file = canonical_spa_file(&dir, &relative)?;
        std::fs::read(file).ok()
    })
    .await
    .ok()
    .flatten()
}

async fn serve(relative: PathBuf, name: &str, request_id: &str) -> Response {
    match read_from_spa(relative).await {
        Some(bytes) => {
            // The shell is a document: its policy allows exactly its own
            // inline scripts (`security_headers`). Assets need none.
            let document = name
                .ends_with(".html")
                .then(|| crate::security_headers::document(&bytes, Document::Spa));
            let mut resp = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, content_type(name))],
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
        None => not_found(request_id),
    }
}

fn not_found(request_id: &str) -> Response {
    einfachllm_core::errors::detail_response(StatusCode::NOT_FOUND, "Not Found", request_id)
}

/// `GET /admin/app/assets/{file}` — the hashed build output.
fn is_hashed_asset(file: &str) -> bool {
    let Some((stem, _)) = file.rsplit_once('.') else {
        return false;
    };
    if stem.len() < 9 {
        return false;
    }
    let hash_start = stem.len() - 8;
    stem.as_bytes().get(hash_start - 1) == Some(&b'-')
        && stem.get(hash_start..).is_some_and(|hash| {
            hash.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && hash
                    .chars()
                    .any(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        })
}

pub async fn assets(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    UrlPath(file): UrlPath<String>,
) -> Response {
    let _ = state;
    // A single plain file name, nothing else: no separators, no `..`, no
    // absolute path. StaticFiles refuses the same shapes.
    let request_id = einfachllm_core::errors::request_id(&headers);
    if file.is_empty()
        || file.contains('/')
        || file.contains('\\')
        || file.contains("..")
        || Path::new(&file).components().count() != 1
    {
        return not_found(&request_id);
    }
    let mut response = serve(Path::new("assets").join(&file), &file, &request_id).await;
    if response.status() == StatusCode::OK && is_hashed_asset(&file) {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    }
    response
}

/// `GET /admin/app` and `/admin/app/{*path}` — the shell. Client-side routing
/// handles the rest, so every path below the mount returns `index.html`.
pub async fn shell(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let _ = state;
    let mut response = serve(
        PathBuf::from("index.html"),
        "index.html",
        &einfachllm_core::errors::request_id(&headers),
    )
    .await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_hashed_assets_get_immutable_caching() {
        assert!(is_hashed_asset("index-I0Ow-nye.js"));
        assert!(is_hashed_asset(
            "source-serif-4-vietnamese-wght-normal-BsaNuasd.woff2"
        ));
        assert!(!is_hashed_asset("main.js"));
        assert!(!is_hashed_asset("foo-longhash.js"));
    }

    #[cfg(unix)]
    #[test]
    fn spa_reads_refuse_symlinks_outside_the_spa_dir() {
        use std::os::unix::fs::symlink;
        let dir =
            std::env::temp_dir().join(format!("einfachllm-spa-link-{}", uuid::Uuid::new_v4()));
        let app = dir.join("app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("index.html"), "index").unwrap();
        let outside = dir.join("secret.html");
        std::fs::write(&outside, "secret").unwrap();
        symlink(&outside, app.join("leak.html")).unwrap();
        symlink(&dir, app.join("outside")).unwrap();
        let canonical_index = std::fs::canonicalize(&app).unwrap().join("index.html");
        assert_eq!(
            canonical_spa_file(&app, Path::new("index.html")),
            Some(canonical_index)
        );
        assert_eq!(canonical_spa_file(&app, Path::new("leak.html")), None);
        assert_eq!(
            canonical_spa_file(&app, Path::new("outside/secret.html")),
            None
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn release_assets_resolve_beside_the_executable_and_explicit_override_wins() {
        let dir = std::env::temp_dir().join(format!("einfachllm-spa-{}", uuid::Uuid::new_v4()));
        let packaged = dir.join("static/app");
        let configured = dir.join("custom");
        std::fs::create_dir_all(&packaged).unwrap();
        std::fs::create_dir_all(&configured).unwrap();
        std::fs::write(packaged.join("index.html"), "packaged").unwrap();
        std::fs::write(configured.join("index.html"), "configured").unwrap();
        let executable = dir.join("einfachllm");
        assert_eq!(
            find_spa_dir(None, Some(&executable)),
            Some(packaged.clone())
        );
        assert_eq!(
            find_spa_dir(Some(configured.clone()), Some(&executable)),
            Some(configured)
        );
        assert_eq!(
            find_spa_dir(Some(dir.join("missing")), Some(&executable)),
            Some(packaged)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
