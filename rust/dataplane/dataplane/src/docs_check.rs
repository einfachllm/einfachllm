//! `einfachllm docs check`: validate the repository's Markdown links.
//!
//! The docs are cross-linked by relative path, so a rename leaves a link that
//! still parses but points at nothing, and a stale `#anchor` is invisible to
//! everyone but the reader who clicks it. This walks the Markdown files it is
//! given (default `docs`), skips fenced and inline code so examples do not
//! count, and reports every relative target that does not exist and every
//! `#fragment` that matches no heading. External URLs and site-absolute
//! (`/…`) paths are out of scope: the first needs the network, the second a
//! web root the checker does not know.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// One broken relative link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The link's path half resolved to something that is not on disk.
    MissingTarget {
        file: PathBuf,
        line: usize,
        target: String,
        resolved: PathBuf,
    },
    /// The target file exists but has no heading whose slug is the fragment.
    MissingAnchor {
        file: PathBuf,
        line: usize,
        target: String,
    },
}

/// What a run found.
#[derive(Debug, Default)]
pub struct Report {
    pub files: usize,
    pub links: usize,
    pub problems: Vec<Problem>,
}

impl Report {
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Check every Markdown file under `paths` (files are checked directly,
/// directories recursively). A path that cannot be read or listed is a hard
/// error; a broken link inside an otherwise readable file is a [`Problem`].
pub fn check(paths: &[PathBuf]) -> Result<Report, String> {
    let mut checker = Checker::default();
    for raw in paths {
        // `./docs` and `docs` must name the same files, produce the same
        // headings-cache keys and report the same paths.
        let path = normalize_path(raw);
        let meta = std::fs::metadata(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if meta.is_dir() {
            checker.walk(&path)?;
        } else {
            checker.check_file(&path)?;
        }
    }
    Ok(checker.report)
}

/// Render the human summary the CLI prints.
pub fn render(report: &Report) -> String {
    let mut out = String::new();
    for problem in &report.problems {
        match problem {
            Problem::MissingTarget {
                file,
                line,
                target,
                resolved,
            } => {
                let _ = writeln!(
                    out,
                    "{}:{line}: `{target}` points at missing {}",
                    file.display(),
                    resolved.display()
                );
            }
            Problem::MissingAnchor { file, line, target } => {
                let _ = writeln!(
                    out,
                    "{}:{line}: `{target}` matches no heading",
                    file.display()
                );
            }
        }
    }
    let plural = if report.problems.len() == 1 { "" } else { "s" };
    let _ = writeln!(
        out,
        "docs: {} file(s), {} link(s), {} problem{plural}",
        report.files,
        report.links,
        report.problems.len()
    );
    out
}

#[derive(Default)]
struct Checker {
    report: Report,
    headings: HashMap<PathBuf, BTreeSet<String>>,
}

impl Checker {
    fn walk(&mut self, dir: &Path) -> Result<(), String> {
        let read = std::fs::read_dir(dir)
            .map_err(|error| format!("cannot list {}: {error}", dir.display()))?;
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in read {
            let entry = entry.map_err(|error| format!("cannot list {}: {error}", dir.display()))?;
            entries.push(entry.path());
        }
        // Sorted so two runs (and two problems on a line) report in one order.
        entries.sort();
        for entry in entries {
            // Symlinked directories are not descended: a cycle (or a link to
            // a tree outside the repo) would otherwise recurse or wander.
            let meta = std::fs::symlink_metadata(&entry)
                .map_err(|error| format!("cannot stat {}: {error}", entry.display()))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if should_skip(&entry) {
                    continue;
                }
                self.walk(&entry)?;
            } else if is_markdown(&entry) {
                self.check_file(&entry)?;
            }
        }
        Ok(())
    }

    fn check_file(&mut self, file: &Path) -> Result<(), String> {
        let content = std::fs::read_to_string(file)
            .map_err(|error| format!("cannot read {}: {error}", file.display()))?;
        self.report.files += 1;
        for link in extract_links(&content) {
            match classify(&link.target) {
                Target::Skip => {}
                // Only links that are actually checked count toward the
                // summary; an external URL is found by a browser, not us.
                Target::Fragment(fragment) => {
                    self.report.links += 1;
                    // A `#fragment` alone means the file it is written in.
                    let headings = self.headings_of(file)?;
                    if !headings.contains(fragment) {
                        self.report.problems.push(Problem::MissingAnchor {
                            file: file.to_path_buf(),
                            line: link.line,
                            target: link.target.clone(),
                        });
                    }
                }
                Target::Relative { path, fragment } => {
                    self.report.links += 1;
                    let base = file.parent().unwrap_or_else(|| Path::new("."));
                    let resolved = normalize_path(&base.join(path));
                    if !resolved.exists() {
                        self.report.problems.push(Problem::MissingTarget {
                            file: file.to_path_buf(),
                            line: link.line,
                            target: link.target.clone(),
                            resolved,
                        });
                    } else if let Some(fragment) = fragment {
                        // Anchors only exist in Markdown; `dir/#top` is the
                        // web server's business, not ours.
                        if is_markdown(&resolved) {
                            let headings = self.headings_of(&resolved)?;
                            if !headings.contains(fragment) {
                                self.report.problems.push(Problem::MissingAnchor {
                                    file: file.to_path_buf(),
                                    line: link.line,
                                    target: link.target.clone(),
                                });
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// The slugs of a file's headings, cached: a hub doc links the same target
    /// repeatedly and each link must not re-read it.
    fn headings_of(&mut self, path: &Path) -> Result<BTreeSet<String>, String> {
        if let Some(headings) = self.headings.get(path) {
            return Ok(headings.clone());
        }
        let content = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let headings = heading_slugs(&content);
        self.headings.insert(path.to_path_buf(), headings.clone());
        Ok(headings)
    }
}

fn is_markdown(path: &Path) -> bool {
    path.extension().and_then(|extension| extension.to_str()) == Some("md")
}

/// Resolve `.` and `..` lexically, without touching the filesystem: the target
/// may be missing, and that is exactly what the report has to say. Keeps the
/// message (and the heading cache key) free of `docs/../docs` noise.
fn normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            // `..` past the front is kept — the point is to show the probed
            // path, not to turn it into an absolute one.
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Directories that never hold the source docs and are expensive to descend.
fn should_skip(dir: &Path) -> bool {
    match dir.file_name().and_then(|name| name.to_str()) {
        Some(name) => matches!(name, "target" | "node_modules" | ".git"),
        None => true,
    }
}

/// A bridge between the CLI's `PathBuf` and the pure string helpers below.
fn classify(target: &str) -> Target<'_> {
    if target.is_empty() {
        return Target::Skip;
    }
    if let Some(fragment) = target.strip_prefix('#') {
        return if fragment.is_empty() {
            Target::Skip
        } else {
            Target::Fragment(fragment)
        };
    }
    // A site-absolute path (`/img/…`, `/handbook/`) is resolved by a web
    // root this checker does not have.
    if target.starts_with('/') || is_external(target) {
        return Target::Skip;
    }
    match target.split_once('#') {
        Some((path, fragment)) => Target::Relative {
            path,
            fragment: (!fragment.is_empty()).then_some(fragment),
        },
        None => Target::Relative {
            path: target,
            fragment: None,
        },
    }
}

enum Target<'a> {
    Skip,
    Fragment(&'a str),
    Relative {
        path: &'a str,
        fragment: Option<&'a str>,
    },
}

/// `https://`, any `scheme://`, a protocol-relative `//host`, and the
/// scheme-only forms (`mailto:`, `tel:`, `data:`) leave the repository.
fn is_external(target: &str) -> bool {
    if target.starts_with("//") {
        return true;
    }
    if let Some((scheme, _)) = target.split_once("://") {
        return !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    }
    ["mailto:", "tel:", "data:"]
        .iter()
        .any(|prefix| target.starts_with(prefix))
}

/// One `[label](destination)` occurrence, before validation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Link {
    line: usize,
    target: String,
}

/// Every inline link destination outside fenced and inline code, with the
/// 1-based line it sits on.
fn extract_links(content: &str) -> Vec<Link> {
    let mut links = Vec::new();
    for (line, text) in prose_lines(content) {
        let text = strip_inline_code(text);
        push_links(&text, line, &mut links);
    }
    links
}

/// The lines that are Markdown prose: fenced code blocks removed, inline code
/// left for the callers that care (link extraction) — a heading's slug strips
/// it anyway.
fn prose_lines(content: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut fence: Option<String> = None;
    for (index, line) in content.lines().enumerate() {
        if let Some(marker) = fence_marker(line.trim_start()) {
            match &fence {
                None => fence = Some(marker),
                Some(open) if *open == marker => fence = None,
                Some(_) => {}
            }
            continue;
        }
        if fence.is_none() {
            out.push((index + 1, line));
        }
    }
    out
}

/// The opening/closing run of a fenced code block: ``` or ~~~ (three or more).
fn fence_marker(trimmed: &str) -> Option<String> {
    let marker = trimmed.chars().next()?;
    if marker != '`' && marker != '~' {
        return None;
    }
    let run: String = trimmed.chars().take_while(|&c| c == marker).collect();
    (run.len() >= 3).then_some(run)
}

/// Drop the contents of inline code spans so `` `[x](y)` `` is an example,
/// not a link.
fn strip_inline_code(line: &str) -> String {
    strip_code(line, true)
}

/// Keep the contents of inline code spans, dropping only their backtick
/// delimiters — a code phrase in a heading is part of that heading's text and
/// so of its slug (`one-governance-file-per-team-teamsidyaml`).
fn unwrap_inline_code(line: &str) -> String {
    strip_code(line, false)
}

fn strip_code(line: &str, drop_contents: bool) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_code = false;
    for ch in line.chars() {
        if ch == '`' {
            in_code = !in_code;
        } else if !in_code || !drop_contents {
            out.push(ch);
        }
    }
    out
}

/// Inline links in a single prose line: find each `](`, then scan to the
/// matching `)` — a destination may carry parentheses or be `<…>`-wrapped
/// and followed by a title.
fn push_links(line: &str, number: usize, out: &mut Vec<Link>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b']' && bytes[i + 1] == b'(' {
            if let Some(close) = closing_paren(line, i + 2) {
                if let Some(target) = link_target(&line[i + 2..close]) {
                    out.push(Link {
                        line: number,
                        target: target.to_owned(),
                    });
                }
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
}

/// The index of the `)` that closes a `(`-balanced destination. An `<…>`
/// destination is scanned to its `>` instead, so parentheses inside it do not
/// upset the depth.
fn closing_paren(line: &str, start: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let angle = bytes.get(start) == Some(&b'<');
    let mut closed_angle = false;
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        let byte = bytes[i];
        if angle && !closed_angle {
            if byte == b'>' {
                closed_angle = true;
            }
        } else {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// The destination of a link body, stripping an `<…>` wrapper and any
/// `"title"` that follows whitespace.
fn link_target(body: &str) -> Option<&str> {
    let body = body.trim();
    if body.is_empty() {
        return None;
    }
    if let Some(rest) = body.strip_prefix('<') {
        return Some(rest.split_once('>').map_or(rest, |(inside, _)| inside));
    }
    Some(match body.find(char::is_whitespace) {
        Some(index) => &body[..index],
        None => body,
    })
}

/// The set of fragment slugs a file publishes, GitHub-style. A repeated
/// heading gets `-1`, `-2`, … so `[second](#notes-1)` can find it.
fn heading_slugs(content: &str) -> BTreeSet<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut slugs = BTreeSet::new();
    for (_, line) in prose_lines(content) {
        let Some(text) = heading_text(line) else {
            continue;
        };
        let base = slugify(text);
        let count = seen.entry(base.clone()).or_insert(0);
        let slug = if *count == 0 {
            base
        } else {
            format!("{base}-{count}")
        };
        *count += 1;
        slugs.insert(slug);
    }
    slugs
}

/// The text of an ATX heading (`## …`), with a trailing `##` closing
/// sequence removed; `None` for anything else.
fn heading_text(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let hashes = trimmed.bytes().take_while(|&byte| byte == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let mut text = rest.trim();
    if let Some(space) = text.rfind(' ') {
        if text[space + 1..].chars().all(|c| c == '#') {
            text = text[..space].trim_end();
        }
    }
    Some(text)
}

/// GitHub's heading slug: lowercase; inline links reduced to their labels and
/// code spans to their text; every character but letters, digits, `_` and `-`
/// dropped; spaces become hyphens (so an em dash between two spaces leaves the
/// double hyphen that `source-ip--the-ip-allowlist` relies on).
pub fn slugify(heading: &str) -> String {
    let text = reduce_links(&unwrap_inline_code(heading));
    let mut slug = String::with_capacity(text.len());
    for ch in text.trim().chars() {
        let lower = ch.to_lowercase().next().unwrap_or(ch);
        if lower.is_alphanumeric() || lower == '_' || lower == '-' {
            slug.push(lower);
        } else if lower == ' ' {
            slug.push('-');
        }
    }
    slug
}

/// `[label](url)` and `![alt](url)` become `label` / `alt`, so a link inside
/// a heading contributes its text to the slug like GitHub's parser would.
fn reduce_links(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '!' && chars.get(i + 1) == Some(&'[') {
            i += 1;
            continue;
        }
        if chars[i] == '[' {
            if let Some(close) = find_char(&chars, i + 1, ']') {
                if chars.get(close + 1) == Some(&'(') {
                    if let Some(end) = closing_paren_in(&chars, close + 1) {
                        out.extend(&chars[i + 1..close]);
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn find_char(chars: &[char], from: usize, needle: char) -> Option<usize> {
    (from..chars.len()).find(|&i| chars[i] == needle)
}

/// [`closing_paren`] for an owned char slice (used on a heading's text, where
/// indexes and chars differ in principle).
fn closing_paren_in(chars: &[char], open: usize) -> Option<usize> {
    let angle = chars.get(open + 1) == Some(&'<');
    let mut closed_angle = false;
    let mut depth = 1usize;
    let mut i = open + 1;
    while i < chars.len() {
        let ch = chars[i];
        if angle && !closed_angle {
            if ch == '>' {
                closed_angle = true;
            }
        } else {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A scratch directory that removes itself, like the admin CLI's tests.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("docs-check-{}", uuid::Uuid::new_v4().simple()));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn write(&self, relative: &str, content: &str) -> PathBuf {
            let path = self.0.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn problems(dir: &TempDir) -> Vec<Problem> {
        check(std::slice::from_ref(&dir.0)).unwrap().problems
    }

    #[test]
    fn slugify_matches_github() {
        assert_eq!(slugify("tenancy (seed only)"), "tenancy-seed-only");
        assert_eq!(
            slugify("Source IP — the IP allowlist"),
            "source-ip--the-ip-allowlist"
        );
        assert_eq!(
            slugify("One governance file per team (`teams/<id>.yaml`)"),
            "one-governance-file-per-team-teamsidyaml"
        );
        assert_eq!(slugify("`allow_non_eu` ceiling"), "allow_non_eu-ceiling");
        assert_eq!(slugify("A [link](other.md) heading"), "a-link-heading");
        assert_eq!(slugify("  padded  "), "padded");
    }

    #[test]
    fn normalize_path_removes_dot_segments() {
        assert_eq!(
            normalize_path(Path::new("docs/sub/../a.md")),
            Path::new("docs/a.md")
        );
        assert_eq!(normalize_path(Path::new("./a.md")), Path::new("a.md"));
        assert_eq!(normalize_path(Path::new("a/../../b")), Path::new("../b"));
    }

    #[test]
    fn argument_dot_segments_are_normalized() {
        let dir = TempDir::new();
        dir.write("sub/a.md", "[gone](../missing.md)\n");
        let plain = check(std::slice::from_ref(&dir.0)).unwrap();
        let dotted = check(&[dir.0.join("sub/..")]).unwrap();
        assert_eq!(plain.files, dotted.files);
        assert_eq!(plain.problems, dotted.problems);
    }

    #[test]
    fn a_clean_tree_reports_nothing() {
        let dir = TempDir::new();
        dir.write("a.md", "See [b](b.md#hello) and [self](#top).\n\n# Top\n");
        dir.write("b.md", "# Hello\n\nBack to [a](a.md).\n");
        let report = check(std::slice::from_ref(&dir.0)).unwrap();
        assert!(report.is_clean(), "{:?}", report.problems);
        assert_eq!(report.files, 2);
        assert_eq!(report.links, 3);
    }

    #[test]
    fn a_missing_target_is_reported() {
        let dir = TempDir::new();
        dir.write("sub/a.md", "[gone](../missing.md)\n");
        let found = problems(&dir);
        assert_eq!(found.len(), 1);
        match &found[0] {
            Problem::MissingTarget { line, resolved, .. } => {
                assert_eq!(*line, 1);
                // The `..` is resolved away so the message shows the real
                // probed path, not docs/../missing.md.
                assert_eq!(resolved, &dir.0.join("missing.md"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_stale_anchor_is_reported() {
        let dir = TempDir::new();
        dir.write("a.md", "[b](b.md#tenancy-seed-only-293)\n");
        dir.write("b.md", "# Tenancy (seed only)\n");
        let found = problems(&dir);
        assert_eq!(found.len(), 1);
        assert!(matches!(found[0], Problem::MissingAnchor { .. }));
    }

    #[test]
    fn a_valid_anchor_is_accepted() {
        let dir = TempDir::new();
        dir.write("a.md", "[b](b.md#tenancy-seed-only)\n");
        dir.write("b.md", "# Tenancy (seed only)\n");
        assert!(problems(&dir).is_empty());
    }

    #[test]
    fn a_fragment_only_link_checks_its_own_file() {
        let dir = TempDir::new();
        dir.write("a.md", "# Real\n\n[top](#real) [gone](#not-there)\n");
        let found = problems(&dir);
        assert_eq!(found.len(), 1);
        assert!(matches!(found[0], Problem::MissingAnchor { .. }));
    }

    #[test]
    fn links_in_code_are_ignored() {
        let dir = TempDir::new();
        dir.write(
            "a.md",
            "```\n[fenced](missing.md)\n```\n\nInline `[inline](missing.md)` here.\n",
        );
        assert!(problems(&dir).is_empty());
    }

    #[test]
    fn external_and_absolute_links_are_skipped() {
        let dir = TempDir::new();
        dir.write(
            "a.md",
            "[web](https://example.com/missing) [mail](mailto:a@b) \
             [cdn](//cdn.example.com/x) [site](/img/x.png) [scheme](ftp://host/x)\n",
        );
        let report = check(std::slice::from_ref(&dir.0)).unwrap();
        assert!(report.is_clean());
        // Skips are not "examined": the summary counts only checked links.
        assert_eq!(report.links, 0);
    }

    #[test]
    fn directory_and_parent_targets_are_accepted() {
        let dir = TempDir::new();
        dir.write("a.md", "[down](sub/)\n");
        dir.write("sub/b.md", "# B\n\n[up](../a.md)\n");
        assert!(problems(&dir).is_empty());
    }

    #[test]
    fn a_repeated_heading_gets_a_numeric_suffix() {
        let dir = TempDir::new();
        dir.write(
            "a.md",
            "# Notes\n\n# Notes\n\n[one](#notes) [two](#notes-1)\n",
        );
        assert!(problems(&dir).is_empty());
    }

    #[test]
    fn a_heading_that_is_a_link_slugifies_to_its_label() {
        let dir = TempDir::new();
        dir.write("other.md", "# X\n");
        dir.write(
            "a.md",
            "# See [the guide](other.md)\n\n[jump](#see-the-guide)\n",
        );
        assert!(problems(&dir).is_empty());
    }

    #[test]
    fn a_single_file_path_is_checked() {
        let dir = TempDir::new();
        let file = dir.write("a.md", "[gone](missing.md)\n");
        let report = check(&[file]).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.problems.len(), 1);
    }

    #[test]
    fn render_names_each_problem_before_the_summary() {
        let dir = TempDir::new();
        dir.write("a.md", "[gone](missing.md)\n");
        let report = check(std::slice::from_ref(&dir.0)).unwrap();
        let text = render(&report);
        assert!(
            text.contains("a.md:1: `missing.md` points at missing"),
            "{text}"
        );
        assert!(text.trim_end().ends_with("1 problem"), "{text}");
    }
}
