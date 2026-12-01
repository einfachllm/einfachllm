//! `fnmatch.fnmatchcase` — `*`, `?` and `[seq]` / `[!seq]` classes, matched
//! case-sensitively against the whole name.
//!
//! Shared by the MCP gateway's allowlists (key patterns over the namespaced
//! `server__tool`, server rules over the bare tool name) and by the argument
//! policy's tool selector, so both speak exactly the same dialect.

/// `fnmatch.fnmatchcase`.
pub fn fnmatch(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    // The last `*` and how much of the name it had eaten: a failed match
    // resumes there with one more character consumed.
    let (mut star, mut resume) = (None, 0usize);
    while ni < n.len() {
        // Where the pattern continues if the atom at `pi` matches `n[ni]`.
        let advance = match p.get(pi) {
            Some('*') => {
                star = Some(pi);
                resume = ni;
                pi += 1;
                continue;
            }
            Some('?') => Some(pi + 1),
            Some('[') => match class_end(&p, pi) {
                Some(end) => class_matches(&p[pi + 1..end], n[ni]).then_some(end + 1),
                // An unterminated `[` is a literal.
                None => (p[pi] == n[ni]).then_some(pi + 1),
            },
            Some(c) => (*c == n[ni]).then_some(pi + 1),
            None => None,
        };
        match (advance, star) {
            (Some(next), _) => {
                pi = next;
                ni += 1;
            }
            (None, Some(s)) => {
                pi = s + 1;
                resume += 1;
                ni = resume;
            }
            (None, None) => return false,
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// The index of the `]` closing the class opened at `open`, or `None` when
/// the pattern has none (the `[` is then a literal).
fn class_end(p: &[char], open: usize) -> Option<usize> {
    let mut i = open + 1;
    if p.get(i) == Some(&'!') {
        i += 1;
    }
    // A `]` in the first position is a literal member, not the terminator.
    if p.get(i) == Some(&']') {
        i += 1;
    }
    p[i.min(p.len())..]
        .iter()
        .position(|c| *c == ']')
        .map(|offset| i + offset)
}

fn class_matches(body: &[char], c: char) -> bool {
    let (negated, body) = match body.first() {
        Some('!') => (true, &body[1..]),
        _ => (false, body),
    };
    let mut hit = false;
    let mut i = 0;
    while i < body.len() {
        // `a-z`, but a `-` at either end of the class is a literal.
        if i + 2 < body.len() && body[i + 1] == '-' {
            hit |= body[i] <= c && c <= body[i + 2];
            i += 3;
        } else {
            hit |= body[i] == c;
            i += 1;
        }
    }
    hit != negated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnmatch_backtracks() {
        // The naive greedy match fails these; fnmatch does not.
        assert!(fnmatch("*ab", "aab"));
        assert!(fnmatch("a*b*c", "axxbyyc"));
        assert!(!fnmatch("a*b*c", "axxbyy"));
        assert!(fnmatch("*", ""));
        assert!(fnmatch("", ""));
        assert!(!fnmatch("", "x"));
        assert!(fnmatch("a-z", "a-z"), "a bare dash is a literal");
        assert!(fnmatch("x[a-c]y", "xby"));
        assert!(!fnmatch("x[a-c]y", "xdy"));
        // Case-sensitive, like fnmatchcase.
        assert!(!fnmatch("GH__*", "gh__read"));
    }
}
