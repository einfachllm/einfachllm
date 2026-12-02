//! Window and bucket resolution.
//!
//! Pure: no database, no request. The rules matter because they decide what a
//! client is *allowed* to ask for — a minute bucket over 30 days would be
//! 43,200 rows — and because every `ValueError` here becomes a 400 with the
//! gateway's exact message.

use jiff::SignedDuration as Duration;

/// The named windows and their spans.
pub fn window_span(window: &str) -> Option<Duration> {
    match window {
        "1h" => Some(Duration::from_hours(1)),
        "24h" => Some(Duration::from_hours(24)),
        "7d" => Some(Duration::from_hours(24 * 7)),
        "30d" => Some(Duration::from_hours(24 * 30)),
        _ => None,
    }
}

/// The default bucket per window. A `None` window falls through to `day`.
pub fn default_bucket(window: Option<&str>) -> &'static str {
    match window {
        Some("1h") => "minute",
        Some("24h") => "hour",
        Some("7d") | Some("30d") => "day",
        _ => "day",
    }
}

/// Which buckets a window permits. All-time and any unknown window permit
/// `day` only — note that an unknown window here does *not* raise, it simply
/// narrows, which is the gateway's behaviour.
pub fn allowed_buckets(window: Option<&str>) -> &'static [&'static str] {
    match window {
        Some("1h") | Some("24h") => &["day", "hour", "minute"],
        Some("7d") | Some("30d") => &["day", "hour"],
        _ => &["day"],
    }
}

/// `since(window)`: `None` for all-time, otherwise `now - span`.
pub fn since(
    window: Option<&str>,
    now: jiff::Timestamp,
) -> Result<Option<jiff::Timestamp>, String> {
    match window {
        None | Some("all") => Ok(None),
        Some(name) => match window_span(name) {
            Some(span) => Ok(Some(now - span)),
            None => Err(format!("unknown window {}", crate::textfmt::quote(name))),
        },
    }
}

/// `seconds(window)`: the span in seconds, or `None` for all-time. Drives
/// `/stats/performance`'s requests-per-second, which is null over all time.
pub fn window_seconds(window: Option<&str>) -> Result<Option<f64>, String> {
    match window {
        None | Some("all") => Ok(None),
        Some(name) => match window_span(name) {
            Some(span) => Ok(Some(span.as_millis() as f64 / 1000.0)),
            None => Err(format!("unknown window {}", crate::textfmt::quote(name))),
        },
    }
}

/// A resolved query range: `None` on either side means unbounded.
pub type Range = (Option<jiff::Timestamp>, Option<jiff::Timestamp>);

/// `parse_range`: explicit bounds win over the window, a naive bound is
/// *reinterpreted* as UTC rather than converted, and equal bounds are
/// rejected. A lone `until` does not fall back to the window.
pub fn parse_range(
    window: Option<&str>,
    since_at: Option<jiff::Timestamp>,
    until_at: Option<jiff::Timestamp>,
    now: jiff::Timestamp,
) -> Result<Range, String> {
    if since_at.is_none() && until_at.is_none() {
        return Ok((since(window, now)?, None));
    }
    if let (Some(s), Some(u)) = (since_at, until_at) {
        if u <= s {
            return Err("until must be after since".to_owned());
        }
    }
    Ok((since_at, until_at))
}

/// `resolve_bucket`: the requested bucket, or the window's default, checked
/// against what the window permits.
pub fn resolve_bucket(window: Option<&str>, bucket: Option<&str>) -> Result<&'static str, String> {
    let resolved = match bucket {
        Some(b) if !b.is_empty() => b,
        _ => default_bucket(window),
    };
    let known = ["minute", "hour", "day"];
    let Some(resolved) = known.iter().find(|k| **k == resolved) else {
        return Err(format!(
            "unknown bucket {}",
            crate::textfmt::quote(resolved)
        ));
    };
    let allowed = match window {
        None | Some("all") => &["day"][..],
        Some(name) => allowed_buckets(Some(name)),
    };
    if !allowed.contains(resolved) {
        return Err(format!(
            "bucket {} is too fine for window {}; allowed: {}",
            crate::textfmt::quote(resolved),
            crate::textfmt::quote(window.unwrap_or("all")),
            allowed.join(", ")
        ));
    }
    Ok(resolved)
}

/// `resolve_bucket_for_range`: the same rule for an explicit `since`/`until`,
/// where what is permitted follows the span rather than a window name.
pub fn resolve_bucket_for_range(
    since_at: Option<jiff::Timestamp>,
    until_at: Option<jiff::Timestamp>,
    bucket: Option<&str>,
    now: jiff::Timestamp,
) -> Result<&'static str, String> {
    let span = since_at.map(|s| until_at.unwrap_or(now) - s);
    let allowed: &[&str] = match span {
        None => &["day"],
        Some(span) if span <= Duration::from_hours(25) => &["day", "hour", "minute"],
        Some(span) if span <= Duration::from_hours(24 * 62) => &["day", "hour"],
        Some(_) => &["day"],
    };
    let default = match span {
        None => "day",
        Some(span) if span <= Duration::from_hours(3) => "minute",
        Some(span) if span <= Duration::from_hours(24 * 3) => "hour",
        Some(_) => "day",
    };
    let resolved = match bucket {
        Some(b) if !b.is_empty() => b,
        _ => default,
    };
    let known = ["minute", "hour", "day"];
    let Some(resolved) = known.iter().find(|k| **k == resolved) else {
        return Err(format!(
            "unknown bucket {}",
            crate::textfmt::quote(resolved)
        ));
    };
    if !allowed.contains(resolved) {
        return Err(format!(
            "bucket {} is too fine for the requested range; allowed: {}",
            crate::textfmt::quote(resolved),
            allowed.join(", ")
        ));
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> jiff::Timestamp {
        crate::clock::utc(2026, 9, 4, 12, 0, 0).unwrap()
    }

    #[test]
    fn windows_resolve_to_the_gateways_spans() {
        assert_eq!(
            since(Some("24h"), now()).unwrap(),
            Some(crate::clock::utc(2026, 9, 3, 12, 0, 0).unwrap())
        );
        assert_eq!(since(Some("all"), now()).unwrap(), None);
        assert_eq!(since(None, now()).unwrap(), None);
        assert_eq!(since(Some("3d"), now()).unwrap_err(), "unknown window '3d'");
    }

    #[test]
    fn a_window_narrows_which_buckets_are_allowed() {
        assert_eq!(resolve_bucket(Some("1h"), None).unwrap(), "minute");
        assert_eq!(resolve_bucket(Some("30d"), None).unwrap(), "day");
        assert_eq!(resolve_bucket(Some("7d"), Some("hour")).unwrap(), "hour");
        assert_eq!(
            resolve_bucket(Some("30d"), Some("minute")).unwrap_err(),
            "bucket 'minute' is too fine for window '30d'; allowed: day, hour"
        );
        // All-time permits day only, and the message says so.
        assert_eq!(
            resolve_bucket(None, Some("hour")).unwrap_err(),
            "bucket 'hour' is too fine for window 'all'; allowed: day"
        );
        assert_eq!(
            resolve_bucket(Some("1h"), Some("century")).unwrap_err(),
            "unknown bucket 'century'"
        );
    }

    #[test]
    fn explicit_bounds_win_over_the_window_and_must_not_be_inverted() {
        let a = crate::clock::utc(2026, 9, 1, 0, 0, 0).unwrap();
        let b = crate::clock::utc(2026, 9, 2, 0, 0, 0).unwrap();
        assert_eq!(
            parse_range(Some("24h"), Some(a), Some(b), now()).unwrap(),
            (Some(a), Some(b))
        );
        // Equal bounds are rejected, not treated as an empty range.
        assert_eq!(
            parse_range(None, Some(a), Some(a), now()).unwrap_err(),
            "until must be after since"
        );
        // A lone `until` does not fall back to the window.
        assert_eq!(
            parse_range(Some("24h"), None, Some(b), now()).unwrap(),
            (None, Some(b))
        );
        // Only the both-None case consults the window.
        assert_eq!(
            parse_range(Some("1h"), None, None, now()).unwrap(),
            (Some(now() - Duration::from_hours(1)), None)
        );
    }

    #[test]
    fn a_span_narrows_buckets_the_way_a_window_does() {
        let s = now() - Duration::from_hours(24 * 40);
        assert_eq!(
            resolve_bucket_for_range(Some(s), None, Some("minute"), now()).unwrap_err(),
            "bucket 'minute' is too fine for the requested range; allowed: day, hour"
        );
        assert_eq!(
            resolve_bucket_for_range(Some(now() - Duration::from_hours(2)), None, None, now())
                .unwrap(),
            "minute"
        );
        // No `since` at all: day only.
        assert_eq!(
            resolve_bucket_for_range(None, None, None, now()).unwrap(),
            "day"
        );
    }
}

/// A window bound in the form the gateway's driver binds it: SQLite compares
/// against the naive UTC string it stores, Postgres against a timestamptz
/// literal. Same rule as `limits::cost`'s bound — the two must agree about
/// what "since" means or a budget and its chart would disagree.
pub fn sql_instant(db: &crate::auth::Db, at: jiff::Timestamp) -> String {
    match db {
        crate::auth::Db::Sqlite(_) => at.strftime("%Y-%m-%d %H:%M:%S%.6f").to_string(),
        crate::auth::Db::Postgres(_) => crate::textfmt::rfc3339(at),
    }
}

/// `range_(window, previous)`: the current window, or the one immediately
/// before it (the dashboard's percentage delta). `previous` shifts both
/// bounds back by one span, which is why it closes the range at `now - span`
/// where the current window leaves `until` open.
pub fn range_(window: Option<&str>, previous: bool, now: jiff::Timestamp) -> Result<Range, String> {
    match window {
        None | Some("all") => Ok((None, None)),
        Some(name) => match window_span(name) {
            None => Err(format!("unknown window {}", crate::textfmt::quote(name))),
            Some(span) if previous => Ok((Some(now - span - span), Some(now - span))),
            Some(span) => Ok((Some(now - span), None)),
        },
    }
}
