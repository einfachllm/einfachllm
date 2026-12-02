//! Instant arithmetic with operator- or caller-supplied spans.
//!
//! jiff's timestamps end at the years -9999 and 9999, and its `+`/`-`
//! panic past them. Settings like `max_key_lifetime_days` and
//! `retention_days` have no upper bound, so "keep forever" values (ten
//! thousand years and up) are legal input; these helpers saturate at the
//! ends of the range instead of panicking. Days and hours are fixed spans
//! of 86 400 and 3 600 seconds: every instant here is UTC.
//!
//! The same range ends `Timestamp::MAX` at 9999-12-30T22:00Z, short of the
//! "never expires" `9999-12-31` that clients send and earlier releases
//! stored. Text naming a real calendar time past either end therefore reads
//! as that end ([`from_civil`]) rather than failing to parse.

use jiff::{SignedDuration, Timestamp};

/// `ts` shifted by `span`, clamped to jiff's range.
pub fn add_duration(ts: Timestamp, span: SignedDuration) -> Timestamp {
    ts.checked_add(span).unwrap_or(if span.is_negative() {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    })
}

/// `ts` shifted by `secs`, clamped to jiff's range.
pub fn add_secs(ts: Timestamp, secs: i64) -> Timestamp {
    add_duration(ts, SignedDuration::from_secs(secs))
}

/// `ts` moved back by a configured lag, clamped to jiff's range. A lag too
/// long for a `SignedDuration` reaches the start of the range.
pub fn minus_std(ts: Timestamp, lag: std::time::Duration) -> Timestamp {
    match SignedDuration::try_from(lag) {
        Ok(lag) => add_duration(ts, -lag),
        Err(_) => Timestamp::MIN,
    }
}

/// `ts` shifted by `hours`, clamped to jiff's range.
pub fn add_hours(ts: Timestamp, hours: i64) -> Timestamp {
    add_secs(ts, hours.saturating_mul(3_600))
}

/// `ts` shifted by `days`, clamped to jiff's range.
pub fn add_days(ts: Timestamp, days: i64) -> Timestamp {
    add_secs(ts, days.saturating_mul(86_400))
}

/// The instant of a UTC calendar date and clock time; `None` when the fields
/// name no such time (month 13, February 30, a year outside jiff's range).
pub fn utc(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<Timestamp> {
    let civil = jiff::civil::DateTime::new(
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
        i8::try_from(hour).ok()?,
        i8::try_from(min).ok()?,
        i8::try_from(sec).ok()?,
        0,
    )
    .ok()?;
    jiff::tz::Offset::UTC.to_timestamp(civil).ok()
}

/// The UTC calendar date and clock time of an instant.
pub fn civil(ts: Timestamp) -> jiff::civil::DateTime {
    jiff::tz::Offset::UTC.to_datetime(ts)
}

/// A naive (offset-free) date and time read as UTC. One past an end of
/// jiff's range (`9999-12-31`) reads as that end.
pub fn from_civil(naive: jiff::civil::DateTime) -> Timestamp {
    at_offset(naive, jiff::tz::Offset::UTC)
}

/// A civil date and time at a fixed offset, clamped like [`from_civil`].
pub fn at_offset(naive: jiff::civil::DateTime, offset: jiff::tz::Offset) -> Timestamp {
    offset.to_timestamp(naive).unwrap_or(if naive.year() > 0 {
        Timestamp::MAX
    } else {
        Timestamp::MIN
    })
}

/// The start of the UTC hour `ts` falls in (subseconds dropped).
pub fn floor_hour(ts: Timestamp) -> Timestamp {
    Timestamp::from_second(ts.as_second().div_euclid(3_600) * 3_600).unwrap_or(ts)
}

/// Offset-free text in `format` (strftime directives), read as UTC. The
/// whole input must match: trailing text is a failure, as with chrono's
/// `NaiveDateTime::parse_from_str`.
pub fn parse_naive(text: &str, format: &str) -> Option<Timestamp> {
    Some(from_civil(
        jiff::civil::DateTime::strptime(format, text).ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hours_floor_and_naive_text_parses_as_utc() {
        let at: Timestamp = "2026-03-02T09:59:59.9Z".parse().unwrap();
        assert_eq!(floor_hour(at).to_string(), "2026-03-02T09:00:00Z");
        let before_epoch: Timestamp = "1969-12-31T23:30:00Z".parse().unwrap();
        assert_eq!(floor_hour(before_epoch).to_string(), "1969-12-31T23:00:00Z");
        assert_eq!(
            parse_naive("2026-03-02 09:00", "%Y-%m-%d %H:%M").map(|t| t.to_string()),
            Some("2026-03-02T09:00:00Z".into())
        );
        assert_eq!(
            parse_naive("2026-03-02 09:00:01.5", "%Y-%m-%d %H:%M:%S%.f").map(|t| t.to_string()),
            Some("2026-03-02T09:00:01.5Z".into())
        );
        assert_eq!(
            parse_naive("2026-03-02 09:00:01", "%Y-%m-%d %H:%M:%S%.f").map(|t| t.to_string()),
            Some("2026-03-02T09:00:01Z".into())
        );
        assert_eq!(
            parse_naive("2026-03-02 09:00 trailing", "%Y-%m-%d %H:%M"),
            None
        );
        assert_eq!(parse_naive("2026-03-02", "%Y-%m-%d %H:%M"), None);
    }

    #[test]
    fn calendar_fields_round_trip_through_utc() {
        let at = utc(2026, 2, 28, 23, 59, 59).unwrap();
        assert_eq!(at.to_string(), "2026-02-28T23:59:59Z");
        assert_eq!(civil(at).month(), 2);
        assert_eq!(from_civil(civil(at)), at);
        assert_eq!(utc(2026, 2, 29, 0, 0, 0), None);
        assert_eq!(utc(2026, 13, 1, 0, 0, 0), None);
        assert_eq!(utc(70_000, 1, 1, 0, 0, 0), None);
    }

    #[test]
    fn spans_shift_exactly_inside_the_range() {
        let at: Timestamp = "2026-09-02T10:00:00Z".parse().unwrap();
        assert_eq!(add_days(at, 30).to_string(), "2026-10-02T10:00:00Z");
        assert_eq!(add_days(at, -1).to_string(), "2026-09-01T10:00:00Z");
        assert_eq!(add_hours(at, 25).to_string(), "2026-09-03T11:00:00Z");
        assert_eq!(add_secs(at, -60).to_string(), "2026-09-02T09:59:00Z");
    }

    #[test]
    fn far_future_calendar_times_read_as_the_end_of_the_range() {
        // "Never expires" as clients send it and earlier releases stored it.
        assert_eq!(
            parse_naive("9999-12-31 23:59:59", "%Y-%m-%d %H:%M:%S"),
            Some(Timestamp::MAX)
        );
        let midnight = jiff::civil::date(9999, 12, 31).to_datetime(jiff::civil::Time::midnight());
        assert_eq!(from_civil(midnight), Timestamp::MAX);
        let ancient = jiff::civil::date(-9999, 1, 1).to_datetime(jiff::civil::Time::midnight());
        assert_eq!(from_civil(ancient), Timestamp::MIN);
    }

    #[test]
    fn lags_past_the_range_saturate() {
        let at: Timestamp = "2026-09-02T10:00:00Z".parse().unwrap();
        assert_eq!(
            minus_std(at, std::time::Duration::from_secs(90)).to_string(),
            "2026-09-02T09:58:30Z"
        );
        assert_eq!(
            minus_std(at, std::time::Duration::from_secs(400_000_000_000)),
            Timestamp::MIN
        );
        assert_eq!(minus_std(at, std::time::Duration::MAX), Timestamp::MIN);
    }

    #[test]
    fn spans_past_the_range_saturate_instead_of_panicking() {
        let at: Timestamp = "2026-09-02T10:00:00Z".parse().unwrap();
        assert_eq!(add_days(at, 10_000_000), Timestamp::MAX);
        assert_eq!(add_days(at, -10_000_000), Timestamp::MIN);
        assert_eq!(add_days(at, i64::MAX), Timestamp::MAX);
        assert_eq!(add_days(at, i64::MIN), Timestamp::MIN);
        assert_eq!(add_hours(at, i64::MAX), Timestamp::MAX);
    }
}
