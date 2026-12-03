//! The operand of a date filter: Generalized Time as RFC 4517 3.3.13 gives it, or RFC 3339.

use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime};

/// The instant an operand names, in UTC, and the span its last written digit covers.
pub(crate) fn parse_date_operand(text: &str) -> Option<(NaiveDateTime, Duration)> {
    generalized_time(text).or_else(|| rfc3339(text))
}

fn rfc3339(text: &str) -> Option<(NaiveDateTime, Duration)> {
    let at = DateTime::parse_from_rfc3339(text).ok()?;
    let digits = text.split_once('.').map_or(0, |(_, rest)| {
        rest.bytes().take_while(u8::is_ascii_digit).count()
    });
    Some((at.naive_utc(), fraction_unit(Duration::seconds(1), digits)?))
}

fn generalized_time(text: &str) -> Option<(NaiveDateTime, Duration)> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if !matches!(digits, 10 | 12 | 14) {
        return None;
    }
    let (time, rest) = text.split_at(digits);
    let two = |at: usize| time.get(at..at + 2).and_then(|d| d.parse::<u32>().ok());
    let day = NaiveDate::from_ymd_opt(time.get(..4)?.parse().ok()?, two(4)?, two(6)?)?;
    let hour = two(8)?;
    let minute = if digits >= 12 { two(10)? } else { 0 };
    let second = if digits == 14 { two(12)? } else { 0 };
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let unit = match digits {
        10 => Duration::hours(1),
        12 => Duration::minutes(1),
        _ => Duration::seconds(1),
    };
    let (fraction, zone) = match rest.strip_prefix(|c| c == '.' || c == ',') {
        Some(after) => {
            let n = after.bytes().take_while(u8::is_ascii_digit).count();
            if n == 0 {
                return None;
            }
            after.split_at(n)
        }
        None => ("", rest),
    };
    let offset = zone_offset(zone)?;
    let at = if second == 60 {
        // A leap second is the last instant of second 59.
        day.and_hms_opt(hour, minute, 59)? + Duration::nanoseconds(999_999_999)
    } else {
        day.and_hms_opt(hour, minute, second)? + part_of(unit, fraction)?
    };
    Some((at - offset, fraction_unit(unit, fraction.len())?))
}

/// "Z", or "+hh", "+hhmm", "-hh", "-hhmm": the local time less this is UTC.
fn zone_offset(zone: &str) -> Option<Duration> {
    if zone == "Z" {
        return Some(Duration::zero());
    }
    let (sign, digits) = match zone.split_at_checked(1)? {
        ("+", digits) => (1, digits),
        ("-", digits) => (-1, digits),
        _ => return None,
    };
    if !matches!(digits.len(), 2 | 4) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i64 = digits[..2].parse().ok()?;
    let minutes: i64 = if digits.len() == 4 {
        digits[2..].parse().ok()?
    } else {
        0
    };
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some(Duration::minutes(sign * (hours * 60 + minutes)))
}

fn part_of(unit: Duration, fraction: &str) -> Option<Duration> {
    if fraction.is_empty() {
        return Some(Duration::zero());
    }
    let fraction = fraction.get(..fraction.len().min(18))?;
    let scale = 10i128.pow(u32::try_from(fraction.len()).ok()?);
    let nanos = i128::from(unit.num_nanoseconds()?) * fraction.parse::<i128>().ok()? / scale;
    Some(Duration::nanoseconds(i64::try_from(nanos).ok()?))
}

fn fraction_unit(unit: Duration, digits: usize) -> Option<Duration> {
    let scale = 10i64.checked_pow(u32::try_from(digits.min(18)).ok()?)?;
    Some(Duration::nanoseconds(
        (unit.num_nanoseconds()? / scale).max(1),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_a_date_operand_is_read_as_utc_with_its_precision() {
        let at = |s: &str| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").unwrap();
        let ns = Duration::nanoseconds;
        let rows: [(&str, Option<(&str, Duration)>); 18] = [
            (
                "20261202193854Z",
                Some(("2026-12-02 19:38:54", Duration::seconds(1))),
            ),
            (
                "20261202193854.123456789Z",
                Some(("2026-12-02 19:38:54.123456789", ns(1))),
            ),
            (
                "20261202193854,5Z",
                Some(("2026-12-02 19:38:54.5", Duration::milliseconds(100))),
            ),
            (
                "202612021938Z",
                Some(("2026-12-02 19:38:00", Duration::minutes(1))),
            ),
            (
                "2026120219Z",
                Some(("2026-12-02 19:00:00", Duration::hours(1))),
            ),
            (
                "2026120219.5Z",
                Some(("2026-12-02 19:30:00", Duration::minutes(6))),
            ),
            (
                "20261202193854+0200",
                Some(("2026-12-02 17:38:54", Duration::seconds(1))),
            ),
            (
                "20261202193854-05",
                Some(("2026-12-03 00:38:54", Duration::seconds(1))),
            ),
            (
                "20261202235960Z",
                Some(("2026-12-02 23:59:59.999999999", Duration::seconds(1))),
            ),
            (
                "2026-12-02T19:38:54Z",
                Some(("2026-12-02 19:38:54", Duration::seconds(1))),
            ),
            (
                "2026-12-02T19:38:54.25+01:00",
                Some(("2026-12-02 18:38:54.25", ns(10_000_000))),
            ),
            ("20261302193854Z", None),
            ("20260231000000Z", None),
            ("20261202246000Z", None),
            ("20261202193854", None),
            ("20261202193854.Z", None),
            ("20261202193854+2", None),
            ("garbage", None),
        ];
        for (operand, want) in rows {
            let want = want.map(|(utc, precision)| (at(utc), precision));
            assert_eq!(parse_date_operand(operand), want, "{operand}");
        }
    }

    #[test]
    fn test_the_dates_this_server_writes_are_read_back_exactly() {
        let written = at_nanos(1_764_704_334, 123_456_789);
        let text = String::from_utf8(crate::attributes::to_generalized_time(&written)).unwrap();
        assert_eq!(
            parse_date_operand(&text),
            Some((written, Duration::nanoseconds(1)))
        );
    }

    fn at_nanos(seconds: i64, nanos: u32) -> NaiveDateTime {
        DateTime::from_timestamp(seconds, nanos)
            .unwrap()
            .naive_utc()
    }
}
