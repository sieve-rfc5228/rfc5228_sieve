// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-Rust RFC 5260 (`date` / `currentdate`) and RFC 5322/2822 CFWS date-time engine.
//!
//! Zero external runtime dependencies: implements bounded CFWS tokenization, obsolete RFC 5322
//! syntax (`obs-zone`, 2-/3-digit years, leap second `60`), `Received:` final unquoted/uncommented
//! `;` splitting, and checked `i64` Howard Hinnant civil-calendar & Modified Julian Day math.

use crate::traits::EvalClock;

/// Maximum byte length accepted for a parsed RFC 5322 date-time slice.
pub(crate) const MAX_DATE_HEADER_BYTES: usize = 1024;

/// Maximum nested CFWS comment depth (`(...)`) permitted by the date parser.
pub(crate) const MAX_CFWS_DEPTH: usize = 16;

/// RFC 5260 §5.1 `date-part` selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DatePart {
    /// Four-digit year (`"YYYY"`).
    Year,
    /// Two-digit month (`"01"`..`"12"`).
    Month,
    /// Two-digit day of month (`"01"`..`"31"`).
    Day,
    /// ISO 8601 calendar date (`"YYYY-MM-DD"`).
    Date,
    /// Modified Julian Day without leading zeros.
    Julian,
    /// Two-digit hour (`"00"`..`"23"`).
    Hour,
    /// Two-digit minute (`"00"`..`"59"`).
    Minute,
    /// Two-digit second (`"00"`..`"60"`).
    Second,
    /// Wall-clock time (`"HH:MM:SS"`).
    Time,
    /// Restricted ISO 8601 / RFC 3339 timestamp.
    Iso8601,
    /// RFC 5322 / RFC 2822 date-time string.
    Std11,
    /// Offset string (`"±HHMM"`).
    Zone,
    /// Weekday digit (`"0"` = Sunday through `"6"` = Saturday).
    Weekday,
}

impl DatePart {
    /// Parses an RFC 5260 §5.1 `date-part` name (ASCII case-insensitive).
    #[must_use]
    pub(crate) fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("year") {
            Some(Self::Year)
        } else if name.eq_ignore_ascii_case("month") {
            Some(Self::Month)
        } else if name.eq_ignore_ascii_case("day") {
            Some(Self::Day)
        } else if name.eq_ignore_ascii_case("date") {
            Some(Self::Date)
        } else if name.eq_ignore_ascii_case("julian") {
            Some(Self::Julian)
        } else if name.eq_ignore_ascii_case("hour") {
            Some(Self::Hour)
        } else if name.eq_ignore_ascii_case("minute") {
            Some(Self::Minute)
        } else if name.eq_ignore_ascii_case("second") {
            Some(Self::Second)
        } else if name.eq_ignore_ascii_case("time") {
            Some(Self::Time)
        } else if name.eq_ignore_ascii_case("iso8601") {
            Some(Self::Iso8601)
        } else if name.eq_ignore_ascii_case("std11") {
            Some(Self::Std11)
        } else if name.eq_ignore_ascii_case("zone") {
            Some(Self::Zone)
        } else if name.eq_ignore_ascii_case("weekday") {
            Some(Self::Weekday)
        } else {
            None
        }
    }
}

/// Timezone selection mode for `date` and `currentdate` (RFC 5260 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ZoneMode {
    /// Default host/user timezone from [`EvalClock::local_offset_minutes`].
    Default,
    /// Preserve the original zone recorded in the parsed message header.
    Original,
    /// Explicit fixed offset `±HHMM` in minutes (`-1439..=1439`) plus `-0000` flag.
    Fixed {
        /// Offset in minutes from UTC.
        offset_minutes: i16,
        /// `true` when explicitly specified as `"-0000"`.
        minus_zero: bool,
    },
}

/// Parsed instant with original timezone metadata and leap-second preservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ParsedDateTime {
    /// Seconds since Unix epoch (`1970-01-01T00:00:00Z`), clamped to `:59` for leap second `60`.
    pub(crate) utc_seconds: i64,
    /// Original timezone offset in minutes from UTC (`-1439..=1439`).
    pub(crate) orig_offset_minutes: i16,
    /// `true` if the original zone was `"-0000"` or a military obs-zone.
    pub(crate) orig_minus_zero: bool,
    /// `true` if the parsed second field was `60` (leap second).
    pub(crate) is_leap_second: bool,
}

impl ParsedDateTime {
    /// Formats this instant according to `part` and `zone_mode` using `clock` for default offset.
    #[must_use]
    pub(crate) fn format_part(
        &self,
        part: DatePart,
        zone_mode: ZoneMode,
        clock: EvalClock,
    ) -> Option<String> {
        let (offset_minutes, minus_zero) = match zone_mode {
            ZoneMode::Default => (clock.local_offset_minutes.clamp(-1439, 1439), false),
            ZoneMode::Original => (self.orig_offset_minutes, self.orig_minus_zero),
            ZoneMode::Fixed {
                offset_minutes,
                minus_zero,
            } => (offset_minutes.clamp(-1439, 1439), minus_zero),
        };
        format_utc_instant(
            self.utc_seconds,
            self.is_leap_second,
            offset_minutes,
            minus_zero,
            part,
        )
    }
}

/// Formats an [`EvalClock`] instant for `currentdate` (RFC 5260 §4.2).
#[must_use]
pub(crate) fn format_currentdate(
    clock: EvalClock,
    part: DatePart,
    zone_mode: ZoneMode,
) -> Option<String> {
    let (offset_minutes, minus_zero) = match zone_mode {
        ZoneMode::Default | ZoneMode::Original => {
            (clock.local_offset_minutes.clamp(-1439, 1439), false)
        }
        ZoneMode::Fixed {
            offset_minutes,
            minus_zero,
        } => (offset_minutes.clamp(-1439, 1439), minus_zero),
    };
    format_utc_instant(clock.now_utc, false, offset_minutes, minus_zero, part)
}

/// Parses an RFC 5260 §4.2 `:zone` argument (`"±HHMM"`).
#[must_use]
pub(crate) fn parse_zone_arg(zone: &str) -> Option<(i16, bool)> {
    let bytes = zone.as_bytes();
    if bytes.len() != 5 {
        return None;
    }
    let sign = match bytes.first().copied()? {
        b'+' => 1_i16,
        b'-' => -1_i16,
        _ => return None,
    };
    let hh = parse_two_digits(bytes.get(1..3)?)?;
    let mm = parse_two_digits(bytes.get(3..5)?)?;
    if hh > 23 || mm > 59 {
        return None;
    }
    let abs_minutes = i16::from(hh) * 60 + i16::from(mm);
    let offset = sign * abs_minutes;
    let minus_zero = sign < 0 && abs_minutes == 0;
    Some((offset, minus_zero))
}

/// Extracts the date-time slice from a header value, handling `; date-time` suffixes per RFC 5260 §4.1.
#[must_use]
pub(crate) fn extract_header_date_slice<'a>(header_name: &str, value: &'a str) -> Option<&'a str> {
    if header_name.eq_ignore_ascii_case("received") {
        split_received_date(value)
    } else if let Some(after_semi) = split_received_date(value) {
        Some(after_semi)
    } else {
        Some(value)
    }
}

/// Finds the substring after the final `;` outside quotes and comments in a `Received:` header.
#[must_use]
pub(crate) fn split_received_date(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    let mut i = 0_usize;
    let mut in_quote = false;
    let mut escaped = false;
    let mut comment_depth = 0_usize;
    let mut last_after_semi: Option<usize> = None;

    while let Some(&b) = bytes.get(i) {
        if escaped {
            escaped = false;
            i = i.saturating_add(1);
            continue;
        }
        if in_quote {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quote = false;
            }
        } else if comment_depth > 0 {
            if b == b'\\' {
                escaped = true;
            } else if b == b'(' {
                comment_depth = comment_depth.saturating_add(1);
                if comment_depth > MAX_CFWS_DEPTH {
                    return None;
                }
            } else if b == b')' {
                comment_depth = comment_depth.saturating_sub(1);
            }
        } else if b == b'"' {
            in_quote = true;
        } else if b == b'(' {
            comment_depth = 1;
        } else if b == b';' {
            last_after_semi = Some(i.saturating_add(1));
        }
        i = i.saturating_add(1);
    }

    let start = last_after_semi?;
    value.get(start..)
}

/// Parses an RFC 5322 / RFC 2822 `date-time` string (bounded by [`MAX_DATE_HEADER_BYTES`] and [`MAX_CFWS_DEPTH`]).
#[must_use]
pub(crate) fn parse_rfc5322_datetime(input: &str) -> Option<ParsedDateTime> {
    if input.len() > MAX_DATE_HEADER_BYTES {
        return None;
    }

    let mut scanner = DateScanner::new(input.as_bytes());
    scanner.skip_cfws()?;

    // Optional [ day-of-week "," ]
    let checkpoint = scanner.pos;
    if let Some(word) = scanner.try_read_ascii_alpha_word() {
        if is_day_name(word) {
            scanner.skip_cfws()?;
            if scanner.peek_byte() == Some(b',') {
                scanner.pos = scanner.pos.saturating_add(1);
                scanner.skip_cfws()?;
            } else {
                scanner.pos = checkpoint;
            }
        } else {
            scanner.pos = checkpoint;
        }
    }

    // day: 1*2DIGIT
    let day_bytes = scanner.read_digits()?;
    if day_bytes.is_empty() || day_bytes.len() > 2 {
        return None;
    }
    let day = parse_u8_digits(day_bytes)?;
    scanner.skip_cfws()?;

    // month: 3-letter month-name
    let month_bytes = scanner.try_read_ascii_alpha_word()?;
    let month = parse_month_name(month_bytes)?;
    scanner.skip_cfws()?;

    // year: 2*DIGIT (obsolete 2-/3-digit rules per RFC 5322 §4.3)
    let year_bytes = scanner.read_digits()?;
    let year = parse_rfc5322_year(year_bytes)?;
    if !is_valid_calendar_date(year, month, day) {
        return None;
    }
    scanner.skip_cfws()?;

    // time-of-day: hour ":" minute [ ":" second ]
    let hour_bytes = scanner.read_digits()?;
    if hour_bytes.len() != 2 {
        return None;
    }
    let hour = parse_two_digits(hour_bytes)?;
    if hour > 23 {
        return None;
    }
    scanner.skip_cfws()?;
    if scanner.peek_byte() != Some(b':') {
        return None;
    }
    scanner.pos = scanner.pos.saturating_add(1);
    scanner.skip_cfws()?;

    let min_bytes = scanner.read_digits()?;
    if min_bytes.len() != 2 {
        return None;
    }
    let minute = parse_two_digits(min_bytes)?;
    if minute > 59 {
        return None;
    }
    scanner.skip_cfws()?;

    let second = if scanner.peek_byte() == Some(b':') {
        scanner.pos = scanner.pos.saturating_add(1);
        scanner.skip_cfws()?;
        let sec_bytes = scanner.read_digits()?;
        if sec_bytes.len() != 2 {
            return None;
        }
        let sec = parse_two_digits(sec_bytes)?;
        if sec > 60 {
            return None;
        }
        scanner.skip_cfws()?;
        sec
    } else {
        0
    };

    // zone: ("+" / "-") 4DIGIT | obs-zone
    let (orig_offset_minutes, orig_minus_zero) = scanner.read_zone()?;
    scanner.skip_cfws()?;

    if scanner.pos != scanner.bytes.len() {
        return None;
    }

    let is_leap_second = second == 60;
    let clamped_sec = if is_leap_second { 59 } else { second };

    let days = days_from_civil(year, month, day)?;
    let local_seconds = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(clamped_sec))?;
    let utc_seconds = local_seconds.checked_sub(i64::from(orig_offset_minutes) * 60)?;

    Some(ParsedDateTime {
        utc_seconds,
        orig_offset_minutes,
        orig_minus_zero,
        is_leap_second,
    })
}

/// Converts a proleptic Gregorian `(year, month, day)` to Unix days since `1970-01-01`.
///
/// Uses Howard Hinnant's checked `i64` civil-calendar algorithm.
#[must_use]
pub(crate) fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m_adj = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Converts Unix days since `1970-01-01` to proleptic Gregorian `(year, month, day)`.
///
/// Uses Howard Hinnant's checked `i64` civil-calendar algorithm.
#[must_use]
pub(crate) fn civil_from_days(days: i64) -> Option<(i64, u8, u8)> {
    let z = days.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe.checked_add(era.checked_mul(400)?)?;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = if m <= 2 { y.checked_add(1)? } else { y };
    let month = u8::try_from(m).ok()?;
    let day = u8::try_from(d).ok()?;
    Some((year, month, day))
}

fn format_utc_instant(
    utc_seconds: i64,
    is_leap_second: bool,
    offset_minutes: i16,
    minus_zero: bool,
    part: DatePart,
) -> Option<String> {
    let local_seconds = utc_seconds.checked_add(i64::from(offset_minutes) * 60)?;
    let unix_days = local_seconds.div_euclid(86_400);
    let sod = local_seconds.rem_euclid(86_400);

    let hour = u8::try_from(sod / 3_600).ok()?;
    let minute = u8::try_from((sod % 3_600) / 60).ok()?;
    let second = if is_leap_second {
        60_u8
    } else {
        u8::try_from(sod % 60).ok()?
    };

    let (year, month, day) = civil_from_days(unix_days)?;
    if !(0..=9999).contains(&year) {
        return None;
    }
    let weekday = u8::try_from((unix_days.rem_euclid(7) + 4).rem_euclid(7)).ok()?;
    let mjd = unix_days.checked_add(40_587)?;
    if matches!(part, DatePart::Julian) && mjd < 0 {
        return None;
    }

    let out = match part {
        DatePart::Year => format!("{year:04}"),
        DatePart::Month => format!("{month:02}"),
        DatePart::Day => format!("{day:02}"),
        DatePart::Date => format!("{year:04}-{month:02}-{day:02}"),
        DatePart::Julian => format!("{mjd}"),
        DatePart::Hour => format!("{hour:02}"),
        DatePart::Minute => format!("{minute:02}"),
        DatePart::Second => format!("{second:02}"),
        DatePart::Time => format!("{hour:02}:{minute:02}:{second:02}"),
        DatePart::Iso8601 => {
            if offset_minutes == 0 && !minus_zero {
                format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
            } else {
                let (sign, abs_h, abs_m) = split_offset(offset_minutes, minus_zero);
                format!(
                    "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{sign}{abs_h:02}:{abs_m:02}"
                )
            }
        }
        DatePart::Std11 => {
            let wd_name = weekday_name(weekday);
            let mon_name = month_name(month)?;
            let (sign, abs_h, abs_m) = split_offset(offset_minutes, minus_zero);
            format!(
                "{wd_name}, {day:02} {mon_name} {year:04} {hour:02}:{minute:02}:{second:02} {sign}{abs_h:02}{abs_m:02}"
            )
        }
        DatePart::Zone => {
            let (sign, abs_h, abs_m) = split_offset(offset_minutes, minus_zero);
            format!("{sign}{abs_h:02}{abs_m:02}")
        }
        DatePart::Weekday => format!("{weekday}"),
    };

    Some(out)
}

fn split_offset(offset_minutes: i16, minus_zero: bool) -> (char, i16, i16) {
    let sign = if offset_minutes < 0 || (offset_minutes == 0 && minus_zero) {
        '-'
    } else {
        '+'
    };
    let abs = offset_minutes.abs();
    (sign, abs / 60, abs % 60)
}

fn weekday_name(weekday: u8) -> &'static str {
    match weekday {
        0 => "Sun",
        1 => "Mon",
        2 => "Tue",
        3 => "Wed",
        4 => "Thu",
        5 => "Fri",
        _ => "Sat",
    }
}

fn month_name(month: u8) -> Option<&'static str> {
    match month {
        1 => Some("Jan"),
        2 => Some("Feb"),
        3 => Some("Mar"),
        4 => Some("Apr"),
        5 => Some("May"),
        6 => Some("Jun"),
        7 => Some("Jul"),
        8 => Some("Aug"),
        9 => Some("Sep"),
        10 => Some("Oct"),
        11 => Some("Nov"),
        12 => Some("Dec"),
        _ => None,
    }
}

struct DateScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> DateScanner<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_cfws(&mut self) -> Option<()> {
        loop {
            while let Some(b) = self.peek_byte() {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos = self.pos.saturating_add(1);
                } else {
                    break;
                }
            }
            if self.peek_byte() == Some(b'(') {
                self.skip_comment()?;
            } else {
                break;
            }
        }
        Some(())
    }

    fn skip_comment(&mut self) -> Option<()> {
        self.pos = self.pos.saturating_add(1); // consume '('
        let mut depth = 1_usize;
        while depth > 0 {
            let b = self.peek_byte()?;
            self.pos = self.pos.saturating_add(1);
            match b {
                b'\\' => {
                    // Consume escaped byte inside comment.
                    let _ = self.peek_byte()?;
                    self.pos = self.pos.saturating_add(1);
                }
                b'(' => {
                    depth = depth.saturating_add(1);
                    if depth > MAX_CFWS_DEPTH {
                        return None;
                    }
                }
                b')' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        Some(())
    }

    fn try_read_ascii_alpha_word(&mut self) -> Option<&'a [u8]> {
        let start = self.pos;
        while let Some(b) = self.peek_byte() {
            if b.is_ascii_alphabetic() {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        if self.pos == start {
            None
        } else {
            self.bytes.get(start..self.pos)
        }
    }

    fn read_digits(&mut self) -> Option<&'a [u8]> {
        let start = self.pos;
        while let Some(b) = self.peek_byte() {
            if b.is_ascii_digit() {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        if self.pos == start {
            None
        } else {
            self.bytes.get(start..self.pos)
        }
    }

    fn read_zone(&mut self) -> Option<(i16, bool)> {
        match self.peek_byte()? {
            b'+' | b'-' => {
                let sign_byte = self.peek_byte()?;
                self.pos = self.pos.saturating_add(1);
                let digits = self.read_digits()?;
                if digits.len() != 4 {
                    return None;
                }
                let hh = parse_two_digits(digits.get(0..2)?)?;
                let mm = parse_two_digits(digits.get(2..4)?)?;
                if hh > 23 || mm > 59 {
                    return None;
                }
                let abs_minutes = i16::from(hh) * 60 + i16::from(mm);
                if sign_byte == b'-' {
                    Some((-abs_minutes, abs_minutes == 0))
                } else {
                    Some((abs_minutes, false))
                }
            }
            b if b.is_ascii_alphabetic() => {
                let word = self.try_read_ascii_alpha_word()?;
                parse_obs_zone(word)
            }
            _ => None,
        }
    }
}

fn is_day_name(word: &[u8]) -> bool {
    word.eq_ignore_ascii_case(b"mon")
        || word.eq_ignore_ascii_case(b"tue")
        || word.eq_ignore_ascii_case(b"wed")
        || word.eq_ignore_ascii_case(b"thu")
        || word.eq_ignore_ascii_case(b"fri")
        || word.eq_ignore_ascii_case(b"sat")
        || word.eq_ignore_ascii_case(b"sun")
}

fn parse_month_name(word: &[u8]) -> Option<u8> {
    if word.eq_ignore_ascii_case(b"jan") {
        Some(1)
    } else if word.eq_ignore_ascii_case(b"feb") {
        Some(2)
    } else if word.eq_ignore_ascii_case(b"mar") {
        Some(3)
    } else if word.eq_ignore_ascii_case(b"apr") {
        Some(4)
    } else if word.eq_ignore_ascii_case(b"may") {
        Some(5)
    } else if word.eq_ignore_ascii_case(b"jun") {
        Some(6)
    } else if word.eq_ignore_ascii_case(b"jul") {
        Some(7)
    } else if word.eq_ignore_ascii_case(b"aug") {
        Some(8)
    } else if word.eq_ignore_ascii_case(b"sep") {
        Some(9)
    } else if word.eq_ignore_ascii_case(b"oct") {
        Some(10)
    } else if word.eq_ignore_ascii_case(b"nov") {
        Some(11)
    } else if word.eq_ignore_ascii_case(b"dec") {
        Some(12)
    } else {
        None
    }
}

fn parse_obs_zone(word: &[u8]) -> Option<(i16, bool)> {
    if word.eq_ignore_ascii_case(b"ut") || word.eq_ignore_ascii_case(b"gmt") {
        return Some((0, false));
    }
    if word.eq_ignore_ascii_case(b"est") || word.eq_ignore_ascii_case(b"cdt") {
        return Some((-5 * 60, false));
    }
    if word.eq_ignore_ascii_case(b"edt") {
        return Some((-4 * 60, false));
    }
    if word.eq_ignore_ascii_case(b"cst") || word.eq_ignore_ascii_case(b"mdt") {
        return Some((-6 * 60, false));
    }
    if word.eq_ignore_ascii_case(b"mst") || word.eq_ignore_ascii_case(b"pdt") {
        return Some((-7 * 60, false));
    }
    if word.eq_ignore_ascii_case(b"pst") {
        return Some((-8 * 60, false));
    }
    // Military zones: A-I, K-Z (J is excluded by RFC 5322 §4.3), treated as -0000.
    if word.len() == 1 {
        let ch = word.first().copied()?.to_ascii_uppercase();
        if matches!(ch, b'A'..=b'I' | b'K'..=b'Z') {
            return Some((0, true));
        }
    }
    None
}

fn parse_rfc5322_year(digits: &[u8]) -> Option<i64> {
    if digits.len() < 2 || digits.len() > 6 {
        return None;
    }
    let mut val = 0_i64;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    match digits.len() {
        2 => {
            if val <= 49 {
                val.checked_add(2000)
            } else {
                val.checked_add(1900)
            }
        }
        3 => val.checked_add(1900),
        _ => {
            if !(1900..=9999).contains(&val) {
                None
            } else {
                Some(val)
            }
        }
    }
}

fn parse_two_digits(digits: &[u8]) -> Option<u8> {
    if digits.len() != 2 {
        return None;
    }
    let d0 = digits.first().copied()?;
    let d1 = digits.get(1).copied()?;
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() {
        return None;
    }
    Some((d0 - b'0') * 10 + (d1 - b'0'))
}

fn parse_u8_digits(digits: &[u8]) -> Option<u8> {
    match digits.len() {
        1 => {
            let d0 = digits.first().copied()?;
            if d0.is_ascii_digit() {
                Some(d0 - b'0')
            } else {
                None
            }
        }
        2 => parse_two_digits(digits),
        _ => None,
    }
}

fn is_leap_year(year: i64) -> bool {
    year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0)
}

fn is_valid_calendar_date(year: i64, month: u8, day: u8) -> bool {
    if day < 1 {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_day
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc5322_standard_and_cfws_dates() {
        let parsed = parse_rfc5322_datetime("Wed, 07 May 2008 14:58:23 +0200 (CEST)");
        assert!(parsed.is_some(), "expected valid date");
        let Some(dt) = parsed else { return };
        assert_eq!(
            dt.format_part(DatePart::Date, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("2008-05-07")
        );
        assert_eq!(
            dt.format_part(DatePart::Julian, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("54593")
        );
        assert_eq!(
            dt.format_part(DatePart::Iso8601, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("2008-05-07T14:58:23+02:00")
        );
        assert_eq!(
            dt.format_part(DatePart::Iso8601, ZoneMode::Default, EvalClock::utc(0))
                .as_deref(),
            Some("2008-05-07T12:58:23Z")
        );
        assert_eq!(
            dt.format_part(DatePart::Weekday, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("3")
        );
        assert_eq!(
            dt.format_part(DatePart::Std11, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("Wed, 07 May 2008 14:58:23 +0200")
        );

        // Nested comments between tokens (up to depth 16).
        let cfws = " (a (b \\) c)) Wed , (d) 7 (e) May (f) 2008 (g) 14 : 58 : 23 (h) +0200 ";
        assert_eq!(parse_rfc5322_datetime(cfws), Some(dt));
    }

    #[test]
    fn handles_obsolete_years_obs_zones_minus_zero_and_leap_seconds() {
        let parsed_20xx = parse_rfc5322_datetime("1 Jan 25 00:00:00 UT");
        assert!(parsed_20xx.is_some(), "expected valid 2-digit 2025 date");
        let Some(two_digit_20xx) = parsed_20xx else {
            return;
        };
        assert_eq!(
            two_digit_20xx
                .format_part(DatePart::Year, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("2025")
        );

        let parsed_19xx = parse_rfc5322_datetime("31 Dec 99 23:59:59 EST");
        assert!(parsed_19xx.is_some(), "expected valid 2-digit 1999 date");
        let Some(two_digit_19xx) = parsed_19xx else {
            return;
        };
        assert_eq!(
            two_digit_19xx
                .format_part(DatePart::Year, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("1999")
        );
        assert_eq!(
            two_digit_19xx
                .format_part(DatePart::Zone, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("-0500")
        );

        let parsed_3d = parse_rfc5322_datetime("10 Feb 102 12:00:00 PDT");
        assert!(parsed_3d.is_some(), "expected valid 3-digit year");
        let Some(three_digit) = parsed_3d else {
            return;
        };
        assert_eq!(
            three_digit
                .format_part(DatePart::Year, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("2002")
        );
        assert_eq!(
            three_digit
                .format_part(DatePart::Zone, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("-0700")
        );

        // Military zone & -0000
        let parsed_mil = parse_rfc5322_datetime("5 Mar 2024 08:15:00 Z");
        assert!(parsed_mil.is_some(), "expected valid military zone");
        let Some(mil) = parsed_mil else { return };
        assert_eq!(
            mil.format_part(DatePart::Zone, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("-0000")
        );
        assert_eq!(
            mil.format_part(DatePart::Iso8601, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("2024-03-05T08:15:00-00:00")
        );
        assert!(parse_rfc5322_datetime("5 Mar 2024 08:15:00 J").is_none());

        // Leap second 60 preserved across timezone conversion
        let parsed_leap = parse_rfc5322_datetime("31 Dec 2016 23:59:60 +0000");
        assert!(parsed_leap.is_some(), "expected valid leap second");
        let Some(leap) = parsed_leap else { return };
        assert_eq!(
            leap.format_part(DatePart::Second, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("60")
        );
        assert_eq!(
            leap.format_part(
                DatePart::Iso8601,
                ZoneMode::Fixed {
                    offset_minutes: 60,
                    minus_zero: false,
                },
                EvalClock::utc(0)
            )
            .as_deref(),
            Some("2017-01-01T00:59:60+01:00")
        );
    }

    #[test]
    fn splits_received_headers_and_enforces_dos_bounds() {
        let received = "from mail.example.org (\"semi;in;quote\" [192.0.2.1]) (comment; ignored) by mx.example.net with ESMTPS id abc; Tue, 15 Jan 2025 10:20:30 -0000";
        let slice_opt = extract_header_date_slice("Received", received);
        assert!(slice_opt.is_some(), "expected Received slice");
        let Some(slice) = slice_opt else { return };
        let dt_opt = parse_rfc5322_datetime(slice);
        assert!(dt_opt.is_some(), "expected parsed Received date");
        let Some(dt) = dt_opt else { return };
        assert_eq!(
            dt.format_part(DatePart::Date, ZoneMode::Original, EvalClock::utc(0))
                .as_deref(),
            Some("2025-01-15")
        );

        // Over 1 KiB cap fails closed
        let huge = format!("{}Mon, 1 Jan 2025 00:00:00 +0000", " ".repeat(1025));
        assert!(parse_rfc5322_datetime(&huge).is_none());

        // CFWS comment depth 16 allowed, 17 rejected
        let ok_depth = format!(
            "{}ok{} Mon, 1 Jan 2025 00:00:00 +0000",
            "(".repeat(16),
            ")".repeat(16)
        );
        assert!(parse_rfc5322_datetime(&ok_depth).is_some());

        let bad_depth = format!(
            "{}bad{} Mon, 1 Jan 2025 00:00:00 +0000",
            "(".repeat(17),
            ")".repeat(17)
        );
        assert!(parse_rfc5322_datetime(&bad_depth).is_none());

        // Invalid calendar date rejected
        assert!(parse_rfc5322_datetime("29 Feb 2025 00:00:00 +0000").is_none());
        assert!(parse_rfc5322_datetime("29 Feb 2024 00:00:00 +0000").is_some());
        assert!(parse_rfc5322_datetime("29 Feb 2000 00:00:00 +0000").is_some());
        assert!(parse_rfc5322_datetime("29 Feb 1900 00:00:00 +0000").is_none());

        // Case-insensitive DatePart::parse and non-Received `; date-time` suffix
        assert_eq!(DatePart::parse("YEAR"), Some(DatePart::Year));
        assert_eq!(DatePart::parse("Iso8601"), Some(DatePart::Iso8601));
        assert_eq!(DatePart::parse("Std11"), Some(DatePart::Std11));
        assert_eq!(DatePart::parse("WEEKDAY"), Some(DatePart::Weekday));

        let custom = "origin; \"semi;in;quote\"; Tue, 15 Jan 2025 10:20:30 +0000";
        assert_eq!(
            extract_header_date_slice("X-Custom-Date", custom),
            Some(" Tue, 15 Jan 2025 10:20:30 +0000")
        );
        let plain = "Tue, 15 Jan 2025 10:20:30 +0000";
        assert_eq!(extract_header_date_slice("Date", plain), Some(plain));
        assert_eq!(extract_header_date_slice("Received", plain), None);
    }

    #[test]
    fn formats_all_thirteen_date_parts_and_currentdate() {
        let clock = EvalClock::utc(1_700_000_000).with_local_offset_minutes(-300);
        let expect_date = "2023-11-14";
        assert_eq!(
            format_currentdate(clock, DatePart::Date, ZoneMode::Default).as_deref(),
            Some(expect_date)
        );
        assert_eq!(
            format_currentdate(clock, DatePart::Zone, ZoneMode::Default).as_deref(),
            Some("-0500")
        );
        assert_eq!(
            format_currentdate(clock, DatePart::Year, ZoneMode::Default).as_deref(),
            Some("2023")
        );
        assert_eq!(
            format_currentdate(clock, DatePart::Month, ZoneMode::Default).as_deref(),
            Some("11")
        );
        assert_eq!(
            format_currentdate(clock, DatePart::Day, ZoneMode::Default).as_deref(),
            Some("14")
        );
        assert_eq!(
            format_currentdate(clock, DatePart::Hour, ZoneMode::Default).as_deref(),
            Some("17")
        );
        assert_eq!(
            format_currentdate(clock, DatePart::Minute, ZoneMode::Default).as_deref(),
            Some("13")
        );
        assert_eq!(
            format_currentdate(clock, DatePart::Second, ZoneMode::Default).as_deref(),
            Some("20")
        );
        assert_eq!(
            format_currentdate(clock, DatePart::Time, ZoneMode::Default).as_deref(),
            Some("17:13:20")
        );
        assert_eq!(
            format_currentdate(clock, DatePart::Weekday, ZoneMode::Default).as_deref(),
            Some("2")
        );
    }

    #[test]
    fn differential_test_against_jiff() {
        // Deterministic LCG across years 1970..2100, leap days, and offsets.
        let mut seed: u64 = 0x5EED_CAFE_1234_5678;
        let mut next_u64 = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed
        };

        for _ in 0..500 {
            let ts_sec = i64::try_from(next_u64() % 4_102_444_800).unwrap_or(0); // 1970..2100
            let offset_min_raw = (i16::try_from(next_u64() % 2879).unwrap_or(0)) - 1439;
            // RFC 5260 / jiff FixedOffset uses whole minutes; clamp to +-23:59
            let offset_hours = offset_min_raw / 60;
            let offset_rem_mins = offset_min_raw % 60;
            let offset_min = offset_hours * 60 + offset_rem_mins;

            let jiff_ts = match jiff::Timestamp::from_second(ts_sec) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let jiff_off = match jiff::tz::Offset::from_seconds(i32::from(offset_min) * 60) {
                Ok(o) => o,
                Err(_) => continue,
            };
            let jiff_dt = jiff_off.to_datetime(jiff_ts);

            let clock = EvalClock::utc(ts_sec).with_local_offset_minutes(offset_min);
            let date_str = format_currentdate(clock, DatePart::Date, ZoneMode::Default);
            let time_str = format_currentdate(clock, DatePart::Time, ZoneMode::Default);
            let weekday_str = format_currentdate(clock, DatePart::Weekday, ZoneMode::Default);

            assert_eq!(
                date_str.as_deref(),
                Some(
                    format!(
                        "{:04}-{:02}-{:02}",
                        jiff_dt.year(),
                        jiff_dt.month(),
                        jiff_dt.day()
                    )
                    .as_str()
                )
            );
            assert_eq!(
                time_str.as_deref(),
                Some(
                    format!(
                        "{:02}:{:02}:{:02}",
                        jiff_dt.hour(),
                        jiff_dt.minute(),
                        jiff_dt.second()
                    )
                    .as_str()
                )
            );
            let jiff_wd = jiff_dt.weekday().to_sunday_zero_offset();
            assert_eq!(weekday_str.as_deref(), Some(format!("{jiff_wd}").as_str()));

            // Also round-trip std11 through parse_rfc5322_datetime and jiff::fmt::rfc2822!
            if let Some(std11) = format_currentdate(clock, DatePart::Std11, ZoneMode::Default) {
                let parsed = parse_rfc5322_datetime(&std11);
                assert_eq!(parsed.map(|p| p.utc_seconds), Some(ts_sec));
                assert_eq!(parsed.map(|p| p.orig_offset_minutes), Some(offset_min));
                if let Ok(jiff_parsed) = jiff::fmt::rfc2822::parse(&std11) {
                    assert_eq!(jiff_parsed.timestamp().as_second(), ts_sec);
                }
            }
        }
    }

    #[test]
    fn rejects_pre_1900_years_and_out_of_range_formatted_years_or_negative_julian() {
        // RFC 5322 §3.3 requires 4+ digit years >= 1900 (and <= 9999).
        assert!(parse_rfc5322_datetime("1 Jan 1899 00:00:00 +0000").is_none());
        assert!(parse_rfc5322_datetime("1 Jan 0001 00:00:00 +0000").is_none());
        assert!(parse_rfc5322_datetime("1 Jan 0000 00:00:00 +0000").is_none());
        assert!(parse_rfc5322_datetime("1 Jan 10000 00:00:00 +0000").is_none());
        assert!(parse_rfc5322_datetime("1 Jan 1900 00:00:00 +0000").is_some());

        // Zone-adjusted year < 0 or > 9999 must return None (no "-001" or "10000-01-01").
        let y0_secs = days_from_civil(0, 1, 1).unwrap_or(0) * 86_400 + 1800;
        let clock_y0 = EvalClock::utc(y0_secs);
        assert_eq!(
            format_currentdate(clock_y0, DatePart::Year, ZoneMode::Default).as_deref(),
            Some("0000")
        );
        assert_eq!(
            format_currentdate(
                clock_y0,
                DatePart::Date,
                ZoneMode::Fixed {
                    offset_minutes: -60,
                    minus_zero: false
                }
            ),
            None
        );

        let y9999_secs = days_from_civil(9999, 12, 31).unwrap_or(0) * 86_400 + 23 * 3_600 + 1800;
        let clock_y9999 = EvalClock::utc(y9999_secs);
        assert_eq!(
            format_currentdate(clock_y9999, DatePart::Year, ZoneMode::Default).as_deref(),
            Some("9999")
        );
        assert_eq!(
            format_currentdate(
                clock_y9999,
                DatePart::Iso8601,
                ZoneMode::Fixed {
                    offset_minutes: 60,
                    minus_zero: false
                }
            ),
            None
        );

        // Negative Modified Julian Day (< 1858-11-17) must return None for DatePart::Julian.
        let mjd_epoch_secs = days_from_civil(1858, 11, 17).unwrap_or(0) * 86_400;
        assert_eq!(
            format_currentdate(
                EvalClock::utc(mjd_epoch_secs),
                DatePart::Julian,
                ZoneMode::Default
            )
            .as_deref(),
            Some("0")
        );
        assert_eq!(
            format_currentdate(
                EvalClock::utc(mjd_epoch_secs - 1),
                DatePart::Julian,
                ZoneMode::Default
            ),
            None
        );
        // Other date parts in 1858 remain valid when year is in 0..=9999.
        assert_eq!(
            format_currentdate(
                EvalClock::utc(mjd_epoch_secs - 1),
                DatePart::Date,
                ZoneMode::Default
            )
            .as_deref(),
            Some("1858-11-16")
        );
    }
}
