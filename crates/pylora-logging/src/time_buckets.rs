//! Calendar grouping and human-readable labels for session timestamps.
//!
//! Pure civil-date arithmetic (Howard Hinnant's `civil_from_days`, shared with
//! [`crate::store::utc_datetime`]) so the logging crate needs no date library.
//! All calculations are UTC and every function is a pure function of its
//! arguments, which keeps bucketing deterministic and testable.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::store::utc_datetime;

/// Seconds in one civil day.
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
/// Days in one civil week.
const DAYS_PER_WEEK: i64 = 7;
/// Month abbreviations indexed by `month - 1`.
const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Coarse age bucket used to group logged sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeBucket {
    /// Same UTC calendar day as "now".
    Today,
    /// Earlier than today, but inside the current Monday..Sunday week.
    ThisWeek,
    /// Inside the Monday..Sunday week before the current one.
    LastWeek,
    /// Earlier than last week, but in the current calendar month.
    ThisMonth,
    /// In the calendar month before the current one.
    LastMonth,
    /// Anything else.
    Older,
}

impl TimeBucket {
    /// Every bucket from newest to oldest, for rendering group headers.
    pub const ALL: [Self; 6] = [
        Self::Today,
        Self::ThisWeek,
        Self::LastWeek,
        Self::ThisMonth,
        Self::LastMonth,
        Self::Older,
    ];

    /// Human-readable group heading.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Today => "Today",
            Self::ThisWeek => "This Week",
            Self::LastWeek => "Last Week",
            Self::ThisMonth => "This Month",
            Self::LastMonth => "Last Month",
            Self::Older => "Older",
        }
    }
}

/// Current wall-clock time in seconds since the Unix epoch.
///
/// Returns `0` for a clock before the epoch so callers never panic.
#[must_use]
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Classify `timestamp_unix` relative to `now_unix`.
///
/// Weeks are ISO weeks (Monday..Sunday) and months are UTC calendar months, so
/// a session from 1 January lands in `LastMonth` when "now" is in February.
#[must_use]
pub fn classify_time_bucket(timestamp_unix: u64, now_unix: u64) -> TimeBucket {
    let days = civil_days(timestamp_unix);
    let now_days = civil_days(now_unix);
    if days == now_days {
        return TimeBucket::Today;
    }

    let week = week_start(days);
    let now_week = week_start(now_days);
    if week == now_week {
        return TimeBucket::ThisWeek;
    }
    if week == now_week - DAYS_PER_WEEK {
        return TimeBucket::LastWeek;
    }

    let (year, month, ..) = utc_datetime(timestamp_unix);
    let (now_year, now_month, ..) = utc_datetime(now_unix);
    if year == now_year && month == now_month {
        return TimeBucket::ThisMonth;
    }
    // January's previous month is December of the previous year.
    let previous_month = if now_month == 1 {
        (now_year.saturating_sub(1), 12)
    } else {
        (now_year, now_month - 1)
    };
    if (year, month) == previous_month {
        return TimeBucket::LastMonth;
    }
    TimeBucket::Older
}

/// Format `timestamp_unix` relative to `now_unix`, e.g. `"Today, 14:05"`.
///
/// Days are shown without a leading zero; the year only appears when it differs
/// from "now"'s year.
#[must_use]
pub fn format_human_timestamp(timestamp_unix: u64, now_unix: u64) -> String {
    let day_delta = civil_days(now_unix) - civil_days(timestamp_unix);
    let (year, month, day, hour, minute, _) = utc_datetime(timestamp_unix);
    let now_year = utc_datetime(now_unix).0;

    let date = if day_delta == 0 {
        "Today".to_owned()
    } else if day_delta == 1 {
        "Yesterday".to_owned()
    } else if year == now_year {
        format!("{day} {}", month_name(month))
    } else {
        format!("{day} {} {year}", month_name(month))
    };
    format!("{date}, {hour:02}:{minute:02}")
}

/// Days since the Unix epoch for `timestamp_unix`.
fn civil_days(timestamp_unix: u64) -> i64 {
    (timestamp_unix / SECONDS_PER_DAY) as i64
}

/// Monday-based weekday index (`Monday = 0`) for a day count.
fn weekday_index(days: i64) -> i64 {
    // 1970-01-01 (day 0) was a Thursday, which is index 3.
    (days + 3).rem_euclid(DAYS_PER_WEEK)
}

/// Day count of the Monday that starts `days`' week.
fn week_start(days: i64) -> i64 {
    days - weekday_index(days)
}

/// Abbreviation of `month` (`1..=12`), clamped so an out-of-range value cannot
/// panic.
fn month_name(month: u8) -> &'static str {
    let index = usize::from(month.saturating_sub(1)).min(MONTH_NAMES.len() - 1);
    MONTH_NAMES[index]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wednesday, 2024-12-11 14:05:00 UTC.
    const NOW: u64 = 1_733_925_900;
    /// Monday, 2024-12-09 00:00:00 UTC: start of `NOW`'s week.
    const THIS_WEEK_MONDAY: u64 = 1_733_702_400;
    /// Thursday, 2024-12-05 12:00:00 UTC: previous Mon..Sun week, same month.
    const LAST_WEEK: u64 = 1_733_400_000;
    /// Sunday, 2024-12-01 12:00:00 UTC: before last week, same month.
    const THIS_MONTH: u64 = 1_733_054_400;
    /// Sunday, 2023-11-12 09:30:00 UTC: the previous calendar year.
    const LAST_YEAR: u64 = 1_699_781_400;
    /// Start of `NOW`'s UTC day: 2024-12-11 00:00:00.
    const TODAY_START: u64 = 1_733_875_200;

    #[test]
    fn bucket_labels_are_stable() {
        assert_eq!(TimeBucket::ALL.len(), 6);
        assert_eq!(
            TimeBucket::ALL.map(TimeBucket::label),
            [
                "Today",
                "This Week",
                "Last Week",
                "This Month",
                "Last Month",
                "Older",
            ]
        );
    }

    #[test]
    fn today_is_the_same_calendar_day() {
        assert_eq!(classify_time_bucket(1_733_909_400, NOW), TimeBucket::Today);
        // Start and end of the same UTC day still classify as today.
        assert_eq!(classify_time_bucket(TODAY_START, NOW), TimeBucket::Today);
        assert_eq!(
            classify_time_bucket(TODAY_START + 86_399, NOW),
            TimeBucket::Today
        );
    }

    #[test]
    fn yesterday_is_in_this_week_but_not_today() {
        assert_eq!(
            classify_time_bucket(1_733_875_140, NOW),
            TimeBucket::ThisWeek
        );
    }

    #[test]
    fn this_week_covers_monday_through_sunday() {
        assert_eq!(
            classify_time_bucket(THIS_WEEK_MONDAY, NOW),
            TimeBucket::ThisWeek
        );
        assert_eq!(
            classify_time_bucket(1_734_307_140, NOW),
            TimeBucket::ThisWeek
        );
    }

    #[test]
    fn last_week_covers_the_previous_monday_to_sunday() {
        assert_eq!(classify_time_bucket(LAST_WEEK, NOW), TimeBucket::LastWeek);
        // Monday, 2024-12-02 00:00:00 UTC: first day of the previous week.
        assert_eq!(
            classify_time_bucket(1_733_097_600, NOW),
            TimeBucket::LastWeek
        );
        // Sunday, 2024-12-08 23:59:00 UTC: last day of the previous week.
        assert_eq!(
            classify_time_bucket(1_733_702_340, NOW),
            TimeBucket::LastWeek
        );
    }

    #[test]
    fn this_month_precedes_last_week_but_is_not_a_week_ago() {
        assert_eq!(classify_time_bucket(THIS_MONTH, NOW), TimeBucket::ThisMonth);
    }

    #[test]
    fn last_month_handles_plain_and_january_rollover() {
        // Wednesday, 2024-11-20 12:00:00 UTC, same year as `NOW`.
        assert_eq!(
            classify_time_bucket(1_732_104_000, NOW),
            TimeBucket::LastMonth
        );

        // Wednesday, 2025-01-15 12:00:00 UTC with a December 2024 session:
        // January of a new year looks back to December of the previous year.
        let january = 1_736_942_400;
        let december = 1_734_696_000;
        assert_eq!(
            classify_time_bucket(december, january),
            TimeBucket::LastMonth
        );
    }

    #[test]
    fn older_covers_earlier_months_and_years() {
        // Saturday, 2024-06-01 12:00:00 UTC.
        assert_eq!(classify_time_bucket(1_717_243_200, NOW), TimeBucket::Older);
        assert_eq!(classify_time_bucket(LAST_YEAR, NOW), TimeBucket::Older);
    }

    #[test]
    fn leap_day_is_classified_by_its_real_date() {
        // Thursday, 2024-02-29 12:00:00 UTC, with "now" on 2024-03-05.
        let leap_day = 1_709_208_000;
        let now = 1_709_640_000;
        assert_eq!(classify_time_bucket(leap_day, now), TimeBucket::LastWeek);
        assert_eq!(format_human_timestamp(leap_day, now), "29 Feb, 12:00");
        // Day arithmetic across the leap day stays exact.
        assert_eq!(
            classify_time_bucket(leap_day, leap_day + SECONDS_PER_DAY),
            TimeBucket::ThisWeek
        );
    }

    #[test]
    fn human_timestamps_render_today_and_yesterday() {
        assert_eq!(format_human_timestamp(1_733_909_400, NOW), "Today, 09:30");
        assert_eq!(
            format_human_timestamp(1_733_839_500, NOW),
            "Yesterday, 14:05"
        );
        assert_eq!(
            format_human_timestamp(1_733_706_061, 1_733_706_061),
            "Today, 01:01"
        );
        assert_eq!(
            format_human_timestamp(THIS_WEEK_MONDAY, 1_733_706_061),
            "Today, 00:00"
        );
    }

    #[test]
    fn human_timestamps_omit_the_year_within_it() {
        assert_eq!(format_human_timestamp(1_733_753_100, NOW), "9 Dec, 14:05");
    }

    #[test]
    fn human_timestamps_include_the_year_for_older_dates() {
        assert_eq!(format_human_timestamp(LAST_YEAR, NOW), "12 Nov 2023, 09:30");
    }

    #[test]
    fn current_unix_secs_is_plausible() {
        let now = current_unix_secs();
        // Later than 2024-01-01 and before the year 3000: not pinned to a clock.
        assert!(now > 1_704_067_200, "{now}");
        assert!(now < 32_503_680_000, "{now}");
        assert_eq!(classify_time_bucket(now, now), TimeBucket::Today);
    }
}
