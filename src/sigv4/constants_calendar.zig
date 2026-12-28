//! The Gregorian calendar, for the time of a signature.
//! `constants.zig` exports this file as `calendar`.
const assert = @import("std").debug.assert;

pub const seconds_per_minute = 60;
const minutes_per_hour = 60;
const hours_per_day = 24;
pub const seconds_per_hour = minutes_per_hour * seconds_per_minute;
pub const seconds_per_day = hours_per_day * seconds_per_hour;

/// A leap day is in each fourth year, and in no hundredth year but each four hundredth.
pub const years_per_leap_day = 4;
pub const years_per_century = 100;
/// The years after which the calendar's days repeat.
pub const years_per_era = 400;
pub const days_per_year = 365;
pub const days_per_4_years = years_per_leap_day * days_per_year + 1;
pub const days_per_100_years = years_per_century / years_per_leap_day * days_per_4_years - 1;
pub const days_per_era = years_per_era / years_per_century * days_per_100_years + 1;

// `signing_time.zig` counts a year from 1 March, so a leap day is the last day of its year.

/// The days from 1 March of the year 0 to 1 January 1970.
pub const days_to_epoch = 719_468;
pub const months_per_year = 12;
/// The month where such a year starts, and its months before January.
pub const first_month = 3;
pub const months_to_january = 10;
/// The lengths of the five months from March to July repeat from August to December. Together they
/// have 153 days.
pub const months_repeated = 5;
pub const days_per_5_months = 153;
/// What the division of a day by the mean length of a month needs, to end each month at its last day.
pub const month_rounding = 2;

comptime {
    assert(days_per_era == 146_097);
    assert(days_per_5_months == 31 + 30 + 31 + 30 + 31);
}
