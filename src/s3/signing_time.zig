//! The time of a signature, `YYYYMMDDTHHMMSSZ` in UTC, from the seconds since the Unix epoch that the
//! caller gives (CLAUDE.md non-negotiable 3).
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("constants.zig");

const timestamp_len = constants.protocol.timestamp_len;

const calendar = constants.calendar;

const Date = struct { year: u64, month: u64, day: u64 };

/// Writes the timestamp of `unix_seconds`, which the caller holds below `unix_seconds_end`.
pub fn write(timestamp: *[timestamp_len]u8, unix_seconds: u64) void {
    assert(unix_seconds < constants.protocol.unix_seconds_end);
    const date = date_of(unix_seconds / calendar.seconds_per_day);
    const day_seconds = unix_seconds % calendar.seconds_per_day;
    const written = std.fmt.bufPrint(timestamp, "{d:0>4}{d:0>2}{d:0>2}T{d:0>2}{d:0>2}{d:0>2}Z", .{
        date.year,
        date.month,
        date.day,
        day_seconds / calendar.seconds_per_hour,
        day_seconds % calendar.seconds_per_hour / calendar.seconds_per_minute,
        day_seconds % calendar.seconds_per_minute,
    }) catch unreachable;
    assert(written.len == timestamp_len);
}

/// The date `days` after 1970-01-01, by `civil_from_days` of Howard Hinnant's "chrono-Compatible
/// Low-Level Date Algorithms".
fn date_of(days: u64) Date {
    const shifted = days + calendar.days_to_epoch;
    const era = shifted / calendar.days_per_era;
    const era_day = shifted % calendar.days_per_era;
    const leap_days = era_day / (calendar.days_per_4_years - 1) - era_day / calendar.days_per_100_years + era_day / (calendar.days_per_era - 1);
    const era_year = (era_day - leap_days) / calendar.days_per_year;
    const year_day = era_day - (calendar.days_per_year * era_year + era_year / calendar.years_per_leap_day - era_year / calendar.years_per_century);
    const month_index = (calendar.months_repeated * year_day + calendar.month_rounding) / calendar.days_per_5_months;
    const day = year_day - (calendar.days_per_5_months * month_index + calendar.month_rounding) / calendar.months_repeated + 1;
    const next_year = month_index >= calendar.months_to_january;
    const month = month_index + calendar.first_month - (if (next_year) @as(u64, calendar.months_per_year) else 0);
    assert(month >= 1 and month <= calendar.months_per_year);
    return .{ .year = era * calendar.years_per_era + era_year + @intFromBool(next_year), .month = month, .day = day };
}

const testing = std.testing;

// Python's `datetime` in UTC computed each expected text.
test "the leap years, the ends of a day and the last year of four digits" {
    const cases = [_]struct { u64, []const u8 }{
        .{ 0, "19700101T000000Z" },             .{ 86_399, "19700101T235959Z" },
        .{ 946_684_799, "19991231T235959Z" },   .{ 951_782_400, "20000229T000000Z" },
        .{ 1_440_938_160, "20150830T123600Z" }, .{ 1_709_251_199, "20240229T235959Z" },
        .{ 1_709_251_200, "20240301T000000Z" }, .{ 4_107_456_000, "21000228T000000Z" },
        .{ 4_107_542_400, "21000301T000000Z" }, .{ constants.protocol.unix_seconds_end - 1, "99991231T235959Z" },
    };
    for (cases) |case| {
        var timestamp: [timestamp_len]u8 = undefined;
        write(&timestamp, case[0]);
        try testing.expectEqualStrings(case[1], &timestamp);
    }
}
