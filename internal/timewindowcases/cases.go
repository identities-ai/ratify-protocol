// Package timewindowcases is the shared case table behind the cross-SDK
// time_window vectors: the v1 fixtures testvectors/v1/constraint_time_window_*.json
// (cmd/ratify-testvectors) and the time_window_* cases of
// testvectors/v2/verifier-ordering.json (internal/v2vectors).
//
// Every instant is in a year whose rules for the zone are the same in every
// IANA release from 2024a through the pinned 2025c (SPEC-v2 §5.2), so a v1
// verifier reading another release reaches the same verdict. Neither v1 nor
// v2 time_window has a day-of-week member; the day cases pin local days that
// differ from the UTC day, where only the local minute of day counts.
package timewindowcases

// Case is one time_window evaluation.
type Case struct {
	// Name is the vector suffix: constraint_time_window_<Name> in v1 and
	// time_window_<Name> in v2.
	Name        string
	Description string
	TZ          string
	Start, End  string
	// Now is the evaluation instant in Unix seconds.
	Now int64
	// Allowed is the verdict for a zone in the database.
	Allowed bool
	// UnknownZone marks a tz that is not an IANA zone name: v1 denies with
	// "unknown timezone", v2 is constraint_unverifiable.
	UnknownZone bool
	// AllowValidUntil is the v2 allow horizon of an allowed case (SPEC-v2
	// §5.2): the instant local minute end+1 begins under the current UTC
	// offset, capped at the next offset change.
	AllowValidUntil int64
	// V1Only marks a tz spelling that the v2 constraint grammar rejects as
	// malformed before evaluation, so it has no v2 time_window case.
	V1Only bool
}

// Cases is the shared table. Instants are written as Unix seconds with the
// UTC and local times in the description.
var Cases = []Case{
	// DST start: the local clock skips forward, and the skipped minutes
	// never occur.
	{Name: "dst_start_new_york_before_gap", TZ: "America/New_York", Start: "01:00", End: "02:30", Now: 1772953140, Allowed: true, AllowValidUntil: 1772953200,
		Description: "2026-03-08T06:59:00Z is 01:59 EST, inside 01:00-02:30; the window would end at 02:31 EST but is capped at the spring-forward instant 07:00:00Z"},
	{Name: "dst_start_new_york_gap_skipped", TZ: "America/New_York", Start: "01:00", End: "02:30", Now: 1772953200,
		Description: "2026-03-08T07:00:00Z is 03:00 EDT: local 02:00-02:59 does not exist that day, so the clock leaves 01:00-02:30 at 01:59 EST and the window is denied"},
	{Name: "dst_start_new_york_after_gap", TZ: "America/New_York", Start: "03:00", End: "03:00", Now: 1772953230, Allowed: true, AllowValidUntil: 1772953260,
		Description: "2026-03-08T07:00:30Z is 03:00:30 EDT, the first minute after the gap; the single-minute window 03:00-03:00 allows until 03:01 EDT (07:01:00Z)"},
	{Name: "dst_start_helsinki_gap_skipped", TZ: "Europe/Helsinki", Start: "03:00", End: "03:59", Now: 1774746000,
		Description: "2026-03-29T01:00:00Z is 04:00 EEST: Europe/Helsinki skips 03:00-03:59 local, so a window inside the gap is denied"},
	{Name: "dst_start_lord_howe_half_hour_gap_skipped", TZ: "Australia/Lord_Howe", Start: "02:00", End: "02:29", Now: 1791041400,
		Description: "2026-10-03T15:30:00Z is 02:30 on 2026-10-04 (+11:00): Australia/Lord_Howe moves forward 30 minutes, skipping 02:00-02:29, so the window is denied"},
	{Name: "dst_start_lord_howe_before_gap", TZ: "Australia/Lord_Howe", Start: "01:45", End: "02:15", Now: 1791041340, Allowed: true, AllowValidUntil: 1791041400,
		Description: "2026-10-03T15:29:00Z is 01:59 (+10:30), inside 01:45-02:15; the window would end at 02:16 (+10:30) but is capped at the 30-minute shift at 15:30:00Z"},

	// DST end: the local clock repeats, and both occurrences of a repeated
	// minute are that minute.
	{Name: "dst_end_new_york_repeated_hour_first", TZ: "America/New_York", Start: "01:00", End: "01:44", Now: 1793511000, Allowed: true, AllowValidUntil: 1793511900,
		Description: "2026-11-01T05:30:00Z is the first 01:30 (EDT); inside 01:00-01:44 until 01:45 EDT (05:45:00Z)"},
	{Name: "dst_end_new_york_repeated_hour_second", TZ: "America/New_York", Start: "01:00", End: "01:44", Now: 1793514600, Allowed: true, AllowValidUntil: 1793515500,
		Description: "2026-11-01T06:30:00Z is the second 01:30 (EST); inside 01:00-01:44 until 01:45 EST (06:45:00Z)"},
	{Name: "dst_end_new_york_old_offset_denied", TZ: "America/New_York", Start: "02:00", End: "02:59", Now: 1793512800,
		Description: "2026-11-01T06:00:00Z is 01:00 EST, the fall-back instant; keeping the EDT offset would give 02:00, but the local time is 01:00 and 02:00-02:59 is denied"},
	{Name: "dst_end_helsinki_repeated_hour_first", TZ: "Europe/Helsinki", Start: "03:00", End: "03:44", Now: 1792888200, Allowed: true, AllowValidUntil: 1792889100,
		Description: "2026-10-25T00:30:00Z is the first 03:30 (EEST); inside 03:00-03:44 until 03:45 EEST (00:45:00Z)"},
	{Name: "dst_end_helsinki_repeated_hour_second", TZ: "Europe/Helsinki", Start: "03:00", End: "03:44", Now: 1792891800, Allowed: true, AllowValidUntil: 1792892700,
		Description: "2026-10-25T01:30:00Z is the second 03:30 (EET); inside 03:00-03:44 until 03:45 EET (01:45:00Z)"},
	{Name: "dst_end_lord_howe_repeated_half_hour_first", TZ: "Australia/Lord_Howe", Start: "01:30", End: "01:49", Now: 1775313900, Allowed: true, AllowValidUntil: 1775314200,
		Description: "2026-04-04T14:45:00Z is the first 01:45 on 2026-04-05 (+11:00); inside 01:30-01:49 until 01:50 (+11:00, 14:50:00Z)"},
	{Name: "dst_end_lord_howe_repeated_half_hour_second", TZ: "Australia/Lord_Howe", Start: "01:30", End: "01:49", Now: 1775315700, Allowed: true, AllowValidUntil: 1775316000,
		Description: "2026-04-04T15:15:00Z is the second 01:45 on 2026-04-05 (+10:30); inside 01:30-01:49 until 01:50 (+10:30, 15:20:00Z)"},
	{Name: "dst_end_lord_howe_old_offset_denied", TZ: "Australia/Lord_Howe", Start: "02:00", End: "02:29", Now: 1775314800,
		Description: "2026-04-04T15:00:00Z is 01:30 (+10:30), the 30-minute fall-back instant; keeping +11:00 would give 02:00, but 02:00-02:29 is denied"},

	// Windows that cross local midnight (end < start).
	{Name: "wrap_after_midnight", TZ: "America/New_York", Start: "22:00", End: "06:00", Now: 1768473000, Allowed: true, AllowValidUntil: 1768474860,
		Description: "2026-01-15T10:30:00Z is 05:30 EST, inside the wrapping window 22:00-06:00 until 06:01 EST (11:01:00Z)"},
	{Name: "wrap_end_minute_inclusive", TZ: "America/New_York", Start: "22:00", End: "06:00", Now: 1768474859, Allowed: true, AllowValidUntil: 1768474860,
		Description: "2026-01-15T11:00:59Z is 06:00:59 EST: seconds are dropped, the end minute is inclusive, and the window allows until 11:01:00Z"},
	{Name: "wrap_after_end_denied", TZ: "America/New_York", Start: "22:00", End: "06:00", Now: 1768474860,
		Description: "2026-01-15T11:01:00Z is 06:01 EST, one minute past the end of 22:00-06:00: denied"},
	{Name: "wrap_before_start_denied", TZ: "America/New_York", Start: "22:00", End: "06:00", Now: 1768445999,
		Description: "2026-01-15T02:59:59Z is 21:59:59 EST on 2026-01-14, the minute before 22:00-06:00 starts: denied"},
	{Name: "wrap_ends_at_midnight", TZ: "Asia/Tokyo", Start: "23:30", End: "00:00", Now: 1768402800, Allowed: true, AllowValidUntil: 1768402860,
		Description: "2026-01-14T15:00:00Z is 00:00 JST on 2026-01-15, the inclusive end of 23:30-00:00; the window allows until 00:01 JST the same day (15:01:00Z)"},
	{Name: "wrap_horizon_next_local_day", TZ: "Asia/Tokyo", Start: "23:30", End: "00:00", Now: 1768401000, Allowed: true, AllowValidUntil: 1768402860,
		Description: "2026-01-14T14:30:00Z is 23:30 JST, at the start of 23:30-00:00; the window ends at 00:01 JST on the next local day (15:01:00Z)"},
	{Name: "wrap_across_dst_start", TZ: "America/New_York", Start: "23:00", End: "03:00", Now: 1772953200, Allowed: true, AllowValidUntil: 1772953260,
		Description: "2026-03-08T07:00:00Z is 03:00 EDT, just after the spring-forward gap, and still inside the overnight window 23:00-03:00 until 03:01 EDT (07:01:00Z)"},

	// Local days that differ from the UTC day. 2026-01-04T10:30:00Z is a
	// Sunday in UTC.
	{Name: "local_day_ahead_of_utc", TZ: "Pacific/Kiritimati", Start: "00:00", End: "00:44", Now: 1767522600, Allowed: true, AllowValidUntil: 1767523500,
		Description: "2026-01-04T10:30:00Z (Sunday in UTC) is 00:30 on Monday 2026-01-05 in Pacific/Kiritimati (+14:00); inside 00:00-00:44 until 10:45:00Z"},
	{Name: "local_day_behind_utc", TZ: "Pacific/Pago_Pago", Start: "23:00", End: "23:44", Now: 1767522600, Allowed: true, AllowValidUntil: 1767523500,
		Description: "the same instant, 2026-01-04T10:30:00Z, is 23:30 on Saturday 2026-01-03 in Pacific/Pago_Pago (-11:00); inside 23:00-23:44 until 10:45:00Z"},
	{Name: "leap_day", TZ: "Etc/GMT+12", Start: "23:00", End: "23:44", Now: 1835523000, Allowed: true, AllowValidUntil: 1835523900,
		Description: "2028-03-01T11:30:00Z is 23:30 on 2028-02-29 at UTC-12:00; inside 23:00-23:44 until 11:45:00Z"},

	// UTC offsets that are not whole hours, or whose name inverts the sign.
	{Name: "posix_sign_etc_gmt_plus_5", TZ: "Etc/GMT+5", Start: "09:00", End: "09:44", Now: 1768487400, Allowed: true, AllowValidUntil: 1768488300,
		Description: "Etc/GMT+5 is UTC-05:00 (POSIX sign): 2026-01-15T14:30:00Z is 09:30 local, inside 09:00-09:44 until 14:45:00Z; reading the name as UTC+05:00 would give 19:30"},
	{Name: "quarter_hour_offset", TZ: "Asia/Kathmandu", Start: "09:00", End: "09:00", Now: 1768446900, Allowed: true, AllowValidUntil: 1768446960,
		Description: "Asia/Kathmandu is UTC+05:45: 2026-01-15T03:15:00Z is 09:00 local, inside the single-minute window 09:00-09:00 until 03:16:00Z"},
	{Name: "quarter_hour_offset_minute_before", TZ: "Asia/Kathmandu", Start: "09:00", End: "09:00", Now: 1768446899,
		Description: "2026-01-15T03:14:59Z is 08:59:59 in Asia/Kathmandu (UTC+05:45), outside 09:00-09:00: denied"},
	{Name: "dst_quarter_hour_offset", TZ: "Pacific/Chatham", Start: "00:00", End: "00:14", Now: 1768385700, Allowed: true, AllowValidUntil: 1768386600,
		Description: "Pacific/Chatham observes UTC+13:45 in January: 2026-01-14T10:15:00Z is 00:00 on 2026-01-15, inside 00:00-00:14 until 10:30:00Z"},
	{Name: "negative_half_hour_offset", TZ: "America/St_Johns", Start: "08:30", End: "08:44", Now: 1768478400, Allowed: true, AllowValidUntil: 1768479300,
		Description: "America/St_Johns is UTC-03:30 in January: 2026-01-15T12:00:00Z is 08:30 local, inside 08:30-08:44 until 12:15:00Z"},

	// Names that are not IANA zones fail closed. The window 00:00-23:59
	// would allow every instant.
	{Name: "unknown_zone_name", TZ: "Mars/Olympus_Mons", Start: "00:00", End: "23:59", Now: 1768478400, UnknownZone: true,
		Description: "a well-formed name that is not an IANA zone fails closed"},
	{Name: "unknown_zone_wrong_case", TZ: "america/new_york", Start: "00:00", End: "23:59", Now: 1768478400, UnknownZone: true,
		Description: "IANA names are case-sensitive: america/new_york is not America/New_York, even where host zone files or a library match names without regard to case"},
	{Name: "unknown_zone_local", TZ: "Local", Start: "00:00", End: "23:59", Now: 1768478400, UnknownZone: true,
		Description: "Local is not an IANA zone and never means the verifier's own time zone"},
	{Name: "unknown_zone_etc_unknown", TZ: "Etc/Unknown", Start: "00:00", End: "23:59", Now: 1768478400, UnknownZone: true,
		Description: "Etc/Unknown is a placeholder some libraries define, not an IANA zone"},
	{Name: "unknown_zone_utc_offset_name", TZ: "UTC+05", Start: "00:00", End: "23:59", Now: 1768478400, UnknownZone: true,
		Description: "UTC+05 names a fixed offset, not an IANA zone"},
	{Name: "unknown_zone_directory", TZ: "America", Start: "00:00", End: "23:59", Now: 1768478400, UnknownZone: true,
		Description: "America is a directory of zones in the database, not a zone"},
	{Name: "unknown_zone_offset_string", TZ: "+05:30", Start: "00:00", End: "23:59", Now: 1768478400, UnknownZone: true, V1Only: true,
		Description: "an ISO 8601 UTC offset is not an IANA zone, although some time-zone libraries accept one in place of a zone name"},
	{Name: "unknown_zone_relative_path", TZ: "../zoneinfo/UTC", Start: "00:00", End: "23:59", Now: 1768478400, UnknownZone: true, V1Only: true,
		Description: "a relative file path is not an IANA zone and never reaches the host's zone files"},
}
