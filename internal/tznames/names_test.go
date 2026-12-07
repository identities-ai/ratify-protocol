package tznames

import (
	"os"
	"regexp"
	"testing"
)

// The Go and TypeScript lists must hold the same names, or the two SDKs
// would disagree on which time_window zones exist.
func TestNamesMatchTypeScriptList(t *testing.T) {
	src, err := os.ReadFile("../../sdks/typescript/src/tzdb_names_2025c.ts")
	if err != nil {
		t.Fatal(err)
	}
	ts := map[string]struct{}{}
	for _, m := range regexp.MustCompile(`(?m)^  "([^"]+)",$`).FindAllSubmatch(src, -1) {
		ts[string(m[1])] = struct{}{}
	}
	if len(ts) != len(names2025c) {
		t.Fatalf("TypeScript list has %d names, Go list has %d", len(ts), len(names2025c))
	}
	for name := range names2025c {
		if _, ok := ts[name]; !ok {
			t.Errorf("%q is in the Go list but not the TypeScript list", name)
		}
	}
}

func TestRejectsNamesThatAreNotZones(t *testing.T) {
	for _, name := range []string{"", "Local", "america/new_york", "AMERICA/NEW_YORK", "America", "Etc/Unknown", "UTC+05", "+05:30", "../zoneinfo/UTC", "/etc/localtime", " UTC", "UTC "} {
		if Is(name) {
			t.Errorf("Is(%q) = true, want false", name)
		}
	}
	for _, name := range []string{"UTC", "America/New_York", "Etc/GMT+5", "Asia/Kathmandu", "Australia/Lord_Howe"} {
		if !Is(name) {
			t.Errorf("Is(%q) = false, want true", name)
		}
	}
}
