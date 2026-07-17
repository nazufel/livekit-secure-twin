package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// wantFindings maps each fixture to the finding codes it must produce with the
// default settings (max-ttl 1h, not admin). This is the contract CI enforces.
var wantFindings = map[string][]string{
	"clean.jwt":            {},
	"over-broad.jwt":       {"INGRESS_ADMIN", "ROOM_ADMIN", "ROOM_CREATE", "WILDCARD_PUBLISH"},
	"wildcard-publish.jwt": {"WILDCARD_PUBLISH"},
	"sip.jwt":              {"SIP_GRANT"},
	"long-expiry.jwt":      {"LONG_EXPIRY"},
	"no-expiry.jwt":        {"NO_EXPIRY"},
	"missing-room.jwt":     {"MISSING_ROOM"},
}

func TestFixtures(t *testing.T) {
	for name, want := range wantFindings {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("fixtures", name))
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			c, err := decode(strings.TrimSpace(string(raw)))
			if err != nil {
				t.Fatalf("decode: %v", err)
			}

			got := codes(lint(c, time.Hour, false))
			sort.Strings(got)
			sort.Strings(want)
			if !equal(got, want) {
				t.Errorf("findings mismatch\n got: %v\nwant: %v", got, want)
			}
		})
	}
}

func TestDecodeMalformed(t *testing.T) {
	for _, bad := range []string{"", "not-a-jwt", "only.two", "a.$$$.c"} {
		if _, err := decode(bad); err == nil {
			t.Errorf("decode(%q) = nil error, want error", bad)
		}
	}
}

func codes(fs []finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
