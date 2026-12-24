package picker

import (
	"strings"
	"testing"
)

func TestParseQuery(t *testing.T) {
	tests := []struct {
		name, output, want string
	}{
		{"enter on a match returns the match", "wo\n\nWork\n", "Work"},
		{"enter with no match returns the query", "newgroup\n\n", "newgroup"},
		{"alt-enter forces the query", "Work/Sub\nalt-enter\nWork\n", "Work/Sub"},
		{"empty output is a cancel", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseQuery(tc.output); got != tc.want {
				t.Errorf("ParseQuery(%q) = %q; want %q", tc.output, got, tc.want)
			}
		})
	}
}

// TestBuildArgsActionKeys: every action key must be both expected and
// neutralised, or fzf would run its own default binding for it.
func TestBuildArgsActionKeys(t *testing.T) {
	args := strings.Join(BuildArgs(3, "", "--exact"), "\x00")
	for _, key := range ActionKeys {
		if !strings.Contains(args, ","+key) || !strings.Contains(args, key+":ignore") {
			t.Errorf("key %q missing from --expect or --bind", key)
		}
	}
	if !strings.Contains(args, "--exact") {
		t.Error("extra options were dropped")
	}
}

func TestBuildInputAndParseSelection(t *testing.T) {
	input, ids := BuildInput([]Entry{
		{RowID: 1, Description: "a/b", Kind: "TEXT", Info: "me @\thost"},
		{RowID: 2, Description: "a/b2", Kind: "TEXT"},
	})
	if !strings.Contains(input, "1\ta/b\tTEXT\tme @ host\n") {
		t.Errorf("unexpected input %q", input)
	}
	got := ParseSelection("alt-y\n2\ta/b2\tTEXT\t\n", ids)
	if got.Description != "a/b2" || got.Key != "alt-y" {
		t.Errorf("ParseSelection = %+v", got)
	}
	// Nothing matched: there is no row, but the key must not get lost.
	if got, want := ParseSelection("alt-n\n", ids), (Selection{Key: "alt-n"}); got != want {
		t.Errorf("ParseSelection without a row = %+v; want %+v", got, want)
	}
}
