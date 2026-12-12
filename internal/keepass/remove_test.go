package keepass

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestRemoveConfirmation pins the prompt contract of Remove: only "y"
// deletes, and anything else (an explicit "n", or input ending before an
// answer) keeps the entry and reports ErrNotConfirmed so the CLI can exit
// non-zero instead of claiming success.
func TestRemoveConfirmation(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantErr   error
		wantExist bool
	}{
		{"yes deletes", "y\n", nil, false},
		{"no keeps", "n\n", ErrNotConfirmed, true},
		{"end of input keeps", "", ErrNotConfirmed, true},
		{"garbage then end of input keeps", "maybe\n", ErrNotConfirmed, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := createTestDB(t)
			b := newTestBackend(t, dbPath)
			err := b.Remove(context.Background(), "^Personal/Note$", strings.NewReader(tc.input))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Remove(%q) error = %v; want %v", tc.input, err, tc.wantErr)
			}
			got := contains(descriptions(t, newTestBackend(t, dbPath)), "Personal/Note")
			if got != tc.wantExist {
				t.Errorf("Personal/Note exists = %v; want %v", got, tc.wantExist)
			}
		})
	}
}

// TestRemoveExact covers the prompt-free deletion used by "rm --yes": it
// deletes exactly the named entry or attachment and never treats the
// description as a regex.
func TestRemoveExact(t *testing.T) {
	cases := []struct {
		name    string
		desc    string
		wantErr error
		gone    []string
		kept    []string
	}{
		{"entry", "Personal/Note", nil, []string{"Personal/Note"}, nil},
		{"attachment", "Work/Report/report.pdf", nil, []string{"Work/Report/report.pdf"}, []string{"Work/Report"}},
		{"missing", "Personal/Nope", ErrNotFound, nil, []string{"Personal/Note"}},
		{"regex is not a pattern", "Personal/.*", ErrNotFound, nil, []string{"Personal/Note"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := createTestDB(t)
			b := newTestBackend(t, dbPath)
			err := b.RemoveExact(context.Background(), tc.desc)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("RemoveExact(%q) error = %v; want %v", tc.desc, err, tc.wantErr)
			}
			got := descriptions(t, newTestBackend(t, dbPath))
			for _, d := range tc.gone {
				if contains(got, d) {
					t.Errorf("%s still present: %v", d, got)
				}
			}
			for _, d := range tc.kept {
				if !contains(got, d) {
					t.Errorf("%s was deleted: %v", d, got)
				}
			}
		})
	}
}
