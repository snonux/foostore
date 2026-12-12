package cli

import (
	"context"
	"strings"
	"testing"
)

// TestRmConfirmation covers rm without a terminal: --yes/-y deletes the one
// resolved entry without reading stdin, while a missing or negative answer
// keeps the entry and exits non-zero (it used to exit 0 having deleted
// nothing). An ambiguous term is refused even with --yes.
func TestRmConfirmation(t *testing.T) {
	cases := []struct {
		name    string
		stdin   string
		argv    []string
		wantEC  int
		wantErr string // substring of stderr
		gone    []string
		kept    []string
	}{
		{"--yes deletes", "", []string{"rm", "--yes", "mail/gmail2"}, 0, "", []string{"mail/gmail2"}, []string{"mail/gmail"}},
		{"-y after the term deletes", "", []string{"rm", "mail/gmail2", "-y"}, 0, "", []string{"mail/gmail2"}, []string{"mail/gmail"}},
		{"--yes ignores a no on stdin", "n\n", []string{"rm", "--yes", "Machine/token"}, 0, "", []string{"Machine/token"}, nil},
		{"y on stdin deletes", "y\n", []string{"rm", "mail/gmail2"}, 0, "", []string{"mail/gmail2"}, nil},
		{"end of input keeps and hints at --yes", "", []string{"rm", "mail/gmail2"}, 1, "use: rm --yes", nil, []string{"mail/gmail2"}},
		{"n keeps", "n\n", []string{"rm", "mail/gmail2"}, 1, "nothing deleted", nil, []string{"mail/gmail2"}},
		{"ambiguous with --yes refused", "", []string{"rm", "--yes", "mail/g"}, 1, "matches 2 entries", nil, []string{"mail/gmail", "mail/gmail2"}},
		{"missing with --yes refused", "", []string{"rm", "--yes", "mail/nope"}, 1, "no entry matches", nil, []string{"mail/gmail"}},
		{"--yes without a term refused", "", []string{"rm", "--yes"}, 1, "", nil, []string{"mail/gmail", "mail/gmail2", "Machine/token"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := keepassCLI(t)
			for _, name := range []string{"mail/gmail", "mail/gmail2"} {
				if ec, _, stderr := run(t, c, "Password: pw\n", "add", name); ec != 0 {
					t.Fatalf("add %s: %s", name, stderr)
				}
			}
			c.lastResult = ""
			ec, _, stderr := run(t, c, tc.stdin, tc.argv...)
			if ec != tc.wantEC || !strings.Contains(stderr, tc.wantErr) {
				t.Errorf("%v = %d, stderr %q; want %d containing %q", tc.argv, ec, stderr, tc.wantEC, tc.wantErr)
			}
			for _, d := range tc.gone {
				if exists, _ := c.entryExists(context.Background(), d); exists {
					t.Errorf("%s still present", d)
				}
			}
			for _, d := range tc.kept {
				if exists, _ := c.entryExists(context.Background(), d); !exists {
					t.Errorf("%s was deleted", d)
				}
			}
		})
	}
}
