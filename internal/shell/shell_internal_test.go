// package shell (internal test) exercises unexported types that cannot be
// reached from the external shell_test package.
package shell

import (
	"strings"
	"testing"

	"github.com/ergochat/readline"
)

// TestPrefixCompleterDo exercises the Do method of prefixCompleter against a
// fixed candidate list.  No TTY is required because the method is pure logic.
func TestPrefixCompleterDo(t *testing.T) {
	candidates := []string{"add", "edit", "export", "ls", "search"}

	p := &prefixCompleter{
		fn: func(_, prefix string) []string {
			var out []string
			for _, c := range candidates {
				if strings.HasPrefix(c, prefix) {
					out = append(out, c)
				}
			}
			return out
		},
	}

	cases := []struct {
		name       string
		line       string // full line up to cursor
		wantSuffix []string
		wantLen    int
	}{
		{
			// Empty input: all candidates returned; each suffix is the full word + space.
			name:       "empty prefix",
			line:       "",
			wantSuffix: []string{"add ", "edit ", "export ", "ls ", "search "},
			wantLen:    0,
		},
		{
			// "e" prefix: edit, export.
			name:       "single char prefix",
			line:       "e",
			wantSuffix: []string{"dit ", "xport "},
			wantLen:    1,
		},
		{
			// "ex" prefix: only export.
			name:       "two char prefix",
			line:       "ex",
			wantSuffix: []string{"port "},
			wantLen:    2,
		},
		{
			// "z" prefix: no matches.
			name:       "no match",
			line:       "z",
			wantSuffix: nil,
			wantLen:    1,
		},
		{
			// Line has a space: prefix is the word after the last space.
			// "cat e" → prefix is "e", completions for "e".
			name:       "prefix after space",
			line:       "cat e",
			wantSuffix: []string{"dit ", "xport "},
			wantLen:    1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			line := []rune(tc.line)
			pos := len(line)
			newLine, length := p.Do(line, pos)

			if length != tc.wantLen {
				t.Errorf("length = %d; want %d", length, tc.wantLen)
			}
			if len(newLine) != len(tc.wantSuffix) {
				t.Errorf("len(newLine) = %d; want %d (%v vs %v)",
					len(newLine), len(tc.wantSuffix), toStrings(newLine), tc.wantSuffix)
				return
			}
			// Build a set for order-independent comparison.
			got := make(map[string]bool, len(newLine))
			for _, r := range newLine {
				got[string(r)] = true
			}
			for _, want := range tc.wantSuffix {
				if !got[want] {
					t.Errorf("missing suffix %q in completions %v", want, toStrings(newLine))
				}
			}
		})
	}
}

// TestVIInputFilter verifies the only translation the filter performs:
// Ctrl-] becomes Esc (readline's VimMode does the editing itself).
func TestVIInputFilter(t *testing.T) {
	v := newVIInputFilter()
	cases := []struct {
		name string
		in   rune
		want rune
	}{
		{"ctrl-] becomes esc", ctrlRightBracket, readline.CharEsc},
		{"letters pass through", 'x', 'x'},
		{"esc passes through", readline.CharEsc, readline.CharEsc},
		{"enter passes through", readline.CharEnter, readline.CharEnter},
	}
	for _, tc := range cases {
		if r, ok := v.filter(tc.in); !ok || r != tc.want {
			t.Errorf("%s: got (%q,%v), want (%q,true)", tc.name, r, ok, tc.want)
		}
	}
}

// TestShouldSaveHistory covers the dedup rule the ReadLine comment promises.
func TestShouldSaveHistory(t *testing.T) {
	cases := []struct {
		line, last string
		want       bool
	}{
		{"ls", "", true},
		{"ls", "ls", false},
		{"ls", "cat x", true},
		{"", "ls", false},
	}
	for _, tc := range cases {
		if got := shouldSaveHistory(tc.line, tc.last); got != tc.want {
			t.Errorf("shouldSaveHistory(%q, %q) = %v; want %v", tc.line, tc.last, got, tc.want)
		}
	}
}

// toStrings converts a [][]rune to []string for readable error output.
func toStrings(runes [][]rune) []string {
	out := make([]string, len(runes))
	for i, r := range runes {
		out[i] = string(r)
	}
	return out
}
