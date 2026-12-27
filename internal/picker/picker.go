package picker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Entry represents one selectable row in the interactive picker.
type Entry struct {
	RowID       int
	Description string
	Kind        string
	// Info is free, NON-SECRET context shown next to the entry and in the
	// preview (KeePass: user and URL; geheim: the hash suffix). It is also
	// fuzzy-searchable, so "gmail alice" finds the right account.
	Info string
}

// Selection is the parsed fzf output.
// Key is the pressed key from --expect (e.g. "ctrl-t", "enter", or "").
// Description is empty on a cancel and when the search matched nothing. In the
// latter case Key is still set, because not every action needs an entry
// (alt-n creates one).
type Selection struct {
	Description string
	Key         string
}

// Run executes fzf and parses its output into a Selection.
func Run(ctx context.Context, entries []Entry) (Selection, error) {
	if len(entries) == 0 {
		return Selection{}, nil
	}
	if _, err := exec.LookPath("fzf"); err != nil {
		return Selection{}, fmt.Errorf("fzf not found in PATH")
	}

	args := BuildArgs(
		len(entries),
		os.Getenv("FOOSTORE_TUI_THEME"),
		os.Getenv("FOOSTORE_FZF_OPTS"),
	)

	return runEntries(ctx, entries, args)
}

// RunContacts also opens with no rows so Alt-N can create the first contact.
func RunContacts(ctx context.Context, entries []Entry) (Selection, error) {
	args := []string{
		"--height=80%", "--layout=reverse", "--border",
		"--delimiter=\t", "--with-nth=2,3,4", "--prompt=contact> ",
		"--expect=enter,alt-n,alt-e,alt-d",
		"--header=enter show | alt-e edit | alt-n new | alt-d delete | esc cancel",
		"--color=" + ColorTheme(os.Getenv("FOOSTORE_TUI_THEME")),
	}
	return runEntries(ctx, entries, append(args, strings.Fields(os.Getenv("FOOSTORE_FZF_OPTS"))...))
}

func runEntries(ctx context.Context, entries []Entry, args []string) (Selection, error) {
	input, idToDescription := BuildInput(entries)
	out, err := runFzf(ctx, args, input)
	if err != nil || out == "" {
		return Selection{}, err
	}
	return ParseSelection(out, idToDescription), nil
}

// runFzf runs fzf with the given arguments and stdin and returns its stdout.
// "No match" (exit 1) is not an error and keeps the output: fzf still prints
// the pressed key (--expect) and the typed query (--print-query), and both
// count without a row. "Cancelled" (exit 130, ESC/Ctrl-C) is an empty result.
// Any other failure (e.g. exit 2 from a bad option in FOOSTORE_FZF_OPTS) is
// returned so it is not mistaken for a cancel.
func runFzf(ctx context.Context, args []string, input string) (string, error) {
	cmd := exec.CommandContext(ctx, "fzf", args...)
	cmd.Stdin = strings.NewReader(input)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return "", fmt.Errorf("fzf failed: %w", err)
		}
		switch exitErr.ExitCode() {
		case 1: // no match: the key and query lines are still valid output
		case 130:
			return "", nil
		default:
			return "", fmt.Errorf("fzf failed: %w", err)
		}
	}
	return out.String(), nil
}

// RunQuery shows items in fzf and returns either the selected item or the
// text the user typed, so a value that is not in the list yet (a new group)
// can be entered in the same prompt:
//
//	enter      → the highlighted item, or the typed text when nothing matches
//	alt-enter  → the typed text verbatim, even when items match
//
// It returns "" when cancelled.
func RunQuery(ctx context.Context, prompt, header string, items []string) (string, error) {
	if _, err := exec.LookPath("fzf"); err != nil {
		return "", fmt.Errorf("fzf not found in PATH")
	}
	args := []string{
		"--height=60%", "--layout=reverse", "--border",
		"--print-query", "--expect=alt-enter",
		"--prompt=" + prompt,
		"--header=" + header,
		"--color=" + ColorTheme(os.Getenv("FOOSTORE_TUI_THEME")),
	}
	out, err := runFzf(ctx, args, strings.Join(items, "\n"))
	if err != nil {
		return "", err
	}
	return ParseQuery(out), nil
}

// ParseQuery decodes fzf --print-query --expect output: line 1 is the typed
// query, line 2 the pressed key, line 3 the selected item (absent when
// nothing matched). See RunQuery for the selection rules.
func ParseQuery(output string) string {
	lines := strings.Split(strings.TrimRight(output, "\n"), "\n")
	query := strings.TrimSpace(lines[0])
	key, selected := "", ""
	if len(lines) > 1 {
		key = strings.TrimSpace(lines[1])
	}
	if len(lines) > 2 {
		selected = strings.TrimSpace(lines[2])
	}
	if key == "alt-enter" || selected == "" {
		return query
	}
	return selected
}

// BuildInput formats picker rows as tab-delimited input and builds an id map.
func BuildInput(entries []Entry) (string, map[string]string) {
	var b strings.Builder
	idToDescription := make(map[string]string, len(entries))
	for _, e := range entries {
		id := strconv.Itoa(e.RowID)
		idToDescription[id] = e.Description
		fmt.Fprintf(
			&b,
			"%s\t%s\t%s\t%s\n",
			id,
			SanitizeField(e.Description),
			SanitizeField(e.Kind),
			SanitizeField(e.Info),
		)
	}
	return b.String(), idToDescription
}

// ActionKeys are the fzf keys that pick an entry AND choose what to do with
// it. They are passed to --expect (so fzf reports the key) and bound to
// "ignore" (so fzf's own default for the key does not also fire).
var ActionKeys = []string{
	"ctrl-t", "ctrl-y", "ctrl-o", "ctrl-e",
	"alt-t", "alt-y", "alt-o", "alt-e", "alt-u", "alt-l", "alt-d", "alt-n",
}

// ignoreBindings renders "key:ignore,key:ignore,..." for --bind.
func ignoreBindings(keys []string) string {
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + ":ignore"
	}
	return strings.Join(parts, ",")
}

// BuildArgs returns fzf arguments for the interactive picker.
func BuildArgs(entryCount int, theme, extraOpts string) []string {
	header := "enter select | alt-t cat | alt-y copy password | alt-u copy user | alt-l copy url | alt-o open\n" +
		"alt-e edit | alt-n new entry | alt-d delete | ctrl-t/y/o/e also work | esc cancel"
	status := fmt.Sprintf("foostore interactive picker | %d entries | no secrets shown", entryCount)
	args := []string{
		"--height=80%",
		"--layout=reverse",
		"--border",
		"--ansi",
		"--delimiter=\t",
		"--with-nth=2,3,4",
		"--prompt=secret> ",
		"--expect=" + strings.Join(append([]string{"enter"}, ActionKeys...), ","),
		"--bind=" + ignoreBindings(ActionKeys),
		"--header=" + header + "\n" + status,
		"--preview-window=down,6,wrap,border-top",
		"--preview=printf 'entry: %s\\nkind:  %s\\ninfo:  %s\\n' {2} {3} {4}",
		"--color=" + ColorTheme(theme),
	}
	if extra := strings.TrimSpace(extraOpts); extra != "" {
		args = append(args, strings.Fields(extra)...)
	}
	return args
}

// ColorTheme returns the fzf --color value for a named theme.
func ColorTheme(theme string) string {
	switch strings.ToLower(strings.TrimSpace(theme)) {
	case "", "bold":
		return "fg:#f8fafc,bg:#0b1220,hl:#f59e0b,fg+:#ffffff,bg+:#1d4ed8,hl+:#fde047,info:#22d3ee,prompt:#f43f5e,pointer:#10b981,marker:#a78bfa,spinner:#fb7185,header:#38bdf8,border:#334155,separator:#0ea5e9,query:#e2e8f0,label:#f472b6"
	case "clean":
		return "fg:#e5e7eb,bg:#111827,hl:#93c5fd,fg+:#f9fafb,bg+:#1f2937,hl+:#93c5fd,info:#a7f3d0,prompt:#fbbf24,pointer:#34d399,marker:#34d399,spinner:#fbbf24,header:#a7f3d0,border:#374151"
	case "neon":
		return "fg:#d1fae5,bg:#020617,hl:#f0abfc,fg+:#ffffff,bg+:#0f172a,hl+:#f9a8d4,info:#67e8f9,prompt:#22d3ee,pointer:#22c55e,marker:#f472b6,spinner:#a78bfa,header:#38bdf8,border:#1d4ed8,separator:#22d3ee,query:#bbf7d0,label:#f0abfc"
	case "mono":
		return "fg:#e5e5e5,bg:#111111,hl:#ffffff,fg+:#ffffff,bg+:#222222,hl+:#ffffff,info:#d4d4d4,prompt:#ffffff,pointer:#ffffff,marker:#ffffff,spinner:#ffffff,header:#d4d4d4,border:#444444"
	default:
		return ColorTheme("bold")
	}
}

// SanitizeField removes tabs/newlines so each row stays tab-delimited.
func SanitizeField(s string) string {
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

// ParseSelection decodes fzf --expect output: line 1 is the pressed key, line
// 2 the selected row. The row is absent when nothing matched; the key is then
// returned alone and the caller decides whether its action needs an entry.
func ParseSelection(output string, idToDescription map[string]string) Selection {
	lines := strings.Split(strings.TrimRight(output, "\n"), "\n")
	key := strings.TrimSpace(lines[0])
	if len(lines) < 2 {
		return Selection{Key: key}
	}

	row := strings.TrimSpace(lines[1])
	if row == "" {
		return Selection{}
	}

	id := row
	if parts := strings.SplitN(row, "\t", 2); len(parts) > 0 {
		id = strings.TrimSpace(parts[0])
	}

	description, ok := idToDescription[id]
	if !ok || description == "" {
		return Selection{}
	}

	return Selection{
		Description: description,
		Key:         key,
	}
}
