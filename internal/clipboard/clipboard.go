// Package clipboard copies secrets to the OS clipboard through an external
// command (pbcopy on macOS; on Linux the configured command or the first
// installed of wl-copy, xclip, xsel, gpaste-client) and can empty the
// clipboard again after a delay (clear.go).
package clipboard

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// matchRe captures the first non-whitespace:non-whitespace pair in a string,
// identifying the user and password fields.  Compiled once at startup.
var matchRe = regexp.MustCompile(`(\S+):(\S+)`)

// censorRe replaces every non-whitespace:non-whitespace token with word:CENSORED
// so the password is redacted while the user and context are preserved.
var censorRe = regexp.MustCompile(`(\S+):\S+`)

// Clipboard holds the clipboard command to spawn; it receives the value to
// copy on stdin.
type Clipboard struct {
	// argv is the copy command and its arguments. Empty means no clipboard
	// tool is available and every copy fails with an explanatory error.
	argv []string
	// ClearAfter, when positive, makes each copy schedule a detached helper
	// that empties the clipboard after that delay if it still holds the copied
	// value. Zero disables it. Only tools with a read-back command support it
	// (see toolsByName); CanClear reports whether this one does.
	ClearAfter time.Duration
}

// tool describes how to read back and clear the clipboard for one copy
// command, which is what auto-clear needs. Clipboard managers that keep a
// history (gpaste-client) have no entry: clearing the current selection would
// not remove the secret from their history anyway.
type tool struct {
	read  []string
	clear []string
}

// toolsByName is keyed by the copy command's base name.
var toolsByName = map[string]tool{
	"wl-copy": {read: []string{"wl-paste", "--no-newline"}, clear: []string{"wl-copy", "--clear"}},
	"xclip":   {read: []string{"xclip", "-o", "-selection", "clipboard"}, clear: []string{"xclip", "-selection", "clipboard", "-i", "/dev/null"}},
	"xsel":    {read: []string{"xsel", "--clipboard", "--output"}, clear: []string{"xsel", "--clipboard", "--clear"}},
	"pbcopy":  {read: []string{"pbpaste"}, clear: []string{"pbcopy"}},
}

// linuxFallbacks are tried in order when the configured command is not
// installed. wl-copy is only useful inside a Wayland session.
var linuxFallbacks = [][]string{
	{"wl-copy"},
	{"xclip", "-selection", "clipboard"},
	{"xsel", "--clipboard", "--input"},
	{"gpaste-client"},
	{"termux-clipboard-set"},
}

// New returns a Clipboard for the current platform: macosCmd on macOS, else
// gnomeCmd when it is installed, else the first installed Linux fallback.
func New(gnomeCmd, macosCmd string) *Clipboard {
	argv := resolveCommand(gnomeCmd, macosCmd, runtime.GOOS, os.Getenv("UNAME"),
		os.Getenv("WAYLAND_DISPLAY") != "", commandExists)
	return &Clipboard{argv: argv}
}

// commandExists reports whether name resolves in $PATH.
func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// resolveCommand picks the copy command. It is pure (platform facts and the
// PATH lookup are parameters) so the selection rules are unit-testable.
//
// macOS is detected from runtime.GOOS as well as the historical $UNAME
// variable; relying on $UNAME alone picked the GNOME tool on a Mac without it.
// A configured command may carry arguments ("xclip -selection clipboard").
func resolveCommand(gnomeCmd, macosCmd, goos, uname string, wayland bool, exists func(string) bool) []string {
	if goos == "darwin" || uname == "Darwin" {
		return strings.Fields(macosCmd)
	}
	configured := strings.Fields(gnomeCmd)
	if len(configured) > 0 && exists(configured[0]) {
		return configured
	}
	for _, candidate := range linuxFallbacks {
		if candidate[0] == "wl-copy" && !wayland {
			continue
		}
		if exists(candidate[0]) {
			return candidate
		}
	}
	// Nothing installed: keep the configured command so the error names it.
	return configured
}

// CanClear reports whether auto-clear works with the selected copy command.
func (c *Clipboard) CanClear() bool {
	if len(c.argv) == 0 {
		return false
	}
	_, ok := toolsByName[filepath.Base(c.argv[0])]
	return ok
}

// Copy puts value on the clipboard and, when ClearAfter is set and the tool
// supports it, schedules the auto-clear. It prints nothing: callers decide
// what is safe to tell the user.
//
// The copy command is started and reaped in the background because some tools
// (wl-copy, xclip) keep running to serve the selection.
func (c *Clipboard) Copy(ctx context.Context, value string) error {
	if len(c.argv) == 0 {
		return fmt.Errorf("can't copy to clipboard: no clipboard command available")
	}
	// The command must outlive ctx-less callers but die with the session on
	// cancellation, as before.
	clipCmd := exec.CommandContext(ctx, c.argv[0], c.argv[1:]...) //nolint:gosec // argv is user config
	stdin, err := clipCmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("opening stdin pipe for clipboard command: %w", err)
	}
	if err := clipCmd.Start(); err != nil {
		return fmt.Errorf("starting clipboard command %q: %w", c.argv[0], err)
	}
	if _, err := io.WriteString(stdin, value); err != nil {
		return fmt.Errorf("writing to clipboard command stdin: %w", err)
	}
	_ = stdin.Close()
	go func() { _ = clipCmd.Wait() }()

	if c.ClearAfter > 0 && c.CanClear() {
		// A failed schedule must not fail the copy the user asked for.
		if err := scheduleClear(c.argv, value, c.ClearAfter); err != nil {
			fmt.Fprintf(os.Stderr, "WARN clipboard auto-clear not scheduled: %v\n", err)
		}
	}
	return nil
}

// Paste is the legacy path for entries without a password field (migrated
// geheim notes of the form "user:password"): it extracts the first such token,
// copies the password and prints the censored text so the operator sees the
// context without the secret.
func (c *Clipboard) Paste(ctx context.Context, data string) error {
	user, password, censored, err := extract(data)
	if err != nil {
		return err
	}
	if err := c.Copy(ctx, password); err != nil {
		return err
	}
	fmt.Println(censored)
	fmt.Printf("> Pasted password for user '%s' to the clipboard\n", user)
	return nil
}

// extract parses data for the first "user:password" token and returns:
//   - user     – everything before the colon in the first match
//   - password – everything after the colon in the first match
//   - censored – data with every "word:secret" token replaced by "word:CENSORED"
//
// Regex mirrors the Ruby: /(\S+):(\S+)/ for matching and substitution.
// Both sides of the match are greedy (\S+), so for multi-colon tokens like
// "user:pass:extra" the split occurs at the last colon, yielding
// user="user:pass" and password="extra" — identical to Ruby's behaviour.
func extract(data string) (user, password, censored string, err error) {
	parts := matchRe.FindStringSubmatch(data)
	if parts == nil {
		return "", "", "", fmt.Errorf("no user:password pattern found in data")
	}

	user = parts[1]
	password = parts[2]
	// Replace all occurrences with "$1:CENSORED", preserving the word before the colon.
	censored = censorRe.ReplaceAllString(data, "${1}:CENSORED")
	return user, password, censored, nil
}
