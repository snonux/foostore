package cli

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/snonux/foostore/internal/clipboard"
	"github.com/snonux/foostore/internal/config"
	"github.com/snonux/foostore/internal/keepass"
)

// fakeClipboard points c at a script that records what it is given, and
// returns a reader for the recorded value.
func fakeClipboard(t *testing.T, c *CLI) func() string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "clipboard.txt")
	script := writeEditorScript(t, `cat > "`+out+`"`)
	c.clip = clipboard.New(script, script)
	return func() string {
		t.Helper()
		// The clipboard command runs detached; wait for its output.
		for range 200 {
			if b, err := os.ReadFile(out); err == nil && len(b) > 0 {
				return string(b)
			}
			time.Sleep(5 * time.Millisecond)
		}
		return ""
	}
}

// run dispatches argv non-interactively and returns exit code, stdout, stderr.
func run(t *testing.T, c *CLI, stdin string, argv ...string) (int, string, string) {
	t.Helper()
	stdinFile(t, stdin)
	var ec int
	var stderr string
	stdout := captureStdout(func() {
		stderr = captureStderr(func() { ec = c.dispatch(context.Background(), argv) })
	})
	return ec, stdout, stderr
}

// reopen opens the saved database afresh, proving a change was persisted.
func reopen(t *testing.T, cfg *config.Config) *keepass.Backend {
	t.Helper()
	kp, err := keepass.New(cfg, readTestPassphrase, nil)
	if err != nil {
		t.Fatalf("reopening kdbx: %v", err)
	}
	return kp
}

func field(t *testing.T, cfg *config.Config, desc, name string) string {
	t.Helper()
	v, err := reopen(t, cfg).Field(context.Background(), desc, name)
	if err != nil {
		t.Fatalf("Field(%s, %s): %v", desc, name, err)
	}
	return v
}

func TestSplitArgs(t *testing.T) {
	tests := []struct {
		line    string
		want    []string
		wantErr bool
	}{
		{`cat a/b`, []string{"cat", "a/b"}, false},
		{`  cat   a/b  `, []string{"cat", "a/b"}, false},
		{`cat "Bank/My Account"`, []string{"cat", "Bank/My Account"}, false},
		{`cat 'it"s'`, []string{"cat", `it"s`}, false},
		{`cat Bank/My\ Account`, []string{"cat", "Bank/My Account"}, false},
		{`paste x ""`, []string{"paste", "x", ""}, false},
		{`cat "open`, nil, true},
		{`cat x\`, nil, true},
		{``, nil, false},
	}
	for _, tc := range tests {
		got, err := splitArgs(tc.line)
		if (err != nil) != tc.wantErr || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitArgs(%q) = %q, %v; want %q, err=%v", tc.line, got, err, tc.want, tc.wantErr)
		}
	}
	// Completion candidates must survive the tokenizer unchanged.
	for _, name := range []string{"Bank/My Account", `we"ird'`, `back\slash`} {
		got, err := splitArgs("cat " + escapeArg(name))
		if err != nil || len(got) != 2 || got[1] != name {
			t.Errorf("escapeArg round trip of %q = %q, %v", name, got, err)
		}
	}
}

// TestNewFromStdinKeepsSecret is the regression test for `add` dropping a
// bare typed/piped secret, and for add silently overwriting.
func TestNewFromStdinKeepsSecret(t *testing.T) {
	c, cfg := keepassCLI(t)
	if ec, _, stderr := run(t, c, "hunter2\n", "add", "Web/site"); ec != 0 {
		t.Fatalf("add = %d (%s)", ec, stderr)
	}
	if got := field(t, cfg, "Web/site", "password"); got != "hunter2" {
		t.Errorf("password = %q; want hunter2", got)
	}
	if c.lastResult != "Web/site" {
		t.Errorf("lastResult = %q; want Web/site", c.lastResult)
	}
	if ec, _, stderr := run(t, c, "other\n", "new", "Web/site"); ec != 1 || !strings.Contains(stderr, "already exists") {
		t.Errorf("new over existing = %d, %q; want refusal", ec, stderr)
	}
	if got := field(t, cfg, "Web/site", "password"); got != "hunter2" {
		t.Errorf("password overwritten: %q", got)
	}
	if ec, _, _ := run(t, c, "", "new", "Web/empty"); ec != 1 {
		t.Errorf("new with empty stdin = %d; want 1", ec)
	}
}

// TestNewInteractiveTemplate drives the editor-template flow with a scripted
// editor: the generated password is kept, edits are parsed, the plaintext
// template is shredded and the password lands on the clipboard unprinted.
func TestNewInteractiveTemplate(t *testing.T) {
	c, cfg := keepassCLI(t)
	c.isTTY = func() bool { return true }
	clip := fakeClipboard(t, c)
	seen := filepath.Join(t.TempDir(), "template.txt")
	cfg.EditCmd = writeEditorScript(t, `cp "$1" "`+seen+`"; sed -i.bak 's/^User: .*/User: paul/' "$1"; rm -f "$1.bak"`)
	cfg.PasswordLength = 24

	ec, stdout, stderr := run(t, c, "", "new", "Web/github", "--url", "https://github.com")
	if ec != 0 {
		t.Fatalf("new = %d (%s)", ec, stderr)
	}
	password := field(t, cfg, "Web/github", "password")
	if len(password) != 24 {
		t.Errorf("generated password length = %d; want 24", len(password))
	}
	if got := field(t, cfg, "Web/github", "user"); got != "paul" {
		t.Errorf("user = %q; want paul", got)
	}
	if got := field(t, cfg, "Web/github", "url"); got != "https://github.com" {
		t.Errorf("url = %q", got)
	}
	if tpl, _ := os.ReadFile(seen); !strings.Contains(string(tpl), "OTP: ") || !strings.Contains(string(tpl), "# New entry: Web/github") {
		t.Errorf("template lacks header or OTP line:\n%s", tpl)
	}
	if left := dirFiles(t, cfg.ExportDir); len(left) != 0 {
		t.Errorf("plaintext left in export dir: %v", left)
	}
	if got := clip(); got != password {
		t.Errorf("clipboard = %q; want the new password", got)
	}
	if strings.Contains(stdout+stderr, password) {
		t.Error("new printed the password")
	}
}

// TestNewInteractiveCancel: emptying the template creates nothing.
func TestNewInteractiveCancel(t *testing.T) {
	c, cfg := keepassCLI(t)
	c.isTTY = func() bool { return true }
	cfg.EditCmd = writeEditorScript(t, `: > "$1"`)
	if ec, _, _ := run(t, c, "", "new", "Web/nothing"); ec != 0 {
		t.Fatalf("cancelled new = %d; want 0", ec)
	}
	if exists, _ := c.entryExists(context.Background(), "Web/nothing"); exists {
		t.Error("cancelled new still created the entry")
	}
	if left := dirFiles(t, cfg.ExportDir); len(left) != 0 {
		t.Errorf("plaintext left in export dir: %v", left)
	}
}

// TestPasteCopiesPasswordField is the regression test for paste copying a
// URL fragment and printing the real password.
func TestPasteCopiesPasswordField(t *testing.T) {
	c, _ := keepassCLI(t)
	clip := fakeClipboard(t, c)
	if ec, _, stderr := run(t, c, "Password: s3cr3t!\nUser: alice\nURL: https://example.com/login\n", "add", "Web/site"); ec != 0 {
		t.Fatalf("add: %s", stderr)
	}

	ec, stdout, stderr := run(t, c, "", "paste", "Web/site")
	if ec != 0 {
		t.Fatalf("paste = %d (%s)", ec, stderr)
	}
	if got := clip(); got != "s3cr3t!" {
		t.Errorf("clipboard = %q; want the password", got)
	}
	if strings.Contains(stdout+stderr, "s3cr3t!") {
		t.Errorf("paste printed the password: %q", stdout)
	}
}

func TestCopyUserURLAndLegacyNotes(t *testing.T) {
	c, _ := keepassCLI(t)
	if ec, _, stderr := run(t, c, "Password: pw\nUser: alice\nURL: https://example.com\n", "add", "Web/site"); ec != 0 {
		t.Fatalf("add: %s", stderr)
	}
	if ec, _, stderr := run(t, c, "URL: https://legacy.example\nNotes:\nbob:legacypw\n", "add", "Web/legacy"); ec != 0 {
		t.Fatalf("add legacy: %s", stderr)
	}
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"user", "Web/site"}, "alice"},
		{[]string{"url", "Web/site"}, "https://example.com"},
		{[]string{"paste", "Web/site", "user"}, "alice"},
		// No password field: "user:password" from the notes, not the URL.
		{[]string{"paste", "Web/legacy"}, "legacypw"},
	} {
		clip := fakeClipboard(t, c)
		if ec, _, stderr := run(t, c, "", tc.argv...); ec != 0 {
			t.Fatalf("%v = %d (%s)", tc.argv, ec, stderr)
		}
		if got := clip(); got != tc.want {
			t.Errorf("%v copied %q; want %q", tc.argv, got, tc.want)
		}
	}
	if ec, _, _ := run(t, c, "", "user", "Machine/token"); ec != 1 {
		t.Error("user on an entry without a user should fail")
	}
}

// TestExactSelection is the regression test for a picked or named entry also
// hitting look-alikes, and for term-less commands matching the whole store.
func TestExactSelection(t *testing.T) {
	c, cfg := keepassCLI(t)
	for _, name := range []string{"mail/gmail", "mail/gmail2", "mail/a+b (x)"} {
		if ec, _, stderr := run(t, c, "Password: pw-"+name+"\n", "add", name); ec != 0 {
			t.Fatalf("add %s: %s", name, stderr)
		}
	}
	c.lastResult = ""

	t.Run("picker action hits only the picked row", func(t *testing.T) {
		_, stdout, _ := run(t, c, "", pickerActionArgv("cat", "mail/gmail")...)
		if !strings.Contains(stdout, "pw-mail/gmail\n") || strings.Contains(stdout, "gmail2") {
			t.Errorf("cat of picked mail/gmail printed: %q", stdout)
		}
	})
	t.Run("regex metacharacters in names", func(t *testing.T) {
		ec, stdout, stderr := run(t, c, "", pickerActionArgv("cat", "mail/a+b (x)")...)
		if ec != 0 || !strings.Contains(stdout, "pw-mail/a+b (x)") {
			t.Errorf("cat = %d, %q, %q", ec, stdout, stderr)
		}
	})
	t.Run("exact name wins over look-alikes", func(t *testing.T) {
		clip := fakeClipboard(t, c)
		if ec, _, stderr := run(t, c, "", "paste", "mail/gmail"); ec != 0 {
			t.Fatalf("paste = %d (%s)", ec, stderr)
		}
		if got := clip(); got != "pw-mail/gmail" {
			t.Errorf("clipboard = %q", got)
		}
	})
	t.Run("ambiguous term without a terminal is an error", func(t *testing.T) {
		ec, _, stderr := run(t, c, "y\ny\ny\n", "rm", "mail/g")
		if ec != 1 || !strings.Contains(stderr, "matches 2 entries") {
			t.Errorf("rm mail/g = %d, %q", ec, stderr)
		}
	})
	t.Run("no term never means everything", func(t *testing.T) {
		c.lastResult = ""
		for _, cmd := range []string{"rm", "cat", "edit", "paste", "export"} {
			if ec, stdout, _ := run(t, c, "y\ny\ny\ny\ny\ny\n", cmd); ec != 1 || strings.Contains(stdout, "pw-") {
				t.Errorf("%s without a term = %d, stdout %q; want refusal", cmd, ec, stdout)
			}
		}
	})
	for _, name := range []string{"mail/gmail", "mail/gmail2", "mail/a+b (x)", "Machine/token"} {
		if exists, _ := c.entryExists(context.Background(), name); !exists {
			t.Errorf("%s was deleted", name)
		}
	}
	_ = cfg
}

// TestEditShredsExport is the regression test for edit leaving the plaintext
// export behind, on success and when the editor fails.
func TestEditShredsExport(t *testing.T) {
	for name, script := range map[string]string{
		"success":      `printf 'Password: edited\n' > "$1"`,
		"editor fails": `exit 3`,
	} {
		t.Run(name, func(t *testing.T) {
			c, cfg := keepassCLI(t)
			cfg.EditCmd = writeEditorScript(t, script)
			_, _, _ = run(t, c, "", "edit", "Machine/token")
			if left := dirFiles(t, cfg.ExportDir); len(left) != 0 {
				t.Errorf("plaintext left in export dir: %v", left)
			}
		})
	}
}

// TestReloadsWhenFileChanges is the regression test for a long-running shell
// working on (and saving over) a database that was replaced on disk.
func TestReloadsWhenFileChanges(t *testing.T) {
	c, cfg := keepassCLI(t)
	other := reopen(t, cfg)
	if err := other.Add(context.Background(), "Remote/pulled", "Password: remote\n"); err != nil {
		t.Fatalf("external write: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(cfg.KDBXPath, future, future); err != nil {
		t.Fatal(err)
	}

	if _, stdout, _ := run(t, c, "", "search", "Remote"); !strings.Contains(stdout, "Remote/pulled") {
		t.Errorf("stale read after external change: %q", stdout)
	}
	if ec, _, stderr := run(t, c, "local\n", "add", "Local/new"); ec != 0 {
		t.Fatalf("add after external change = %d (%s)", ec, stderr)
	}
	kp := reopen(t, cfg)
	for _, name := range []string{"Remote/pulled", "Local/new"} {
		if _, err := kp.ReadRaw(context.Background(), name, "Password"); err != nil {
			t.Errorf("%s lost: %v", name, err)
		}
	}
}

func TestMvOtpGen(t *testing.T) {
	c, cfg := keepassCLI(t)
	c.now = func() time.Time { return time.Unix(59, 0) }
	if ec, _, stderr := run(t, c, "Password: pw\nOTP: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n", "add", "Web/site"); ec != 0 {
		t.Fatalf("add: %s", stderr)
	}

	if ec, stdout, stderr := run(t, c, "", "otp", "Web/site"); ec != 0 || !strings.Contains(stdout, "287082") {
		t.Errorf("otp = %d, %q, %q; want RFC 6238 code 287082", ec, stdout, stderr)
	}
	if ec, _, _ := run(t, c, "", "otp", "Machine/token"); ec != 1 {
		t.Error("otp without a secret should fail")
	}

	if ec, _, stderr := run(t, c, "", "mv", "Web/site", "Archive/old site"); ec != 0 {
		t.Fatalf("mv = %d (%s)", ec, stderr)
	}
	if got := field(t, cfg, "Archive/old site", "password"); got != "pw" {
		t.Errorf("moved entry password = %q", got)
	}
	if ec, _, _ := run(t, c, "", "mv", "Archive/old site", "Machine/token"); ec != 1 {
		t.Error("mv onto an existing entry should fail")
	}

	ec, stdout, _ := run(t, c, "", "gen", "32", "-n")
	if pw := strings.TrimSpace(stdout); ec != 0 || len(pw) != 32 || strings.ContainsAny(pw, "!#$%&*+-=?@^_~") {
		t.Errorf("gen 32 -n = %d, %q", ec, stdout)
	}
	if ec, _, _ := run(t, c, "", "gen", "3"); ec != 1 {
		t.Error("gen below the minimum length should fail")
	}
}

func TestCompletionAndHelp(t *testing.T) {
	c, _ := keepassCLI(t)
	if ec, _, stderr := run(t, c, "pw\n", "add", "Bank/My Account"); ec != 0 {
		t.Fatalf("add: %s", stderr)
	}
	// No $PIN in the environment: entries must complete regardless.
	t.Setenv("PIN", "")
	if got := c.completionFn("cat ", "Bank"); !reflect.DeepEqual(got, []string{`Bank/My\ Account`}) {
		t.Errorf("entry completion = %q", got)
	}
	if got := c.completionFn("", "pa"); !reflect.DeepEqual(got, []string{"paste", "pathexport"}) {
		t.Errorf("command completion = %q", got)
	}
	if got := c.completionFn("import ", "Bank"); got != nil {
		t.Errorf("file argument completed entries: %q", got)
	}

	for _, cmd := range CommandList {
		if cmd == "last" || cmd == "read" || cmd == "fish" {
			continue
		}
		if ec, stdout, _ := run(t, c, "", "help", cmd); ec != 0 || !strings.Contains(stdout, cmd) {
			t.Errorf("help %s = %d, %q", cmd, ec, stdout)
		}
	}
	if ec, _, _ := run(t, c, "", "help", "nosuchcommand"); ec != 1 {
		t.Error("help for an unknown command should fail")
	}
}
