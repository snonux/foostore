// cli_readonly_test.go proves, end to end through dispatch, that the legacy
// geheim backend is read-only: every write command (and its shell/picker
// equivalent) is refused with a clear error and leaves the store untouched,
// every read command still works, and the KeePass backend keeps writing.
package cli

import (
	"context"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"git.buetow.org/foostore/internal/clipboard"
	"git.buetow.org/foostore/internal/config"
	"git.buetow.org/foostore/internal/keepass"
	"git.buetow.org/foostore/internal/store"
)

// geheimFixture is a testCLI geheim store inside a git repo with one committed
// text entry (existing/note.txt), one binary child of it (a.bin) and a dirty
// tracked README, plus a source file/dir and an editor script that records
// whether it ever ran.
type geheimFixture struct {
	c       *CLI
	cfg     *config.Config
	srcFile string
	srcDir  string
	marker  string // created by the editor script if an edit is attempted
}

// newGeheimFixture builds the geheimFixture.
func newGeheimFixture(t *testing.T) geheimFixture {
	t.Helper()
	c, cfg := testCLI(t)
	initGitRepo(t, cfg.DataDir)
	seedGeheim(t, cfg, "existing/note.txt", []byte("original note\n"))
	seedGeheim(t, cfg, "existing/note.txt/a.bin", []byte{0, 1, 2})
	writeTestFile(t, filepath.Join(cfg.DataDir, "README"), "v1\n")
	gitRun(t, cfg.DataDir, "add", ".")
	gitRun(t, cfg.DataDir, "commit", "-q", "-m", "seed")
	// An uncommitted change to a tracked file: a refused reset must keep it
	// and a refused commit must not record it.
	writeTestFile(t, filepath.Join(cfg.DataDir, "README"), "v2 uncommitted\n")

	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "new.txt")
	writeTestFile(t, srcFile, "would-be secret\n")
	marker := filepath.Join(t.TempDir(), "editor-ran")
	cfg.EditCmd = writeEditorScript(t, "touch "+marker)
	cfg.SyncRepos = []string{"no-such-remote"} // a real sync would fail loudly
	return geheimFixture{c: c, cfg: cfg, srcFile: srcFile, srcDir: srcDir, marker: marker}
}

// TestGeheimWriteCommandsRefused runs every geheim write command through
// dispatch and checks the refusal contract: exit code 1, an error naming the
// read-only format and the migration path, and no change to the data dir, its
// git state or the export dir. The editor never runs and stdin is never read.
func TestGeheimWriteCommandsRefused(t *testing.T) {
	cases := []struct {
		name string
		argv func(f geheimFixture) []string
	}{
		{"add", func(geheimFixture) []string { return []string{"add", "new/entry"} }},
		{"import", func(f geheimFixture) []string { return []string{"import", f.srcFile, "new/new.txt"} }},
		{"import force", func(f geheimFixture) []string { return []string{"import", f.srcFile, "existing/note.txt", "force"} }},
		{"import_r", func(f geheimFixture) []string { return []string{"import_r", f.srcDir, "backup"} }},
		{"attach", func(f geheimFixture) []string { return []string{"attach", f.srcFile, "existing/note.txt"} }},
		{"edit", func(geheimFixture) []string { return []string{"edit", "existing/note.txt"} }},
		{"rm", func(geheimFixture) []string { return []string{"rm", "existing/note.txt"} }},
		{"rm --yes", func(geheimFixture) []string { return []string{"rm", "--yes", "existing/note.txt"} }},
		{"commit", func(geheimFixture) []string { return []string{"commit"} }},
		{"reset", func(geheimFixture) []string { return []string{"reset"} }},
		{"fullcommit", func(geheimFixture) []string { return []string{"fullcommit"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newGeheimFixture(t)
			assertGeheimRefused(t, f, func(ctx context.Context) int {
				return f.c.dispatch(ctx, tc.argv(f))
			})
		})
	}
}

// TestGeheimPickerEditRefused covers the interactive shell's fzf picker edit
// binding (ctrl-e), which routes through dispatchPickerAction.
func TestGeheimPickerEditRefused(t *testing.T) {
	f := newGeheimFixture(t)
	assertGeheimRefused(t, f, func(ctx context.Context) int {
		return f.c.dispatchPickerAction(ctx, store.PickerResult{
			Description: "existing/note.txt",
			Action:      store.PickerEdit,
		})
	})
}

// assertGeheimRefused runs fn with "y\n" waiting on stdin and checks the
// refusal contract described on TestGeheimWriteCommandsRefused.
func assertGeheimRefused(t *testing.T, f geheimFixture, fn func(context.Context) int) {
	t.Helper()
	before := geheimState(t, f.cfg.DataDir)
	stdin := stdinFile(t, "y\nsecret typed by the user\n")

	var ec int
	stdout := captureStdout(func() {
		stderr := captureStderr(func() { ec = fn(context.Background()) })
		for _, want := range []string{"refused", "read-only", "foostore migrate-kdbx", "keepass"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr %q lacks %q", stderr, want)
			}
		}
	})
	if ec != 1 {
		t.Errorf("exit code = %d; want 1", ec)
	}
	if strings.Contains(stdout, "Data:") || strings.Contains(stdout, "really want to delete") {
		t.Errorf("refused command still prompted: %q", stdout)
	}
	if after := geheimState(t, f.cfg.DataDir); !slices.Equal(before, after) {
		t.Errorf("geheim store changed:\nbefore %v\nafter  %v", before, after)
	}
	if exported := dirFiles(t, f.cfg.ExportDir); len(exported) != 0 {
		t.Errorf("refused command left plaintext exports: %v", exported)
	}
	if _, err := os.Stat(f.marker); err == nil {
		t.Error("editor ran for a refused command")
	}
	if off, err := stdin.Seek(0, io.SeekCurrent); err != nil || off != 0 {
		t.Errorf("stdin was read (offset %d, err %v); want untouched", off, err)
	}
}

// TestGeheimReadCommandsAllowed checks that the read side keeps working on the
// read-only backend and leaves the store unchanged. (open is not dispatched
// here because it launches the OS viewer; it shares the read path with export
// and needs no write. migrate-kdbx has its own tests in cli_test.go.)
func TestGeheimReadCommandsAllowed(t *testing.T) {
	cases := []struct {
		argv []string
		want string // substring of stdout, or of the exported file for export*
	}{
		{[]string{"ls"}, "2 entries"},
		{[]string{"search", "existing"}, "existing/note.txt"},
		{[]string{"existing"}, "existing/note.txt"},
		{[]string{"cat", "existing/note.txt$"}, "original note"},
		{[]string{"get", "existing/note.txt$"}, "original note"},
		{[]string{"export", "existing/note.txt$"}, "note.txt"},
		{[]string{"pathexport", "existing/note.txt$"}, "existing/note.txt"},
		{[]string{"attachments", "existing/note.txt"}, "existing/note.txt/a.bin"},
		{[]string{"status"}, "> "},
		{[]string{"shred"}, ""},
		{[]string{"version"}, "foostore"},
		{[]string{"help"}, "migrate-kdbx"},
		{[]string{"commands"}, "migrate-kdbx"},
		{[]string{"last"}, ""},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.argv, " "), func(t *testing.T) {
			f := newGeheimFixture(t)
			f.cfg.SyncRepos = nil
			before := geheimState(t, f.cfg.DataDir)
			var ec int
			out := captureStdout(func() { ec = f.c.dispatch(context.Background(), tc.argv) })
			if ec != 0 {
				t.Fatalf("exit code = %d; want 0 (stdout %q)", ec, out)
			}
			got := out + strings.Join(dirFiles(t, f.cfg.ExportDir), "\n")
			if !strings.Contains(got, tc.want) {
				t.Errorf("output %q lacks %q", got, tc.want)
			}
			if after := geheimState(t, f.cfg.DataDir); !slices.Equal(before, after) {
				t.Errorf("read command changed the geheim store")
			}
		})
	}
}

// TestGeheimSyncAllowed checks that sync still runs git (pull/push of what
// already exists) on the read-only backend; with no remotes it is git status.
func TestGeheimSyncAllowed(t *testing.T) {
	f := newGeheimFixture(t)
	f.cfg.SyncRepos = nil
	_ = captureStdout(func() {
		if ec := f.c.dispatch(context.Background(), []string{"sync"}); ec != 0 {
			t.Errorf("sync exit code = %d; want 0", ec)
		}
	})
}

// TestKeepassWriteCommandsStillWork drives the same write commands against a
// KeePass backend and verifies each change landed in the saved .kdbx.
func TestKeepassWriteCommandsStillWork(t *testing.T) {
	c, cfg := keepassCLI(t)
	ctx := context.Background()
	src := filepath.Join(t.TempDir(), "imported.txt")
	if err := os.WriteFile(src, []byte("Password: from-file\n"), 0o600); err != nil {
		t.Fatalf("writing import source: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "blob2.bin")
	if err := os.WriteFile(bin, []byte{9, 9}, 0o600); err != nil {
		t.Fatalf("writing attach source: %v", err)
	}
	cfg.EditCmd = writeEditorScript(t, `printf 'Password: edited\n' > "$1"`)

	steps := []struct {
		stdin string
		argv  []string
	}{
		{"Password: added\n", []string{"add", "Machine/new"}},
		{"", []string{"import", src, "Machine/imported.txt"}},
		{"", []string{"attach", bin, "Machine/token"}},
		{"", []string{"edit", "Machine/token$"}},
		{"y\n", []string{"rm", "Machine/new$"}},
		{"", []string{"commit"}},
		{"", []string{"reset"}},
		{"", []string{"fullcommit"}},
	}
	for _, s := range steps {
		stdinFile(t, s.stdin)
		var ec int
		_ = captureStdout(func() {
			stderr := captureStderr(func() { ec = c.dispatch(ctx, s.argv) })
			if strings.Contains(stderr, "read-only") {
				t.Errorf("%v: keepass reported read-only: %q", s.argv, stderr)
			}
		})
		if ec != 0 {
			t.Fatalf("%v: exit code = %d; want 0", s.argv, ec)
		}
	}
	assertKeepassWrites(t, cfg)
}

// assertKeepassWrites reopens the saved .kdbx and checks the effects of the
// steps in TestKeepassWriteCommandsStillWork.
func assertKeepassWrites(t *testing.T, cfg *config.Config) {
	t.Helper()
	ctx := context.Background()
	kp, err := keepass.New(cfg, readTestPassphrase, nil)
	if err != nil {
		t.Fatalf("reopening kdbx: %v", err)
	}
	if pw, err := kp.ReadRaw(ctx, "Machine/token", "Password"); err != nil || string(pw) != "edited" {
		t.Errorf("Machine/token password = %q (err %v); want edited", pw, err)
	}
	if _, err := kp.ReadRaw(ctx, "Machine/imported.txt", "Password"); err != nil {
		t.Errorf("imported entry missing: %v", err)
	}
	if _, err := kp.ReadRaw(ctx, "Machine/new", "Password"); err == nil {
		t.Error("Machine/new still present after rm")
	}
	names, err := kp.ListAttachments(ctx, "Machine/token")
	if err != nil || !slices.Contains(names, "blob2.bin") {
		t.Errorf("Machine/token attachments = %v (err %v); want blob2.bin", names, err)
	}
}

// keepassCLI wires a CLI over a writable KeePass backend (a kdbx outside any
// git repo, so git commands use the NoOp client).
func keepassCLI(t *testing.T) (*CLI, *config.Config) {
	t.Helper()
	cfg := &config.Config{KDBXPath: createReadCLITestDB(t), ExportDir: t.TempDir()}
	kp, err := keepass.New(cfg, readTestPassphrase, nil)
	if err != nil {
		t.Fatalf("keepass.New: %v", err)
	}
	return &CLI{
		cfg:              cfg,
		st:               kp,
		g:                buildKeepassGit(cfg.KDBXPath),
		clip:             clipboard.New("", ""),
		effectiveBackend: "keepass",
	}, cfg
}

// geheimState snapshots the geheim data dir: every non-.git file with its
// content, HEAD and the porcelain status. Equal snapshots mean nothing changed.
func geheimState(t *testing.T, dir string) []string {
	t.Helper()
	state := dirFiles(t, dir)
	state = append(state, "HEAD "+gitRun(t, dir, "rev-parse", "HEAD"))
	return append(state, "STATUS "+gitRun(t, dir, "status", "--porcelain"))
}

// dirFiles returns "relpath:content" for every regular file under dir,
// skipping .git, sorted.
func dirFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		out = append(out, rel+":"+string(b))
		return nil
	})
	if err != nil {
		t.Fatalf("walking %q: %v", dir, err)
	}
	sort.Strings(out)
	return out
}

// gitRun runs git in dir and returns its trimmed combined output.
func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// stdinFile replaces os.Stdin with a temp file holding content for the rest of
// the test and returns it so callers can check whether it was read.
func stdinFile(t *testing.T, content string) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin-*")
	if err != nil {
		t.Fatalf("creating stdin file: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatalf("writing stdin file: %v", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("rewinding stdin file: %v", err)
	}
	orig := os.Stdin
	os.Stdin = f
	t.Cleanup(func() {
		os.Stdin = orig
		_ = f.Close()
	})
	return f
}

// writeTestFile writes content to path (owner-only) or fails the test.
func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %q: %v", path, err)
	}
}

// writeEditorScript writes an executable sh script running body (with the
// edited file as $1) and returns its path, for use as cfg.EditCmd.
func writeEditorScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "editor.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatalf("writing editor script: %v", err)
	}
	return path
}
