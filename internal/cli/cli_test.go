// Package cli (internal tests) exercise pure package-level helpers and
// dispatch paths that do not require a full CLI setup (no cipher, no store,
// no terminal).
package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.buetow.org/foostore/internal/clipboard"
	"git.buetow.org/foostore/internal/config"
	"git.buetow.org/foostore/internal/crypto"
	"git.buetow.org/foostore/internal/git"
	"git.buetow.org/foostore/internal/migrate"
	"git.buetow.org/foostore/internal/shell"
	"git.buetow.org/foostore/internal/store"
	"git.buetow.org/foostore/internal/store/storetest"
)

// testCLI creates a fully wired CLI over the read-only geheim backend, backed
// by temporary directories and a real cipher, wired exactly like
// buildGeheimBackend (store.New + buildGeheimGit) minus the PIN prompt.
// No git repo is initialised; call initGitRepo when a test needs one.
// Seed entries with seedGeheim: the store itself cannot write.
func testCLI(t *testing.T) (*CLI, *config.Config) {
	t.Helper()

	dataDir := t.TempDir()
	exportDir := t.TempDir()
	keyDir := t.TempDir()
	keyFile := filepath.Join(keyDir, "key")
	if err := os.WriteFile(keyFile, []byte("testkey1234567890"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	cfg := &config.Config{
		DataDir:   dataDir,
		ExportDir: exportDir,
		KeyFile:   keyFile,
		KeyLength: 32,
		AddToIV:   "Hello world",
	}

	ciph, err := crypto.NewCipher(keyFile, 32, "testpin", "Hello world")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}

	g := buildGeheimGit(cfg)
	st, err := store.New(cfg, ciph)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}

	// No-op completion function; no readline instance needed for dispatch tests.
	sh, err := shell.New(func(string, string) []string { return nil })
	if err != nil {
		t.Logf("shell.New: %v (non-TTY, skipping test)", err)
		t.Skip("shell.New requires a TTY")
	}
	t.Cleanup(func() { sh.Close() })

	return &CLI{
		cfg:              cfg,
		st:               st,
		g:                g,
		clip:             clipboard.New("", ""),
		sh:               sh,
		effectiveBackend: "geheim",
	}, cfg
}

// seedGeheimFile seeds the content of srcPath as a geheim entry named desc.
func seedGeheimFile(t *testing.T, cfg *config.Config, srcPath, desc string) {
	t.Helper()
	content, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("reading %q: %v", srcPath, err)
	}
	seedGeheim(t, cfg, desc, content)
}

// seedGeheim writes a geheim fixture entry into cfg.DataDir with the same
// key/PIN parameters testCLI uses, so the CLI's store can decrypt it.
func seedGeheim(t *testing.T, cfg *config.Config, description string, content []byte) {
	t.Helper()
	ciph, err := crypto.NewCipher(cfg.KeyFile, cfg.KeyLength, "testpin", cfg.AddToIV)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	if err := storetest.WriteEntry(cfg.DataDir, ciph, description, content); err != nil {
		t.Fatalf("seeding %q: %v", description, err)
	}
}

func initGitRepo(t *testing.T, dir string) {
	t.Helper()
	cmds := [][]string{
		{"git", "init", dir},
		{"git", "-C", dir, "config", "user.email", "test@example.com"},
		{"git", "-C", dir, "config", "user.name", "Test"},
	}
	for _, args := range cmds {
		cmd := exec.Command(args[0], args[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
}

// captureStdout redirects os.Stdout to a pipe, calls fn, then returns what was
// written and restores the original Stdout.
func captureStdout(fn func()) string {
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		return ""
	}
	os.Stdout = w
	fn()
	w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	return buf.String()
}

// captureStderr redirects os.Stderr to a pipe, calls fn, then returns what was
// written and restores the original Stderr.
func captureStderr(fn func()) string {
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		return ""
	}
	os.Stderr = w
	fn()
	w.Close()
	os.Stderr = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	return buf.String()
}

// TestLogMsg verifies that logMsg writes "> <msg>\n" to stdout.
func TestLogMsg(t *testing.T) {
	got := captureStdout(func() { logMsg("hello world") })
	want := "> hello world\n"
	if got != want {
		t.Errorf("logMsg output = %q; want %q", got, want)
	}
}

// TestWarn verifies that warn writes "WARN <msg>\n" to stderr.
func TestWarn(t *testing.T) {
	got := captureStderr(func() { warn("something bad") })
	want := "WARN something bad\n"
	if got != want {
		t.Errorf("warn output = %q; want %q", got, want)
	}
}

// TestPrintHelp verifies that printHelp writes a non-empty help text to stdout
// containing key command names.
func TestPrintHelp(t *testing.T) {
	got := captureStdout(func() { printHelp() })
	for _, cmd := range []string{"ls", "cat", "add", "import", "sync", "version"} {
		if !strings.Contains(got, cmd) {
			t.Errorf("printHelp output missing %q; full output:\n%s", cmd, got)
		}
	}
}

// TestShredFileCli verifies that store.ShredFile removes a temporary file.
// It uses a temp file so no live data is affected.
func TestShredFileCli(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "todelete.txt")
	if err := os.WriteFile(target, []byte("sensitive"), 0o600); err != nil {
		t.Fatalf("writing temp file: %v", err)
	}

	ctx := t.Context()
	if err := store.ShredFile(ctx, target); err != nil {
		t.Fatalf("ShredFile: %v", err)
	}

	if _, err := os.Stat(target); err == nil {
		t.Errorf("file %q still exists after ShredFile", target)
	}
}

// ---- dispatch helpers -------------------------------------------------------
// The following tests use a bare &CLI{} because the tested code paths in
// dispatchSimple never dereference any struct fields — they only call package-
// level helpers (logMsg, warn, printHelp) or read c.lastResult (zero value "").

// TestDispatch_noopCommands runs the stateless dispatchSimple branches and
// confirms they all return exit code 0.
func TestDispatch_noopCommands(t *testing.T) {
	ctx := context.Background()
	c := &CLI{}

	for _, cmd := range []string{"version", "commands", "help", "shell", "exit", "last"} {
		t.Run(cmd, func(t *testing.T) {
			// Capture stdout/stderr to avoid noise in test output.
			_ = captureStdout(func() {
				_ = captureStderr(func() {
					ec := c.dispatch(ctx, []string{cmd})
					if ec != 0 {
						t.Errorf("dispatch(%q) = %d; want 0", cmd, ec)
					}
				})
			})
		})
	}
}

// TestDispatch_version_output confirms that dispatch("version") emits the
// version string to stdout.
func TestDispatch_version_output(t *testing.T) {
	ctx := context.Background()
	c := &CLI{}
	out := captureStdout(func() { c.dispatch(ctx, []string{"version"}) })
	if !strings.Contains(out, "foostore") {
		t.Errorf("version output %q does not contain 'foostore'", out)
	}
}

// TestDispatch_commands_output confirms that dispatch("commands") lists all
// commands to stdout, one per line.
func TestDispatch_commands_output(t *testing.T) {
	ctx := context.Background()
	c := &CLI{}
	out := captureStdout(func() { c.dispatch(ctx, []string{"commands"}) })
	for _, cmd := range []string{"ls", "cat", "add", "sync", "import"} {
		if !strings.Contains(out, cmd) {
			t.Errorf("commands output missing %q; output:\n%s", cmd, out)
		}
	}
}

// ---- cmd* error paths -------------------------------------------------------
// The error paths for missing arguments do not access any struct fields.

// TestCmdNew_missingArgs verifies new/add return exit code 1 when no path is
// supplied and there is no terminal to ask for one on.
func TestCmdNew_missingArgs(t *testing.T) {
	c := &CLI{isTTY: func() bool { return false }}
	ec, _ := c.cmdNew(context.Background(), []string{"add"})
	if ec != 1 {
		t.Errorf("cmdNew with no args = %d; want 1", ec)
	}
}

// TestCmdImport_missingArgs verifies cmdImport returns exit code 1 when no
// file argument is supplied.
func TestCmdImport_missingArgs(t *testing.T) {
	c := &CLI{}
	ec := c.cmdImport(context.Background(), []string{"import"})
	if ec != 1 {
		t.Errorf("cmdImport with no args = %d; want 1", ec)
	}
}

// TestCmdImportR_missingArgs verifies cmdImportR returns exit code 1 when no
// directory argument is supplied.
func TestCmdImportR_missingArgs(t *testing.T) {
	c := &CLI{}
	ec := c.cmdImportR(context.Background(), []string{"import_r"})
	if ec != 1 {
		t.Errorf("cmdImportR with no args = %d; want 1", ec)
	}
}

// TestResolveAttachArgs verifies attach destination path construction.
func TestResolveAttachArgs(t *testing.T) {
	t.Run("parent only uses basename", func(t *testing.T) {
		src, dest, force, err := resolveAttachArgs([]string{"attach", "/tmp/quicklog-release.jks", "keys/f-droid/quicklog-release.jks.txt"})
		if err != nil {
			t.Fatalf("resolveAttachArgs: %v", err)
		}
		if src != "/tmp/quicklog-release.jks" {
			t.Errorf("src = %q", src)
		}
		if dest != "keys/f-droid/quicklog-release.jks.txt/quicklog-release.jks" {
			t.Errorf("dest = %q", dest)
		}
		if force {
			t.Error("force = true; want false")
		}
	})

	t.Run("explicit name", func(t *testing.T) {
		_, dest, _, err := resolveAttachArgs([]string{"attach", "/tmp/file.bin", "keys/foo", "alias.bin"})
		if err != nil {
			t.Fatalf("resolveAttachArgs: %v", err)
		}
		if dest != "keys/foo/alias.bin" {
			t.Errorf("dest = %q; want keys/foo/alias.bin", dest)
		}
	})

	t.Run("force flag", func(t *testing.T) {
		_, _, force, err := resolveAttachArgs([]string{"attach", "/tmp/a.bin", "keys/foo", "force"})
		if err != nil {
			t.Fatalf("resolveAttachArgs: %v", err)
		}
		if !force {
			t.Error("force = false; want true")
		}
	})

	t.Run("missing args", func(t *testing.T) {
		_, _, _, err := resolveAttachArgs([]string{"attach", "/tmp/a.bin"})
		if err == nil {
			t.Fatal("expected error for missing parent")
		}
	})
}

// TestCmdAttach_missingArgs verifies cmdAttach returns exit code 1 when args
// are missing.
func TestCmdAttach_missingArgs(t *testing.T) {
	c := &CLI{}
	ec := c.cmdAttach(context.Background(), []string{"attach"})
	if ec != 1 {
		t.Errorf("cmdAttach with no args = %d; want 1", ec)
	}
}

// TestCmdAttachments_missingArgs verifies cmdAttachments returns exit code 1
// when no entry is supplied.
func TestCmdAttachments_missingArgs(t *testing.T) {
	c := &CLI{}
	ec, _ := c.cmdAttachments(context.Background(), "")
	if ec != 1 {
		t.Errorf("cmdAttachments with empty entry = %d; want 1", ec)
	}
}

// ---- store-backed dispatch tests --------------------------------------------
// These tests use testCLI() which provides a real but empty store.

// TestDispatch_ls_empty confirms that dispatch("ls") on an empty store
// returns exit code 0 and prints "0 entries".
func TestDispatch_ls_empty(t *testing.T) {
	c, _ := testCLI(t)
	out := captureStdout(func() {
		ec := c.dispatch(context.Background(), []string{"ls"})
		if ec != 0 {
			t.Errorf("dispatch(ls) = %d; want 0", ec)
		}
	})
	if !strings.Contains(out, "0 entries") {
		t.Errorf("ls output %q does not contain '0 entries'", out)
	}
}

// TestDispatch_shred_empty confirms that dispatch("shred") on an empty export
// dir returns exit code 0.
func TestDispatch_shred_empty(t *testing.T) {
	c, _ := testCLI(t)
	ec := c.dispatch(context.Background(), []string{"shred"})
	if ec != 0 {
		t.Errorf("dispatch(shred) = %d; want 0", ec)
	}
}

// TestDispatch_emptyArgv confirms that dispatch with an empty argv on an empty
// store returns exit code 0 (no fzf entries, immediate return).
func TestDispatch_emptyArgv(t *testing.T) {
	c, _ := testCLI(t)
	ec := c.dispatch(context.Background(), []string{})
	if ec != 0 {
		t.Errorf("dispatch([]) = %d; want 0", ec)
	}
}

// TestDispatch_search_empty confirms that dispatch("search", "foo") returns
// exit code 0 when there are no matching entries.
func TestDispatch_search_empty(t *testing.T) {
	c, _ := testCLI(t)
	ec := c.dispatch(context.Background(), []string{"search", "foo"})
	if ec != 0 {
		t.Errorf("dispatch(search,foo) = %d; want 0", ec)
	}
}

// TestDispatch_cat_empty confirms that dispatch("cat", "foo") returns exit
// code 0 when there are no matching entries.
func TestDispatch_cat_empty(t *testing.T) {
	c, _ := testCLI(t)
	ec := c.dispatch(context.Background(), []string{"cat", "foo"})
	if ec != 0 {
		t.Errorf("dispatch(cat,foo) = %d; want 0", ec)
	}
}

// TestDispatch_unknownCommand confirms that an unrecognised command is treated
// as a search term and returns exit code 0 on an empty store.
func TestDispatch_unknownCommand(t *testing.T) {
	c, _ := testCLI(t)
	ec := c.dispatch(context.Background(), []string{"completelyunknown"})
	if ec != 0 {
		t.Errorf("dispatch(unknown) = %d; want 0", ec)
	}
}

func TestDispatch_gitSimpleCommands(t *testing.T) {
	c, cfg := testCLI(t)
	initGitRepo(t, cfg.DataDir)

	ctx := context.Background()
	// reset is refused on geheim (see TestGeheimWriteCommandsRefused).
	for _, cmd := range []string{"status", "sync"} {
		t.Run(cmd, func(t *testing.T) {
			_ = captureStdout(func() {
				_ = captureStderr(func() {
					ec := c.dispatch(ctx, []string{cmd})
					if ec != 0 {
						t.Errorf("dispatch(%q) = %d; want 0", cmd, ec)
					}
				})
			})
		})
	}
}

// TestDispatch_commitNoChanges uses a writable git client (as the keepass
// backend gets for a kdbx inside a repo); geheim refuses commit outright.
func TestDispatch_commitNoChanges(t *testing.T) {
	c, cfg := testCLI(t)
	initGitRepo(t, cfg.DataDir)
	c.g = git.New(cfg.DataDir)

	ec := c.dispatch(context.Background(), []string{"commit"})
	if ec != 1 {
		t.Errorf("dispatch(commit) = %d; want 1 when nothing to commit", ec)
	}
}

// TestDispatch_fullCommitNoChanges uses a writable git client, like
// TestDispatch_commitNoChanges.
func TestDispatch_fullCommitNoChanges(t *testing.T) {
	c, cfg := testCLI(t)
	initGitRepo(t, cfg.DataDir)
	c.g = git.New(cfg.DataDir)

	ec := c.dispatch(context.Background(), []string{"fullcommit"})
	if ec != 1 {
		t.Errorf("dispatch(fullcommit) = %d; want 1 when commit step fails", ec)
	}
}

func TestDispatchSearch_usesLastResultFallback(t *testing.T) {
	c, cfg := testCLI(t)
	initGitRepo(t, cfg.DataDir)

	ctx := context.Background()
	seedGeheim(t, cfg, "fallback/entry", []byte("secret"))
	c.lastResult = "fallback/entry"

	out := captureStdout(func() {
		ec := c.dispatch(ctx, []string{"search"})
		if ec != 0 {
			t.Fatalf("dispatch(search with fallback) = %d; want 0", ec)
		}
	})
	if !strings.Contains(out, "fallback/entry") {
		t.Fatalf("expected fallback search output to contain entry, got %q", out)
	}
	if c.lastResult != "fallback/entry" {
		t.Fatalf("lastResult = %q; want fallback/entry", c.lastResult)
	}
}

func TestDispatchPickerAction(t *testing.T) {
	c, cfg := testCLI(t)
	initGitRepo(t, cfg.DataDir)

	ctx := context.Background()
	seedGeheim(t, cfg, "picker/entry.txt", []byte("picker content"))

	t.Run("select is no-op", func(t *testing.T) {
		ec := c.dispatchPickerAction(ctx, store.PickerResult{
			Description: "picker/entry.txt",
			Action:      store.PickerSelect,
		})
		if ec != 0 {
			t.Fatalf("dispatchPickerAction(select) = %d; want 0", ec)
		}
	})

	t.Run("cat routes through dispatch", func(t *testing.T) {
		out := captureStdout(func() {
			ec := c.dispatchPickerAction(ctx, store.PickerResult{
				Description: "picker/entry.txt",
				Action:      store.PickerCat,
			})
			if ec != 0 {
				t.Fatalf("dispatchPickerAction(cat) = %d; want 0", ec)
			}
		})
		if !strings.Contains(out, "picker/entry.txt") {
			t.Fatalf("picker cat output missing description, got %q", out)
		}
	})
}

// fakeFzf puts an fzf on PATH that drains the offered rows and then runs body.
func fakeFzf(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncat > /dev/null\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(dir, "fzf"), []byte(script), 0o700); err != nil {
		t.Fatalf("writing fake fzf: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// pickerCLI returns a CLI without a terminal over the named backend, holding
// at least one entry (the picker does not open on an empty store).
func pickerCLI(t *testing.T, backend string) *CLI {
	t.Helper()
	var c *CLI
	if backend == "keepass" {
		c, _ = keepassCLI(t)
	} else {
		var cfg *config.Config
		c, cfg = testCLI(t)
		seedGeheim(t, cfg, "existing/note.txt", []byte("note\n"))
	}
	c.isTTY = func() bool { return false }
	return c
}

// TestHandleEmptyInput_noMatch drives the empty-Enter picker with a fake fzf.
// When the search matches nothing, the real one prints only the pressed key
// and exits 1 (Esc: no output, exit 130). Alt-N needs no entry, so it must
// start `new` regardless, which stops here for lack of a terminal. Any other
// key has no entry to act on and must do nothing.
func TestHandleEmptyInput_noMatch(t *testing.T) {
	const startedNew = "WARN new requires an entry path when not run on a terminal\n"
	cases := []struct {
		name, fzf string
		wantEC    int
		wantOut   string // stdout and stderr together
	}{
		{"alt-n on a row", "echo alt-n; echo 1", 1, startedNew},
		{"alt-n without a match", "echo alt-n; exit 1", 1, startedNew},
		{"enter without a match", "echo enter; exit 1", 0, ""},
		{"alt-d without a match", "echo alt-d; exit 1", 0, ""},
		{"esc", "exit 130", 0, ""},
		{"fzf failure", "exit 2", 1, "WARN fzf failed: exit status 2\n"},
	}
	for _, backend := range []string{"keepass", "geheim"} {
		t.Run(backend, func(t *testing.T) {
			c := pickerCLI(t, backend)
			c.lastResult = "previous"
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					fakeFzf(t, tc.fzf)
					var ec int
					var stderr string
					stdout := captureStdout(func() {
						stderr = captureStderr(func() { ec = c.handleEmptyInput(t.Context()) })
					})
					if out := stdout + stderr; ec != tc.wantEC || out != tc.wantOut {
						t.Errorf("handleEmptyInput = %d, output %q; want %d, %q", ec, out, tc.wantEC, tc.wantOut)
					}
					if c.lastResult != "previous" {
						t.Errorf("lastResult = %q; want it unchanged", c.lastResult)
					}
				})
			}
		})
	}
}

// ---- readPIN ----------------------------------------------------------------

// TestReadPIN_envVar verifies that readPIN returns the $PIN value immediately
// without touching the terminal.
func TestReadPIN_envVar(t *testing.T) {
	t.Setenv("PIN", "s3cret")
	pin, err := readPIN()
	if err != nil {
		t.Fatalf("readPIN: %v", err)
	}
	if pin != "s3cret" {
		t.Errorf("readPIN = %q; want %q", pin, "s3cret")
	}
}

// ---- completionFn -----------------------------------------------------------

// TestCompletionFn_commandsOnly verifies that completionFn (on an empty store)
// returns matching command names and nothing else.
func TestCompletionFn_commandsOnly(t *testing.T) {
	c, _ := testCLI(t)

	results := c.completionFn("", "sy")
	if len(results) != 1 || results[0] != "sync" {
		t.Errorf("completionFn(sy) = %v; want [sync]", results)
	}

	results = c.completionFn("", "")
	if len(results) != len(CommandList) {
		t.Errorf("completionFn('') returned %d results; want %d", len(results), len(CommandList))
	}
}

// ---- makeActionFn -----------------------------------------------------------

// TestMakeActionFn_nil verifies that makeActionFn returns nil for actions
// handled directly by the store (cat, export, pathexport).
func TestMakeActionFn_nil(t *testing.T) {
	c, _ := testCLI(t)
	ctx := context.Background()

	for _, action := range []store.Action{store.ActionCat, store.ActionExport, store.ActionPathExport} {
		fn := c.makeActionFn(ctx, action)
		if fn != nil {
			t.Errorf("makeActionFn(%v) = non-nil; want nil (store handles it internally)", action)
		}
	}
}

// ---- pickerActionArgv -------------------------------------------------------

// TestPickerActionArgv verifies the direct mapping from picker action keys to
// CLI argv commands used by interactive empty-line fzf selection.
func TestPickerActionArgv(t *testing.T) {
	desc := "docs/secret.txt"
	exact := `^docs/secret\.txt$`

	cases := []struct {
		name   string
		action store.PickerAction
		want   []string
	}{
		{name: "select", action: store.PickerSelect, want: nil},
		// The picked description is passed anchored and quoted (exactTerm).
		{name: "cat", action: store.PickerCat, want: []string{"cat", exact}},
		{name: "paste", action: store.PickerPaste, want: []string{"paste", exact}},
		{name: "open", action: store.PickerOpen, want: []string{"open", exact}},
		{name: "edit", action: store.PickerEdit, want: []string{"edit", exact}},
		{name: "user", action: store.PickerUser, want: []string{"user", exact}},
		{name: "url", action: store.PickerURL, want: []string{"url", exact}},
		{name: "rm", action: store.PickerRemove, want: []string{"rm", exact}},
		{name: "new", action: store.PickerNew, want: []string{"new"}},
		{name: "unknown", action: store.PickerAction("weird"), want: nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := pickerActionArgv(tc.action, desc)
			if len(got) != len(tc.want) {
				t.Fatalf("pickerActionArgv(%q) len = %d; want %d (%v)", tc.action, len(got), len(tc.want), got)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("pickerActionArgv(%q)[%d] = %q; want %q", tc.action, i, got[i], tc.want[i])
				}
			}
		})
	}
}

// ---- remaining dispatchSearch branches --------------------------------------

// TestDispatch_searchActions exercises the search-type commands on an empty
// store, confirming the exit code of each without panicking.
func TestDispatch_searchActions(t *testing.T) {
	c, _ := testCLI(t)
	ctx := context.Background()

	// Listing commands act on every match, so no match is an empty success.
	// Single-entry commands (paste, open) must name an entry: no match is an
	// error. edit is refused on geheim even for no matches
	// (TestGeheimWriteCommandsRefused).
	for cmd, want := range map[string]int{"export": 0, "pathexport": 0, "get": 0, "paste": 1, "open": 1} {
		t.Run(cmd, func(t *testing.T) {
			ec := c.dispatch(ctx, []string{cmd, "nonexistent"})
			if ec != want {
				t.Errorf("dispatch(%q, nonexistent) = %d; want %d", cmd, ec, want)
			}
		})
	}
}

type fakeKDBXStore struct {
	overwrites map[string]bool
	upserts    []string
	saved      bool
}

func (f *fakeKDBXStore) UpsertTextEntry(groupPath []string, title, password, notes string) (bool, error) {
	key := strings.Join(groupPath, "/") + "|" + title + "|" + password + "|" + notes
	f.upserts = append(f.upserts, key)
	return f.overwrites[title], nil
}

func (f *fakeKDBXStore) UpsertBinaryEntry(groupPath []string, title, filename string, content []byte) (bool, error) {
	key := strings.Join(groupPath, "/") + "|" + title + "|binary:" + filename
	f.upserts = append(f.upserts, key)
	return f.overwrites[title], nil
}

func (f *fakeKDBXStore) Save() error {
	f.saved = true
	return nil
}

func TestReadPasswordFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".master.pass")
	if err := os.WriteFile(file, []byte("supersecret\n"), 0o600); err != nil {
		t.Fatalf("write password file: %v", err)
	}

	got, err := readPasswordFile(file)
	if err != nil {
		t.Fatalf("readPasswordFile: %v", err)
	}
	if got != "supersecret" {
		t.Fatalf("readPasswordFile = %q; want supersecret", got)
	}
}

func TestDispatch_migrateKDBX_dryRun(t *testing.T) {
	c, cfg := testCLI(t)
	initGitRepo(t, cfg.DataDir)

	ctx := context.Background()
	seedGeheim(t, cfg, "work/entry", []byte("top-secret"))

	srcBinary := filepath.Join(t.TempDir(), "logo.png")
	if err := os.WriteFile(srcBinary, []byte{0, 1, 2, 3}, 0o600); err != nil {
		t.Fatalf("write binary source: %v", err)
	}
	seedGeheimFile(t, cfg, srcBinary, "images/logo.png")

	dbPath := filepath.Join(t.TempDir(), "master")
	if err := os.WriteFile(dbPath, []byte("not-used-in-dry-run"), 0o600); err != nil {
		t.Fatalf("write db file: %v", err)
	}
	passFile := filepath.Join(t.TempDir(), ".master.pass")
	if err := os.WriteFile(passFile, []byte("pw\n"), 0o600); err != nil {
		t.Fatalf("write pass file: %v", err)
	}
	binaryOut := filepath.Join(t.TempDir(), "binary-out")

	out := captureStdout(func() {
		ec := c.dispatch(ctx, []string{
			"migrate-kdbx",
			"--db", dbPath,
			"--pass-file", passFile,
			"--binary-out", binaryOut,
			"--dry-run",
		})
		if ec != 0 {
			t.Fatalf("dispatch(migrate-kdbx dry-run) = %d; want 0", ec)
		}
	})

	if !strings.Contains(out, "text_migrated=1") || !strings.Contains(out, "binary_migrated=1") {
		t.Fatalf("unexpected migrate summary output: %q", out)
	}
	if _, err := os.Stat(filepath.Join(binaryOut, "images", "logo.png")); err == nil {
		t.Fatalf("dry-run should not export binary files")
	}
}

func TestDispatch_migrateKDBX_writesBinaryAndSavesKDBX(t *testing.T) {
	c, cfg := testCLI(t)
	initGitRepo(t, cfg.DataDir)

	ctx := context.Background()
	seedGeheim(t, cfg, "finance/notes", []byte("password: supersecret\nline1\nline2"))

	srcBinary := filepath.Join(t.TempDir(), "blob.bin")
	if err := os.WriteFile(srcBinary, []byte{7, 8, 9}, 0o600); err != nil {
		t.Fatalf("write binary source: %v", err)
	}
	seedGeheimFile(t, cfg, srcBinary, "bin/blob.bin")

	dbPath := filepath.Join(t.TempDir(), "master")
	if err := os.WriteFile(dbPath, []byte("placeholder"), 0o600); err != nil {
		t.Fatalf("write db file: %v", err)
	}
	passFile := filepath.Join(t.TempDir(), ".master.pass")
	if err := os.WriteFile(passFile, []byte("pw\n"), 0o600); err != nil {
		t.Fatalf("write pass file: %v", err)
	}
	binaryOut := filepath.Join(t.TempDir(), "binary-out")

	fake := &fakeKDBXStore{
		overwrites: map[string]bool{"notes": true},
	}
	c.openKDBX = func(path, password string) (migrate.KDBXStore, error) {
		if path != dbPath {
			t.Fatalf("openKDBX path = %q; want %q", path, dbPath)
		}
		if password != "pw" {
			t.Fatalf("openKDBX password = %q; want pw", password)
		}
		return fake, nil
	}
	c.now = func() time.Time { return time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC) }

	out := captureStdout(func() {
		ec := c.dispatch(ctx, []string{
			"migrate-kdbx",
			"--db", dbPath,
			"--pass-file", passFile,
			"--binary-out", binaryOut,
		})
		if ec != 0 {
			t.Fatalf("dispatch(migrate-kdbx) = %d; want 0", ec)
		}
	})

	if !fake.saved {
		t.Fatalf("expected kdbx Save() to be called")
	}
	if len(fake.upserts) != 2 {
		t.Fatalf("expected 2 upserts (text+binary), got %d (%v)", len(fake.upserts), fake.upserts)
	}
	all := strings.Join(fake.upserts, "\n")
	if !strings.Contains(all, "finance|notes|supersecret|line1\nline2") {
		t.Fatalf("missing text upsert payload, got %v", fake.upserts)
	}
	if !strings.Contains(out, "overwritten_text=1") {
		t.Fatalf("expected overwritten_text=1 in summary, got %q", out)
	}

	if !strings.Contains(all, "bin|blob.bin|binary:blob.bin") {
		t.Fatalf("expected binary upsert record, got %v", fake.upserts)
	}
}

// ---- parseBackendFlag -------------------------------------------------------

// TestParseBackendFlag covers the --backend flag extraction.
func TestParseBackendFlag(t *testing.T) {
	cases := []struct {
		name        string
		argv        []string
		wantBackend string
		wantArgv    []string
	}{
		{
			name:        "no flag",
			argv:        []string{"ls"},
			wantBackend: "",
			wantArgv:    []string{"ls"},
		},
		{
			name:        "flag at start",
			argv:        []string{"--backend", "keepass", "ls"},
			wantBackend: "keepass",
			wantArgv:    []string{"ls"},
		},
		{
			name:        "flag at end",
			argv:        []string{"cat", "foo", "--backend", "geheim"},
			wantBackend: "geheim",
			wantArgv:    []string{"cat", "foo"},
		},
		{
			name:        "flag alone",
			argv:        []string{"--backend", "keepass"},
			wantBackend: "keepass",
			wantArgv:    []string{},
		},
		{
			name:        "backend flag without value (treated as no flag)",
			argv:        []string{"--backend"},
			wantBackend: "",
			wantArgv:    []string{"--backend"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotBackend, gotArgv := parseBackendFlag(tc.argv)
			if gotBackend != tc.wantBackend {
				t.Errorf("backend = %q; want %q", gotBackend, tc.wantBackend)
			}
			if len(gotArgv) != len(tc.wantArgv) {
				t.Fatalf("argv len = %d; want %d (%v vs %v)", len(gotArgv), len(tc.wantArgv), gotArgv, tc.wantArgv)
			}
			for i := range gotArgv {
				if gotArgv[i] != tc.wantArgv[i] {
					t.Errorf("argv[%d] = %q; want %q", i, gotArgv[i], tc.wantArgv[i])
				}
			}
		})
	}
}

// ---- parseKDBXPathFlag ------------------------------------------------------

// TestParseKDBXPathFlag covers the --kdbx-path flag extraction.
func TestParseKDBXPathFlag(t *testing.T) {
	cases := []struct {
		name     string
		argv     []string
		wantPath string
		wantArgv []string
	}{
		{
			name:     "no flag",
			argv:     []string{"ls"},
			wantPath: "",
			wantArgv: []string{"ls"},
		},
		{
			name:     "flag at start",
			argv:     []string{"--kdbx-path", "/tmp/db.kdbx", "ls"},
			wantPath: "/tmp/db.kdbx",
			wantArgv: []string{"ls"},
		},
		{
			name:     "flag at end",
			argv:     []string{"cat", "foo", "--kdbx-path", "/home/user/db.kdbx"},
			wantPath: "/home/user/db.kdbx",
			wantArgv: []string{"cat", "foo"},
		},
		{
			name:     "flag alone",
			argv:     []string{"--kdbx-path", "/tmp/db.kdbx"},
			wantPath: "/tmp/db.kdbx",
			wantArgv: []string{},
		},
		{
			name:     "flag without value (treated as no flag)",
			argv:     []string{"--kdbx-path"},
			wantPath: "",
			wantArgv: []string{"--kdbx-path"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotPath, gotArgv := parseKDBXPathFlag(tc.argv)
			if gotPath != tc.wantPath {
				t.Errorf("path = %q; want %q", gotPath, tc.wantPath)
			}
			if len(gotArgv) != len(tc.wantArgv) {
				t.Fatalf("argv len = %d; want %d (%v vs %v)", len(gotArgv), len(tc.wantArgv), gotArgv, tc.wantArgv)
			}
			for i := range gotArgv {
				if gotArgv[i] != tc.wantArgv[i] {
					t.Errorf("argv[%d] = %q; want %q", i, gotArgv[i], tc.wantArgv[i])
				}
			}
		})
	}
}

// ---- resolveBackend ---------------------------------------------------------

// TestResolveBackend covers the flag-over-config priority logic.
func TestResolveBackend(t *testing.T) {
	cases := []struct {
		name      string
		flagValue string
		cfgValue  string
		want      string
	}{
		{name: "flag wins", flagValue: "keepass", cfgValue: "geheim", want: "keepass"},
		{name: "config when no flag", flagValue: "", cfgValue: "keepass", want: "keepass"},
		{name: "default when both empty", flagValue: "", cfgValue: "", want: "keepass"},
		{name: "flag overrides empty config", flagValue: "geheim", cfgValue: "", want: "geheim"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveBackend(tc.flagValue, tc.cfgValue)
			if got != tc.want {
				t.Errorf("resolveBackend(%q, %q) = %q; want %q", tc.flagValue, tc.cfgValue, got, tc.want)
			}
		})
	}
}

// ---- readKeepassPassphrase --------------------------------------------------

// TestReadKeepassPassphrase_envVar verifies that $PIN takes precedence over
// all other sources for the keepass passphrase.
func TestReadKeepassPassphrase_envVar(t *testing.T) {
	t.Setenv("PIN", "envpassword")
	cfg := &config.Config{KDBXPassFile: "/should/not/be/read"}
	got, err := readKeepassPassphrase(cfg)
	if err != nil {
		t.Fatalf("readKeepassPassphrase: %v", err)
	}
	if got != "envpassword" {
		t.Errorf("readKeepassPassphrase = %q; want envpassword", got)
	}
}

// TestReadKeepassPassphrase_passFile verifies that KDBXPassFile is read when
// $PIN is unset.
func TestReadKeepassPassphrase_passFile(t *testing.T) {
	t.Setenv("PIN", "")
	passFile := filepath.Join(t.TempDir(), "kp.pass")
	if err := os.WriteFile(passFile, []byte("filepassword\n"), 0o600); err != nil {
		t.Fatalf("write pass file: %v", err)
	}
	cfg := &config.Config{KDBXPassFile: passFile}
	got, err := readKeepassPassphrase(cfg)
	if err != nil {
		t.Fatalf("readKeepassPassphrase: %v", err)
	}
	if got != "filepassword" {
		t.Errorf("readKeepassPassphrase = %q; want filepassword", got)
	}
}

// ---- readKeepassKeyFile -----------------------------------------------------

// TestReadKeepassKeyFile_empty verifies that an empty KDBXKeyFile returns nil.
func TestReadKeepassKeyFile_empty(t *testing.T) {
	cfg := &config.Config{KDBXKeyFile: ""}
	data, err := readKeepassKeyFile(cfg)
	if err != nil {
		t.Fatalf("readKeepassKeyFile: %v", err)
	}
	if data != nil {
		t.Errorf("readKeepassKeyFile empty = %v; want nil", data)
	}
}

// TestReadKeepassKeyFile_readsBytes verifies that a non-empty KDBXKeyFile
// path returns its contents.
func TestReadKeepassKeyFile_readsBytes(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "kp.key")
	want := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	if err := os.WriteFile(keyFile, want, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	cfg := &config.Config{KDBXKeyFile: keyFile}
	got, err := readKeepassKeyFile(cfg)
	if err != nil {
		t.Fatalf("readKeepassKeyFile: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("readKeepassKeyFile = %v; want %v", got, want)
	}
}

// ---- migrate-kdbx with keepass backend guard --------------------------------

// TestDispatch_migrateKDBX_blockedWithKeepassBackend verifies that
// migrate-kdbx returns exit code 1 when the effective backend is "keepass".
// The guard in cmdMigrateKDBX checks c.effectiveBackend (not c.cfg.Backend),
// so we must set that field directly to exercise the actual guard path.
func TestDispatch_migrateKDBX_blockedWithKeepassBackend(t *testing.T) {
	c, _ := testCLI(t)
	// Set effectiveBackend directly — cmdMigrateKDBX checks this field rather
	// than cfg.Backend so that --backend flag overrides are also caught.
	c.effectiveBackend = "keepass"

	ec := c.dispatch(context.Background(), []string{"migrate-kdbx"})
	if ec != 1 {
		t.Errorf("dispatch(migrate-kdbx) with keepass effectiveBackend = %d; want 1", ec)
	}
}
