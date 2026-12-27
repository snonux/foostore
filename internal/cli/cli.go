// Package cli implements the command-line interface for foostore.
// It mirrors the Ruby CLI class (geheim.rb lines 551-713): parsing argv,
// dispatching commands, and running an optional interactive readline shell.
// Run() is the top-level entry point called by cmd/foostore/main.go.
//
// Responsibilities are split across several files to keep each focused:
//   - cli.go          — CLI struct, constructors (New/newCLI), Run, shell completion, logging helpers
//   - cli_flags.go    — argv flag parsing (parseBackendFlag, parseKDBXPathFlag, parseFlagValue)
//   - cli_backend.go  — backend factory (buildBackend, buildGeheimBackend, buildKeepassBackend, ...)
//   - cli_dispatch.go — shell loop (shellLoop) and command dispatcher (dispatch, dispatchSimple, dispatchSearch)
//   - cli_commands.go — file command handlers (cmdImport, cmdAttach, …) and action-function factories
//   - cli_new.go      — new/add (editor template, stdin) and gen (password generator)
//   - cli_entry.go    — single-entry commands: paste/user/url, otp, mv, edit/open, rm
//   - cli_select.go   — resolveOne: search term → exactly one entry (fzf when ambiguous)
//   - cli_args.go     — quote-aware tokenizer for shell lines
//   - cli_caps.go     — optional backend capabilities (create, fields, rename, otp, reload)
//   - cli_help.go     — help text and per-command usage
//   - cli_fish.go     — fish subcommand: generates fish shell integration script (completions + ge wrapper)
//   - cli_paths.go    — shared path utilities (readPasswordFile, resolveHomeDir, expandHome)
//   - cli_read.go     — machine-facing `read` command orchestration and exit-code mapping
//   - cli_read_args.go — MachineReadArgs: detect read invocations and strip the command word
//   - cli_read_flags.go — read flag table and parseReadFlags
//   - cli_write.go — machine-facing write: MachineWriteArgs, flags, value source
//   - cli_read_credentials.go — non-interactive passphrase/key-file resolution for machine read
//   - cli_read_usage.go — readUsage machine-facing help text (gonf contract document)
//   - cli_read_unix.go / cli_read_other.go — platform credential FD and owner-only checks
//   - migrate_kdbx.go — thin CLI handler for migrate-kdbx; delegates logic to internal/migrate
package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"git.buetow.org/foostore/internal/backend"
	"git.buetow.org/foostore/internal/clipboard"
	"git.buetow.org/foostore/internal/config"
	"git.buetow.org/foostore/internal/migrate"
	"git.buetow.org/foostore/internal/shell"
	"git.buetow.org/foostore/internal/store"
)

// CommandList drives tab completion and the commands listing.
var CommandList = []string{
	"ls", "search", "cat", "paste", "user", "url", "otp", "get", "new", "add", "gen", "export", "pathexport",
	"open", "edit", "mv", "import", "import_r", "attach", "attachments", "rm", "sync", "status", "commit",
	"reset", "fullcommit", "shred", "migrate-kdbx", "fish", "version", "commands", "help", "shell",
	"exit", "last", "read", "write", "contacts",
}

// entryCommands are the commands whose argument is an entry, used to decide
// when tab completion offers entry names.
var entryCommands = map[string]bool{
	"search": true, "cat": true, "get": true, "paste": true, "user": true, "url": true,
	"otp": true, "export": true, "pathexport": true, "open": true, "edit": true,
	"mv": true, "rm": true, "attachments": true, "new": true, "add": true,
}

// SearchActions maps command names to store.Action values for commands that
// accept a search term and perform an action on each match.  Mirrors the Ruby
// SEARCH_ACTIONS constant.
var SearchActions = map[string]store.Action{
	"cat":        store.ActionCat,
	"paste":      store.ActionPaste,
	"export":     store.ActionExport,
	"pathexport": store.ActionPathExport,
	"edit":       store.ActionEdit,
	"open":       store.ActionOpen,
}

// CLI holds all runtime dependencies created during New().
// lastResult is updated by dispatch and used as a fallback search term when
// a search-based command is invoked without an explicit term (mirrors Ruby's
// @last_result instance variable).
//
// st is declared as backend.Backend (interface) rather than *store.Store
// (concrete type) so that alternative backends (e.g. KeePass) can be swapped
// in without touching the dispatch or shell-loop logic. The read-only legacy
// geheim backend is *store.Store, which satisfies Backend via the compile-time
// check in internal/backend/backend.go; its write methods return
// store.ErrReadOnly, which dispatch surfaces as a WARN line and exit code 1.
//
// g is declared as Gitter (defined in git.go in this package) rather than
// *git.Git so that the keepass backend can supply a *git.NoOp when the kdbx
// file lives outside a git repository, and the geheim backend a *git.ReadOnly
// that refuses commit/reset/fullcommit. Dispatch code requires no nil checks;
// it always calls through the interface regardless of whether real git
// operations or no-ops are performed.
//
// effectiveBackend is the resolved backend name (after applying the --backend
// flag override on top of cfg.Backend).  Guards such as cmdMigrateKDBX use
// this field so they reflect the actual runtime backend, not just the config file value.
type CLI struct {
	cfg              *config.Config
	st               backend.Backend
	g                Gitter // *git.Git, *git.NoOp (kdbx outside a repo) or *git.ReadOnly (geheim)
	clip             *clipboard.Clipboard
	sh               *shell.Shell
	openKDBX         func(string, string) (migrate.KDBXStore, error)
	now              func() time.Time
	lastResult       string // most recent search result description
	effectiveBackend string // resolved backend: --backend flag > cfg.Backend > "keepass"

	// isTTY overrides terminal detection (tests); nil means "ask the OS about
	// stdin". Interactive-only behaviour (fzf disambiguation, the editor
	// template of `new`) is switched off without a terminal.
	isTTY func() bool
	// openGrace is how long `open` keeps an export on disk when there is no
	// terminal to wait for Enter on.
	openGrace time.Duration
}

// interactive reports whether the user can be asked something.
func (c *CLI) interactive() bool {
	if c.isTTY != nil {
		return c.isTTY()
	}
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// timeNow returns the injectable clock, defaulting to time.Now.
func (c *CLI) timeNow() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// New initialises all runtime dependencies (config, PIN, cipher, store, git,
// clipboard, shell) and returns a ready-to-use CLI.  argv (typically
// os.Args[1:] after standard flags) is parsed for --backend and --kdbx-path
// flags before initialisation so the correct backend is instantiated from the
// start.  cmd/foostore/main.go calls New with a signal-cancellable context so
// that long-running operations (fzf, external editors) are interrupted cleanly
// on SIGINT/SIGTERM.
func New(ctx context.Context, argv []string) (*CLI, error) {
	backendName, _ := parseBackendFlag(argv)
	kdbxPath, _ := parseKDBXPathFlag(argv)
	return newCLI(ctx, backendName, kdbxPath)
}

// Run dispatches argv (typically os.Args[1:]) to the appropriate handler or
// enters the interactive shell loop.  The --backend and --kdbx-path flags are
// stripped from argv before dispatch because they were already consumed by New.
// Returns an exit code suitable for os.Exit.  The caller is responsible for
// calling sh.Close() when done; cmd/foostore/main.go does this via defer.
func (c *CLI) Run(ctx context.Context, argv []string) int {
	defer c.sh.Close()
	_, strippedArgv := parseBackendFlag(argv)
	_, strippedArgv = parseKDBXPathFlag(strippedArgv)
	return c.run(ctx, strippedArgv)
}

// newCLI initialises all dependencies: config, PIN/passphrase, cipher or
// keepass credentials, store or keepass backend, git, clipboard, and
// interactive shell.  backendName overrides cfg.Backend when non-empty
// (supplied from the --backend CLI flag); kdbxPath overrides cfg.KDBXPath when
// non-empty (supplied from the --kdbx-path CLI flag).  Empty strings mean "use
// the config file value".  Mirrors the Ruby CLI#initialize logic.
func newCLI(ctx context.Context, backendName, kdbxPath string) (*CLI, error) {
	cfg := config.Load()

	// Apply CLI flag overrides before building the backend.
	if kdbxPath != "" {
		cfg.KDBXPath = kdbxPath
	}

	// Resolve the effective backend: flag overrides config, config defaults to "keepass".
	effectiveBackend := resolveBackend(backendName, cfg.Backend)

	st, g, err := buildBackend(ctx, &cfg, effectiveBackend)
	if err != nil {
		return nil, err
	}

	clip := clipboard.New(cfg.GnomeClipboardCmd, cfg.MacOSClipboardCmd)
	clip.ClearAfter = time.Duration(cfg.ClipboardClearSeconds) * time.Second

	c := &CLI{
		cfg:              &cfg,
		st:               st,
		g:                g,
		clip:             clip,
		openKDBX:         migrate.OpenKDBXStore,
		now:              time.Now,
		effectiveBackend: effectiveBackend,
		openGrace:        5 * time.Second,
	}

	// Create the shell with a completion function that references the CLI.
	// The completionFn must be defined after c is assigned so it can close
	// over c.
	sh, err := shell.New(c.completionFn)
	if err != nil {
		return nil, fmt.Errorf("initialising shell: %w", err)
	}
	c.sh = sh

	return c, nil
}

// completionFn is the shell's tab completion. before is the line up to the
// word being completed, prefix that word.
//
//   - first word: commands, plus entry names (a bare word is a search)
//   - argument of an entry command: entry names
//   - anything else (file arguments, flags): nothing
//
// Entry names are always offered: the store is already unlocked in this
// process, so there is nothing to protect by hiding them. (The Ruby original
// only completed them when $PIN was set.)
func (c *CLI) completionFn(before, prefix string) []string {
	words := strings.Fields(before)
	if len(words) == 0 {
		var results []string
		for _, cmd := range CommandList {
			if strings.HasPrefix(cmd, prefix) {
				results = append(results, cmd)
			}
		}
		return append(results, c.completeEntries(prefix)...)
	}
	if words[0] == "contacts" {
		var results []string
		if len(words) == 1 {
			for _, op := range []string{"list", "search", "show", "new", "edit", "rm", "sync"} {
				if strings.HasPrefix(op, prefix) {
					results = append(results, op)
				}
			}
		} else if book, ok := c.st.(addressBook); ok && (words[1] == "show" || words[1] == "edit" || words[1] == "rm") {
			all, _ := book.Contacts(context.Background(), "")
			for _, p := range all {
				if name := escapeArg(p.Name); strings.HasPrefix(name, prefix) {
					results = append(results, name)
				}
			}
		}
		return results
	}
	if entryCommands[words[0]] {
		return c.completeEntries(prefix)
	}
	return nil
}

// completeEntries returns the entry descriptions starting with prefix,
// escaped so the shell tokenizer reads each back as one argument.
func (c *CLI) completeEntries(prefix string) []string {
	if c.st == nil {
		return nil
	}
	var results []string
	_ = c.st.WalkIndexes(context.Background(), "", func(idx *store.Index) error {
		if desc := escapeArg(idx.Description); strings.HasPrefix(desc, prefix) {
			results = append(results, desc)
		}
		return nil
	})
	return results
}

// ---- Logging helpers (mirror Ruby Log module) --------------------------------

// logMsg prints a "> " prefixed message to stdout.
// Placed above printHelp for readability; Go resolves package-level names across the whole file.
func logMsg(msg string) { fmt.Printf("> %s\n", msg) }

// warn prints a "WARN " prefixed message to stderr.
// Placed above printHelp for readability; Go resolves package-level names across the whole file.
func warn(msg string) { fmt.Fprintf(os.Stderr, "WARN %s\n", msg) }
