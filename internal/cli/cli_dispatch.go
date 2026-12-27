// Package cli — shell loop and command dispatcher.
//
// This file implements the interactive readline shell loop (shellLoop) and the
// two-tier command dispatcher (dispatch → dispatchSimple | dispatchSearch).
// It intentionally contains no flag parsing or backend construction; those
// responsibilities live in cli_flags.go and cli_backend.go respectively.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"git.buetow.org/foostore/internal/shell"
	"git.buetow.org/foostore/internal/store"
	"git.buetow.org/foostore/internal/version"
)

// run dispatches a single command (when argv is non-empty and no shell flag is
// set) or enters the interactive shell loop.  Returns an exit code.
func (c *CLI) run(ctx context.Context, argv []string) int {
	// Enter shell mode when: no arguments, $FOOSTORE_SHELL is set, or the first
	// argument is "shell".  Mirrors the Ruby shell_loop entry conditions.
	enterShell := len(argv) == 0 ||
		os.Getenv("FOOSTORE_SHELL") != "" ||
		(len(argv) > 0 && argv[0] == "shell")

	if enterShell {
		return c.shellLoop(ctx)
	}

	return c.dispatch(ctx, argv)
}

// shellLoop runs the interactive readline loop, reading commands until the
// user presses Ctrl+D (EOF) or types "exit".  Mirrors Ruby#shell_loop.
// c.lastResult is updated by dispatch and accessible between iterations.
func (c *CLI) shellLoop(ctx context.Context) int {
	ec := 0
	logMsg("Interactive mode (vi keys): Ctrl-] for normal mode, i for insert | empty Enter: fuzzy picker | new: create entry | contacts: address book | help")

	for {
		line, err := c.sh.ReadLine(ctx)
		if err == io.EOF {
			break // Ctrl+D — clean exit.
		}
		if errors.Is(err, shell.ErrInterrupt) {
			continue // Ctrl+C drops the line; Ctrl+D or "exit" leaves.
		}
		if err != nil {
			warn(fmt.Sprintf("readline error: %v", err))
			continue
		}

		// Quote-aware split so entry names with spaces can be typed.
		argv, err := splitArgs(line)
		if err != nil {
			warn(err.Error())
			continue
		}
		if len(argv) == 0 {
			ec = c.handleEmptyInput(ctx)
			continue
		}

		// "last" and "exit" are intercepted before dispatch.
		if argv[0] == "last" {
			fmt.Println(c.lastResult)
			continue
		}
		if argv[0] == "exit" {
			logMsg("Good bye")
			break
		}

		ec = c.dispatch(ctx, argv)
	}

	return ec
}

// handleEmptyInput handles an empty input line in the shell loop by running
// the fzf picker.  Updates c.lastResult when a selection is made and
// dispatches the chosen picker action.  Returns an exit code.
func (c *CLI) handleEmptyInput(ctx context.Context) int {
	c.reloadIfChanged()
	result, fzfErr := c.st.FzfInteractive(ctx)
	if fzfErr != nil {
		warn(fzfErr.Error())
		return 1
	}
	// Cancelled, or the search matched nothing. "new" needs no row, so it runs
	// even then.
	if result.Description == "" && result.Action != store.PickerNew {
		return 0
	}
	// "new" ignores the highlighted row, so it must not become lastResult.
	if result.Action != store.PickerNew {
		c.lastResult = result.Description
		logMsg(fmt.Sprintf("Picked: %s", result.Description))
	}
	return c.dispatchPickerAction(ctx, result)
}

// pickerCommands maps picker actions to the command they run on the picked
// entry.
var pickerCommands = map[store.PickerAction]string{
	store.PickerCat:    "cat",
	store.PickerPaste:  "paste",
	store.PickerOpen:   "open",
	store.PickerEdit:   "edit",
	store.PickerUser:   "user",
	store.PickerURL:    "url",
	store.PickerRemove: "rm",
}

// pickerActionArgv maps a picker action to the argv slice for dispatch.
// The description is passed as an anchored, quoted pattern (exactTerm): the
// user picked ONE row, so the command must not also hit entries whose names
// merely contain it. Returns nil for actions without a command (PickerSelect).
func pickerActionArgv(action store.PickerAction, description string) []string {
	if action == store.PickerNew {
		return []string{"new"}
	}
	if cmd, ok := pickerCommands[action]; ok {
		return []string{cmd, exactTerm(description)}
	}
	return nil
}

// dispatchPickerAction converts a PickerResult into an argv and dispatches it.
// Returns 0 for picker actions that have no CLI command equivalent.
func (c *CLI) dispatchPickerAction(ctx context.Context, result store.PickerResult) int {
	argv := pickerActionArgv(result.Action, result.Description)
	if len(argv) == 0 {
		return 0
	}
	return c.dispatch(ctx, argv)
}

// dispatch routes a parsed argv slice to the appropriate handler.
// It returns an exit code and updates c.lastResult when a non-empty result
// is produced.  The function delegates to dispatchSimple and dispatchSearch.
func (c *CLI) dispatch(ctx context.Context, argv []string) int {
	if len(argv) == 0 {
		result, err := c.st.Fzf(ctx)
		if err != nil {
			warn(err.Error())
			return 1
		}
		if result != "" {
			c.lastResult = result
		}
		return 0
	}

	cmd := argv[0]
	// Never act on a database that was replaced on disk meanwhile.
	c.reloadIfChanged()

	// Commands handled by dispatchSimple (no search term needed).
	if ec, result, handled := c.dispatchSimple(ctx, argv, cmd); handled {
		if result != "" {
			c.lastResult = result
		}
		return ec
	}

	// Commands that require a search term (argv[1] or fallback to c.lastResult).
	ec, result := c.dispatchSearch(ctx, argv, cmd)
	if result != "" {
		c.lastResult = result
	}
	return ec
}

// dispatchSimple handles commands that don't take a search term.
// Returns (exitCode, lastResult, handled).  handled=false means the command
// is not in this set and should fall through to dispatchSearch. The commands
// are grouped by kind so each switch stays readable: entries and files here,
// git/housekeeping in dispatchRepo, informational ones in dispatchInfo.
func (c *CLI) dispatchSimple(ctx context.Context, argv []string, cmd string) (int, string, bool) {
	switch cmd {
	case "contacts":
		return runOp(func() error { return c.contacts(ctx, argv[1:]) }), "", true
	case "ls":
		return c.cmdLs(ctx), "", true
	case "new", "add":
		ec, created := c.cmdNew(ctx, argv)
		return ec, created, true
	case "gen":
		return c.cmdGen(ctx, argv), "", true
	case "mv":
		ec, moved := c.cmdMv(ctx, argv)
		return ec, moved, true
	case "import":
		return c.cmdImport(ctx, argv), "", true
	case "import_r":
		return c.cmdImportR(ctx, argv), "", true
	case "attach":
		return c.cmdAttach(ctx, argv), "", true
	case "migrate-kdbx":
		return c.cmdMigrateKDBX(ctx, argv), "", true
	}
	if ec, handled := c.dispatchRepo(ctx, cmd); handled {
		return ec, "", true
	}
	if ec, handled := c.dispatchInfo(argv, cmd); handled {
		return ec, "", true
	}
	// Not a simple command — let dispatchSearch handle it.
	return 0, "", false
}

// cmdLs lists every entry.
func (c *CLI) cmdLs(ctx context.Context) int {
	indexes, err := c.st.Search(ctx, ".", store.ActionNone, nil, printIndex)
	if err != nil {
		warn(err.Error())
		return 1
	}
	logMsg(fmt.Sprintf("%d entries", len(indexes)))
	return 0
}

// dispatchRepo handles the git and housekeeping commands. sync, reset and
// fullcommit can rewrite the database file, so they go through runRepoOp,
// which reloads the in-memory copy afterwards.
func (c *CLI) dispatchRepo(ctx context.Context, cmd string) (int, bool) {
	switch cmd {
	case "sync":
		return c.runRepoOp(func() error { return c.g.Sync(ctx, c.cfg.SyncRepos) }), true
	case "status":
		return runOp(func() error { return c.g.Status(ctx) }), true
	case "commit":
		return runOp(func() error { return c.g.Commit(ctx) }), true
	case "reset":
		return c.runRepoOp(func() error { return c.g.Reset(ctx) }), true
	case "fullcommit":
		// sync → commit → sync lives in Gitter.FullCommit so the read-only
		// geheim git client can refuse before the first sync.
		return c.runRepoOp(func() error { return c.g.FullCommit(ctx, c.cfg.SyncRepos) }), true
	case "shred":
		return runOp(func() error { return c.st.ShredAllExported(ctx) }), true
	}
	return 0, false
}

// dispatchInfo handles commands that only print something.
func (c *CLI) dispatchInfo(argv []string, cmd string) (int, bool) {
	switch cmd {
	case "version":
		logMsg(fmt.Sprintf("foostore %s", version.Version))
	case "commands":
		for _, name := range CommandList {
			fmt.Println(name)
		}
	case "fish":
		// Print the fish shell integration script to stdout so users can source it:
		//   foostore fish | source
		return c.cmdFish(os.Stdout), true
	case "read":
		// "read" is the machine-facing command and is normally handled before
		// the interactive CLI exists (see MachineReadArgs). Reaching it here
		// means the interactive shell or an unexpected argv shape; it must
		// never look like a successful read with empty output.
		logMsg("read is the machine-facing command; run it directly: foostore read --help")
		return readExitUsage, true
	case "write":
		// Same as read: the machine-facing write runs before the interactive
		// CLI exists (MachineWriteArgs); in the shell it must not look like a
		// successful write.
		logMsg("write is the machine-facing command; run it directly: foostore write --help")
		return readExitUsage, true
	case "help":
		return printHelpFor(argv[1:]), true
	case "shell":
		// When typed in the shell loop, "shell" is intercepted by run() before
		// dispatch is called, so this branch only fires in one-shot mode where
		// switching to interactive mode is not meaningful.
		logMsg("Use foostore without arguments to enter interactive mode")
	case "exit":
		logMsg("Good bye")
	case "last":
		// In shell mode "last" is intercepted by shellLoop; in one-shot mode
		// there is no persistent lastResult, so we print the zero value.
		fmt.Println(c.lastResult)
	default:
		return 0, false
	}
	return 0, true
}

// runOp runs a no-argument git (or store) operation and maps its error to an
// exit code, printing a warning on failure. Each op closure captures ctx from
// its call site, so none is passed here.
func runOp(op func() error) int {
	if err := op(); err != nil {
		warn(err.Error())
		return 1
	}
	return 0
}

// runRepoOp is runOp for git operations that can rewrite the database file
// (sync pulls, reset, fullcommit): the in-memory copy is reloaded afterwards,
// even when the operation failed half-way, so the next command neither shows
// stale entries nor overwrites what was pulled.
func (c *CLI) runRepoOp(op func() error) int {
	defer c.reloadIfChanged()
	return runOp(op)
}

// searchTerm returns the term for a search-type command: the explicit
// argument, else the last result addressed exactly (it names one entry, so it
// must not be re-read as a regex), else "" (callers then open the picker).
func (c *CLI) searchTerm(argv []string) string {
	if len(argv) > 1 {
		return argv[1]
	}
	if c.lastResult != "" {
		return exactTerm(c.lastResult)
	}
	return ""
}

// dispatchSearch handles commands that take a search term.
//
// Listing commands (search, and cat/get/export/pathexport with a term) act on
// every regex match. Everything else acts on exactly one entry, resolved via
// resolveOne (fzf when the term is missing or ambiguous). No command treats a
// missing term as "all entries" except the harmless listing in search.
func (c *CLI) dispatchSearch(ctx context.Context, argv []string, cmd string) (int, string) {
	term := c.searchTerm(argv)

	switch cmd {
	case "search":
		return c.cmdSearchOnly(ctx, term)
	case "get", "cat", "export", "pathexport":
		return c.cmdMulti(ctx, cmd, term)
	case "paste", "user", "url":
		return c.cmdCopyField(ctx, cmd, term, argv)
	case "otp":
		return c.cmdOTP(ctx, term, argv)
	case "open", "edit":
		return c.cmdOne(ctx, cmd, term)
	case "rm":
		// rm parses its own --yes flag, so it gets argv, not argv[1].
		return c.cmdRm(ctx, argv)
	case "attachments":
		return c.cmdAttachmentsOf(ctx, term)
	default:
		// Unknown command: treat as a search term, mirroring Ruby's else branch.
		// This allows bare search terms to be typed without prefixing "search".
		return c.cmdSearchFallback(ctx, cmd)
	}
}

// cmdMulti runs cat/get/export/pathexport over every match of term. Without
// a term it asks for one entry in the picker instead of dumping the whole
// store to the terminal or the export directory.
func (c *CLI) cmdMulti(ctx context.Context, cmd, term string) (int, string) {
	if term == "" {
		desc, ok, err := c.resolveOne(ctx, "", false)
		if err != nil {
			warn(err.Error())
			return 1, ""
		}
		if !ok {
			return 0, ""
		}
		term = exactTerm(desc)
	}
	action := store.ActionCat // "get" is an alias for "cat"
	if a, ok := SearchActions[cmd]; ok {
		action = a
	}
	return c.cmdSearchAction(ctx, term, action, nil)
}

// cmdAttachmentsOf resolves term to one text entry and lists its attachments.
func (c *CLI) cmdAttachmentsOf(ctx context.Context, term string) (int, string) {
	if strings.TrimRight(term, "/") == "" && term != "" {
		return c.cmdAttachments(ctx, term)
	}
	desc, ok, err := c.resolveOne(ctx, strings.TrimRight(term, "/"), true)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if !ok {
		return 0, ""
	}
	return c.cmdAttachments(ctx, desc)
}

// cmdSearchFallback treats an unrecognised command as a search term.  This
// mirrors the Ruby else branch in dispatch and allows users to type bare
// search terms in the shell loop.
func (c *CLI) cmdSearchFallback(ctx context.Context, term string) (int, string) {
	indexes, err := c.st.Search(ctx, term, store.ActionNone, nil, printIndex)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if len(indexes) > 0 {
		return 0, indexes[0].Description
	}
	return 0, ""
}

// cmdSearchOnly runs a search without any action and returns the result.
func (c *CLI) cmdSearchOnly(ctx context.Context, term string) (int, string) {
	indexes, err := c.st.Search(ctx, term, store.ActionNone, nil, printIndex)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if len(indexes) > 0 {
		return 0, indexes[0].Description
	}
	return 0, ""
}

// cmdSearchAction runs a search with the given action and optional callback.
func (c *CLI) cmdSearchAction(ctx context.Context, term string, action store.Action, actionFn func(context.Context, *store.Index, *store.Data) error) (int, string) {
	indexes, err := c.st.Search(ctx, term, action, actionFn, printIndex)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if len(indexes) > 0 {
		return 0, indexes[0].Description
	}
	return 0, ""
}
