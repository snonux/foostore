// Package cli — help text.
package cli

import (
	"fmt"
	"strings"
)

// helpGroup is one section of the command overview.
type helpGroup struct {
	title string
	lines []string // "usage<TAB>summary"
}

// helpGroups is the single source for `help` and `help COMMAND`. The first
// word of each usage is the command name (alternatives separated by "|").
var helpGroups = []helpGroup{
	{"Find", []string{
		"(empty line)\tfuzzy picker over all entries (shell mode)",
		"ls\tlist every entry",
		"search TERM\tlist entries matching the regex TERM",
		"TERM\tsame as search TERM",
		"last\tprint the last result (default entry for the next command)",
	}},
	{"Read (one entry; fzf asks when TERM is missing or ambiguous)", []string{
		"paste [TERM] [FIELD]\tcopy the password (or FIELD) to the clipboard",
		"user|url [TERM]\tcopy the user name / URL to the clipboard",
		"otp [TERM] [-c]\tprint (or copy) the current TOTP code",
		"cat|get [TERM]\tprint entries; with TERM every match is printed",
		"open [TERM]\texport, open in the OS viewer, shred",
		"export|pathexport [TERM]\twrite to the export directory (pathexport keeps the path)",
		"attachments [TERM]\tlist the attachments of an entry",
	}},
	{"Address book (KeePass)", []string{
		"contacts [list | search TEXT | show NAME | new [NAME] | edit NAME | rm [--yes] NAME | sync [--dry-run]]\topen the contact picker, manage contacts or sync via CardDAV",
	}},
	{"Write", []string{
		"new|add [PATH] [--gen N] [--user U] [--url URL]\tcreate an entry in $EDITOR (generated password); reads stdin when piped",
		"edit [TERM]\tedit an entry in $EDITOR",
		"mv ENTRY NEWPATH\trename or move an entry",
		"rm [--yes] [TERM]\tdelete one entry or attachment (asks y/n; --yes/-y: no prompt, TERM must match one entry: anchor it, ^Group/Title$)",
		"import FILE [DEST] [force]\tstore a file (as attachment unless it is field text)",
		"import_r DIRECTORY [DEST]\timport a directory tree",
		"attach FILE PARENT [NAME] [force]\tattach a file to an existing entry",
		"gen [LENGTH] [-c] [-n]\tgenerate a password (-c copy, -n no symbols)",
	}},
	{"Sync and housekeeping", []string{
		"sync|status|commit|reset|fullcommit\tgit operations on the store directory",
		"shred\tdestroy everything in the export directory",
		"migrate-kdbx [--db PATH] [--pass-file PATH] [--binary-out PATH] [--dry-run]\tcopy a geheim store into KeePass",
	}},
	{"Other", []string{
		"read [--field NAME] [--exact] [--raw] [--non-interactive] [--timeout DURATION] REFERENCE\tmachine-facing exact read (run as its own command)",
		"write --field NAME [--create] [--exact] [--non-interactive] [--timeout DURATION] REFERENCE\tmachine-facing exact field write, value on stdin (run as its own command)",
		"fish\tprint the fish shell integration",
		"version|commands|help [COMMAND]|shell|exit\t",
	}},
}

const helpPreamble = `Global flags (must appear before the command):
  --backend keepass|geheim   select backend (overrides config; default keepass)
  --kdbx-path PATH           path to .kdbx file (overrides config, keepass only)

The legacy geheim backend (AES-256-CBC, static IV, no MAC) is read-only:
new, add, import, import_r, attach, edit, mv, rm, commit, reset and fullcommit
are refused. Copy it into KeePass with migrate-kdbx and use the keepass backend.

TERM is a regular expression. In the shell, quote names with spaces
("Bank/My Account") and use Ctrl-] for vi normal mode.
`

// printHelp prints the grouped command overview.
func printHelp() {
	var b strings.Builder
	b.WriteString(helpPreamble)
	for _, g := range helpGroups {
		fmt.Fprintf(&b, "\n%s:\n", g.title)
		for _, line := range g.lines {
			usage, summary, _ := strings.Cut(line, "\t")
			fmt.Fprintf(&b, "  %-34s %s\n", usage, summary)
		}
	}
	logMsg(strings.TrimRight(b.String(), "\n"))
}

// printHelpFor prints the overview, or with a command name just that
// command's usage line. Returns an exit code (1 for an unknown command).
func printHelpFor(args []string) int {
	if len(args) == 0 {
		printHelp()
		return 0
	}
	for _, g := range helpGroups {
		for _, line := range g.lines {
			usage, summary, _ := strings.Cut(line, "\t")
			if usageNames(usage)[args[0]] {
				logMsg(usage)
				if summary != "" {
					logMsg("  " + summary)
				}
				return 0
			}
		}
	}
	warn(fmt.Sprintf("no help for %q; run help for the command list", args[0]))
	return 1
}

// usageNames returns the command names a usage line documents: the "|"
// alternatives of its leading words ("version|commands|help [COMMAND]|shell").
func usageNames(usage string) map[string]bool {
	names := make(map[string]bool)
	for _, alt := range strings.Split(usage, "|") {
		if fields := strings.Fields(alt); len(fields) > 0 {
			names[fields[0]] = true
		}
	}
	return names
}
