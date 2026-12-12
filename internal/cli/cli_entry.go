// Package cli — commands that act on exactly one entry: copying fields
// (paste, user, url), TOTP (otp), rename (mv) and the single-entry forms of
// edit, open and rm. All of them resolve their term with resolveOne.
package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"git.buetow.org/foostore/internal/keepass"
	"git.buetow.org/foostore/internal/store"
)

// copyFieldFor maps a copy command to the field it copies by default.
var copyFieldFor = map[string]string{"paste": "password", "user": "user", "url": "url"}

// copySecret puts value on the clipboard and confirms it WITHOUT echoing the
// value; what names the thing copied ("password of web/github").
func (c *CLI) copySecret(ctx context.Context, value, what string) error {
	if c.clip == nil {
		return fmt.Errorf("no clipboard available")
	}
	if err := c.clip.Copy(ctx, value); err != nil {
		return err
	}
	msg := "Copied " + what + " to the clipboard"
	if c.clip.ClearAfter > 0 && c.clip.CanClear() {
		msg += fmt.Sprintf(" (clears in %ds)", int(c.clip.ClearAfter.Seconds()))
	}
	logMsg(msg)
	return nil
}

// cmdCopyField implements paste/user/url: resolve one text entry and copy one
// of its fields. `paste ENTRY FIELD` copies any field by name.
func (c *CLI) cmdCopyField(ctx context.Context, cmd, term string, argv []string) (int, string) {
	desc, ok, err := c.resolveOne(ctx, term, true)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if !ok {
		return 0, ""
	}
	field := copyFieldFor[cmd]
	if cmd == "paste" && len(argv) > 2 {
		field = argv[2]
	}
	fr, hasFields := c.st.(fieldReader)
	if !hasFields {
		return c.copyLegacy(ctx, cmd, desc)
	}
	value, err := fr.Field(ctx, desc, field)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if value == "" && field == "password" {
		return c.pasteFromNotes(ctx, fr, desc)
	}
	if value == "" {
		warn(fmt.Sprintf("entry %q has no %s", desc, field))
		return 1, desc
	}
	if err := c.copySecret(ctx, value, field+" of "+desc); err != nil {
		warn(err.Error())
		return 1, desc
	}
	return 0, desc
}

// pasteFromNotes handles entries without a password field: migrated geheim
// entries often keep "user:password" inside the notes. Only the notes are
// searched for that pattern — never the formatted entry, whose "URL:
// https://..." line would be mistaken for a credential.
func (c *CLI) pasteFromNotes(ctx context.Context, fr fieldReader, desc string) (int, string) {
	notes, err := fr.Field(ctx, desc, "notes")
	if err != nil {
		warn(err.Error())
		return 1, desc
	}
	if err := c.clip.Paste(ctx, notes); err != nil {
		warn(fmt.Sprintf("entry %q has no password field and no user:password in its notes (%v)", desc, err))
		return 1, desc
	}
	return 0, desc
}

// copyLegacy is paste on a backend without fields (geheim): the whole content
// is scanned for "user:password" as it always was. user/url have no meaning
// there.
func (c *CLI) copyLegacy(ctx context.Context, cmd, desc string) (int, string) {
	if cmd != "paste" {
		warn(c.errUnsupported(cmd).Error())
		return 1, ""
	}
	return c.cmdSearchAction(ctx, exactTerm(desc), store.ActionPaste, c.makePasteActionFn())
}

// cmdOTP prints the current TOTP code of an entry: otp ENTRY [-c].
func (c *CLI) cmdOTP(ctx context.Context, term string, argv []string) (int, string) {
	src, ok := c.st.(otpSource)
	if !ok {
		warn(c.errUnsupported("otp").Error())
		return 1, ""
	}
	desc, picked, err := c.resolveOne(ctx, term, true)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if !picked {
		return 0, ""
	}
	code, remaining, err := src.OTP(ctx, desc, c.timeNow())
	if err != nil {
		warn(err.Error())
		return 1, desc
	}
	if len(argv) > 2 && argv[2] == "-c" {
		if err := c.copySecret(ctx, code, fmt.Sprintf("OTP of %s (valid %ds)", desc, remaining)); err != nil {
			warn(err.Error())
			return 1, desc
		}
		return 0, desc
	}
	fmt.Println(code)
	logMsg(fmt.Sprintf("valid for %ds", remaining))
	return 0, desc
}

// cmdMv renames or moves an entry: mv ENTRY NEWPATH.
func (c *CLI) cmdMv(ctx context.Context, argv []string) (int, string) {
	if len(argv) != 3 {
		warn("usage: mv ENTRY NEWPATH")
		return 1, ""
	}
	if err := c.st.CheckWritable("mv"); err != nil {
		warn(err.Error())
		return 1, ""
	}
	mover, ok := c.st.(renamer)
	if !ok {
		warn(c.errUnsupported("mv").Error())
		return 1, ""
	}
	desc, picked, err := c.resolveOne(ctx, argv[1], true)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if !picked {
		return 0, ""
	}
	if err := mover.Rename(ctx, desc, argv[2]); err != nil {
		warn(err.Error())
		return 1, ""
	}
	newDesc := strings.Trim(argv[2], "/")
	logMsg(fmt.Sprintf("Moved %s -> %s", desc, newDesc))
	return 0, newDesc
}

// cmdOne runs a single-entry search action (edit, open): resolve, then apply
// the action to exactly that entry. Writing actions are refused on a
// read-only backend before anything is resolved or exported.
func (c *CLI) cmdOne(ctx context.Context, cmd, term string) (int, string) {
	action := SearchActions[cmd]
	if action == store.ActionEdit {
		if err := c.st.CheckWritable(cmd); err != nil {
			warn(err.Error())
			return 1, ""
		}
	}
	desc, ok, err := c.resolveOne(ctx, term, action == store.ActionEdit)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if !ok {
		return 0, ""
	}
	return c.cmdSearchAction(ctx, exactTerm(desc), action, c.makeActionFn(ctx, action))
}

// cmdRm deletes one entry (or one attachment): rm [--yes|-y] [TERM].
//
// It is deliberately single-entry: a regex that happens to match more than
// intended must not walk the user through deleting them all. Without --yes
// the backend asks y/n on stdin, and anything but "y" (including end of
// input) exits 1 with "nothing deleted", so scripts never mistake a kept
// entry for a deletion. With --yes the prompt is skipped, but only when the
// term on its own resolves to exactly one entry: the fzf picker is never
// offered, an ambiguous term is an error.
func (c *CLI) cmdRm(ctx context.Context, argv []string) (int, string) {
	if err := c.st.CheckWritable("rm"); err != nil {
		warn(err.Error())
		return 1, ""
	}
	argv, yes := stripYesFlag(argv)
	if yes {
		return c.cmdRmYes(ctx, c.searchTerm(argv))
	}
	desc, ok, err := c.resolveOne(ctx, c.searchTerm(argv), false)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if !ok {
		return 0, ""
	}
	if err := c.st.Remove(ctx, exactTerm(desc), os.Stdin); err != nil {
		warn(rmErrorMessage(err))
		return 1, ""
	}
	return 0, ""
}

// cmdRmYes is "rm --yes TERM": resolve without a picker, delete without a
// prompt. Backends without an exact remover (none today besides the
// read-only geheim store, refused earlier) report "not supported".
func (c *CLI) cmdRmYes(ctx context.Context, term string) (int, string) {
	r, ok := c.st.(exactRemover)
	if !ok {
		warn(c.errUnsupported("rm --yes").Error())
		return 1, ""
	}
	desc, _, err := c.resolveOneWith(ctx, term, false, false)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if err := r.RemoveExact(ctx, desc); err != nil {
		warn(err.Error())
		return 1, ""
	}
	logMsg("Deleted " + desc)
	return 0, ""
}

// stripYesFlag removes --yes/-y from rm's arguments (anywhere after the
// command name) and reports whether it was present.
func stripYesFlag(argv []string) ([]string, bool) {
	out := make([]string, 0, len(argv))
	yes := false
	for i, a := range argv {
		if i > 0 && (a == "--yes" || a == "-y") {
			yes = true
			continue
		}
		out = append(out, a)
	}
	return out, yes
}

// rmErrorMessage words a failed rm. An unconfirmed delete gets a hint at
// --yes when the cause was end of input (no terminal, empty pipe), the case
// where a human did not just say "n".
func rmErrorMessage(err error) string {
	if keepass.IsEndOfInput(err) {
		return err.Error() + "; to delete without a prompt use: rm --yes TERM"
	}
	return err.Error()
}
