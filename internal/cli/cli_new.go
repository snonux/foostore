// Package cli — creating entries: the `new` command (alias `add`) and the
// password generator command `gen`.
//
// `new` is editor-first: it opens $EDITOR on a Password/User/URL/OTP/Notes
// template with a generated password already filled in, so a complete entry
// is one `:wq` away. Without a terminal it reads the entry from stdin instead
// (scripts, `echo secret | foostore add path`).
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/snonux/foostore/internal/keepass"
	"github.com/snonux/foostore/internal/picker"
	"github.com/snonux/foostore/internal/pwgen"
	"github.com/snonux/foostore/internal/store"
)

// newTemplateFile is the name of the temporary template inside ExportDir.
const newTemplateFile = "new-entry.txt"

// newOptions are the parsed arguments of `new`.
type newOptions struct {
	path      string
	user, url string
	genLength int
}

// parseNewArgs parses `new [PATH] [--gen N] [--user U] [--url URL]`.
func parseNewArgs(args []string, defaultLength int) (newOptions, error) {
	opts := newOptions{genLength: defaultLength}
	if opts.genLength < pwgen.MinLength {
		opts.genLength = pwgen.DefaultLength
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--gen", "--user", "--url":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("new: %s requires a value", arg)
			}
			i++
			if err := opts.setFlag(arg, args[i]); err != nil {
				return opts, err
			}
		default:
			if strings.HasPrefix(arg, "--") {
				return opts, fmt.Errorf("new: unknown flag %q", arg)
			}
			if opts.path != "" {
				return opts, fmt.Errorf("new: unexpected argument %q (quote paths that contain spaces)", arg)
			}
			opts.path = arg
		}
	}
	return opts, nil
}

// setFlag stores the value of one value-taking flag.
func (o *newOptions) setFlag(flag, value string) error {
	switch flag {
	case "--user":
		o.user = value
	case "--url":
		o.url = value
	case "--gen":
		n, err := strconv.Atoi(value)
		if err != nil || n < pwgen.MinLength {
			return fmt.Errorf("new: --gen needs a length of at least %d", pwgen.MinLength)
		}
		o.genLength = n
	}
	return nil
}

// cmdNew creates a new entry. argv[0] is the command as typed (new or add) so
// a read-only refusal names it. Returns the exit code and the new entry's
// description (which becomes lastResult, so `paste`/`edit` follow up on it).
func (c *CLI) cmdNew(ctx context.Context, argv []string) (int, string) {
	opts, err := parseNewArgs(argv[1:], c.passwordLength())
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	interactive := c.interactive()
	if opts.path == "" && !interactive {
		warn(argv[0] + " requires an entry path when not run on a terminal")
		return 1, ""
	}
	// Refuse on a read-only backend before prompting, opening an editor or
	// reading a secret from stdin.
	if err := c.st.CheckWritable(argv[0]); err != nil {
		warn(err.Error())
		return 1, ""
	}
	creator, ok := c.st.(entryCreator)
	if !ok {
		warn(c.errUnsupported(argv[0]).Error())
		return 1, ""
	}
	if !interactive {
		return c.newFromStdin(ctx, creator, opts)
	}
	return c.newInteractive(ctx, creator, opts)
}

// passwordLength returns the configured generator length (0 lets callers
// fall back to the default).
func (c *CLI) passwordLength() int {
	if c.cfg == nil {
		return 0
	}
	return c.cfg.PasswordLength
}

// newFromStdin is the non-interactive path: all of stdin is the entry. Text
// in the Password/User/URL/Notes format is parsed; a single bare line is the
// password; anything else becomes the notes (keepass.FieldsFromText), so no
// input is ever dropped. --user/--url fill fields stdin left empty.
func (c *CLI) newFromStdin(ctx context.Context, creator entryCreator, opts newOptions) (int, string) {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		warn(fmt.Sprintf("reading entry from stdin: %v", err))
		return 1, ""
	}
	if strings.TrimSpace(string(data)) == "" {
		warn("no data provided on stdin")
		return 1, ""
	}
	fields := keepass.FieldsFromText(string(data))
	if fields.User == "" {
		fields.User = opts.user
	}
	if fields.URL == "" {
		fields.URL = opts.url
	}
	if err := creator.Create(ctx, opts.path, fields); err != nil {
		warn(err.Error())
		return 1, ""
	}
	logMsg("Created " + opts.path)
	return 0, opts.path
}

// newInteractive is the terminal path: pick a path if none was given, edit
// the template, create the entry and put its password on the clipboard.
func (c *CLI) newInteractive(ctx context.Context, creator entryCreator, opts newOptions) (int, string) {
	path := opts.path
	if path == "" {
		var err error
		if path, err = c.askNewPath(ctx, creator); err != nil {
			warn(err.Error())
			return 1, ""
		}
		if path == "" {
			logMsg("Cancelled")
			return 0, ""
		}
	}
	// Checked before the editor opens so nobody fills in a template in vain.
	if exists, err := c.entryExists(ctx, path); err != nil || exists {
		warn(fmt.Sprintf("entry %q already exists; use: edit %s", path, path))
		return 1, ""
	}
	password, err := pwgen.Generate(opts.genLength, true)
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	fields, ok, err := c.editNewTemplate(ctx, path, keepass.Fields{Password: password, User: opts.user, URL: opts.url})
	if err != nil {
		warn(err.Error())
		return 1, ""
	}
	if !ok {
		logMsg("Cancelled, nothing created")
		return 0, ""
	}
	if err := creator.Create(ctx, path, fields); err != nil {
		warn(err.Error())
		return 1, ""
	}
	logMsg("Created " + path)
	c.offerPassword(ctx, path, fields.Password)
	return 0, path
}

// offerPassword copies the new entry's password to the clipboard as a
// convenience (it is usually pasted into a sign-up form next). Failing to do
// so is not an error of `new`: the entry exists.
func (c *CLI) offerPassword(ctx context.Context, path, password string) {
	if password == "" || c.clip == nil {
		return
	}
	if err := c.copySecret(ctx, password, "password of "+path); err != nil {
		logMsg("Password not copied (" + err.Error() + "); use: paste " + path)
	}
}

// askNewPath asks for the group (fzf over existing groups, or a typed new
// one) and the title, and returns "group/title". "" means cancelled.
// Top-level entries are created by passing the path explicitly.
func (c *CLI) askNewPath(ctx context.Context, creator entryCreator) (string, error) {
	if c.sh == nil {
		return "", errors.New("new without a path needs the interactive shell")
	}
	group, err := picker.RunQuery(ctx, "group> ",
		"enter: pick group (or use typed text if nothing matches) | alt-enter: typed text as new group | esc: cancel",
		creator.Groups(ctx))
	if err != nil {
		// No fzf: ask for the whole path instead.
		return c.sh.Prompt("Path (group/title): ", "")
	}
	if group == "" {
		return "", nil
	}
	title, err := c.sh.Prompt("Title (in "+group+"): ", "")
	if err != nil || title == "" {
		return "", nil
	}
	return strings.TrimRight(group, "/") + "/" + title, nil
}

// editNewTemplate writes the entry template to a private temp file, runs the
// editor on it and parses the result. ok is false when the user emptied the
// file. The file holds a password in clear text, so it is shredded on every
// path out of this function.
func (c *CLI) editNewTemplate(ctx context.Context, path string, f keepass.Fields) (keepass.Fields, bool, error) {
	if err := os.MkdirAll(c.cfg.ExportDir, 0o700); err != nil {
		return f, false, fmt.Errorf("creating %q: %w", c.cfg.ExportDir, err)
	}
	file := filepath.Join(c.cfg.ExportDir, newTemplateFile)
	if err := os.WriteFile(file, newTemplate(path, f), 0o600); err != nil {
		return f, false, fmt.Errorf("writing template: %w", err)
	}
	defer shredQuietly(ctx, file)

	if err := externalEdit(ctx, c.cfg.ExportDir, c.cfg.EditCmd, newTemplateFile); err != nil {
		return f, false, err
	}
	edited, err := os.ReadFile(file)
	if err != nil {
		return f, false, fmt.Errorf("reading template back: %w", err)
	}
	if templateIsEmpty(string(edited)) {
		return f, false, nil
	}
	return keepass.ParseFields(string(edited)), true, nil
}

// newTemplate renders the editor template. The "#" lines sit before the
// Notes: header, where the parser ignores anything that is not a field.
func newTemplate(path string, f keepass.Fields) []byte {
	header := "# New entry: " + path + "\n" +
		"# Save and quit to create it. To cancel, delete every line (or quit with an error, e.g. :cq).\n" +
		"# The password was generated; replace it if you need a specific one. OTP is optional.\n"
	return append([]byte(header), keepass.FormatFields(f, true)...)
}

// templateIsEmpty reports whether nothing but blank and "#" lines is left.
func templateIsEmpty(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			return false
		}
	}
	return true
}

// shredQuietly destroys a plaintext temp file, warning (not failing) when
// that does not work: the caller's own result matters more, but the user
// must know a secret may still be on disk.
func shredQuietly(ctx context.Context, path string) {
	if _, err := os.Stat(path); err != nil {
		return
	}
	// The command may be finishing because ctx was cancelled; the file must
	// be destroyed regardless.
	if err := store.ShredFile(context.WithoutCancel(ctx), path); err != nil {
		warn(fmt.Sprintf("could not shred %q, remove it manually: %v", path, err))
	}
}

// cmdGen prints (or with -c copies) a generated password:
// gen [LENGTH] [-c] [-n]   (-n: letters and digits only).
func (c *CLI) cmdGen(ctx context.Context, argv []string) int {
	length, toClipboard, symbols := c.passwordLength(), false, true
	if length < pwgen.MinLength {
		length = pwgen.DefaultLength
	}
	for _, arg := range argv[1:] {
		switch arg {
		case "-c":
			toClipboard = true
		case "-n":
			symbols = false
		default:
			n, err := strconv.Atoi(arg)
			if err != nil {
				warn("usage: gen [LENGTH] [-c] [-n]")
				return 1
			}
			length = n
		}
	}
	password, err := pwgen.Generate(length, symbols)
	if err != nil {
		warn(err.Error())
		return 1
	}
	if !toClipboard {
		fmt.Println(password)
		return 0
	}
	if err := c.copySecret(ctx, password, "generated password"); err != nil {
		warn(err.Error())
		return 1
	}
	return 0
}
