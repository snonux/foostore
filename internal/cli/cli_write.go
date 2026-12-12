// Package cli — machine-facing `foostore write` command.
//
// write is the counterpart of read: one exact entry reference, one named
// field, the value taken byte for byte from stdin (or an inherited
// descriptor), no editor, prompt, picker or git. It shares read's reference
// rules, credential sources (FOOSTORE_READ_PASSPHRASE_FD, kdbx_pass_file),
// --timeout bound and exit codes, so an agent can rotate a password or fill
// in a user name without the editor round-trip of `edit`.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"git.buetow.org/foostore/internal/config"
)

// writeValueFDEnv names an inherited descriptor carrying the value to write,
// for callers whose stdin is taken. Without it the value is read from stdin.
const writeValueFDEnv = "FOOSTORE_WRITE_VALUE_FD"

// maxWriteValueBytes bounds the value read: far above any password or note,
// far below anything that could exhaust memory.
const maxWriteValueBytes = 1 << 20

// writeCmd is the machine-facing write command for the shared helpers.
var writeCmd = machineCmd{name: "write", usage: writeUsage}

// writeUsage is the machine-facing write help text.
const writeUsage = `usage: foostore write --field NAME [--create] [--kdbx-path PATH] [--backend keepass] [--timeout DURATION] [--exact] [--non-interactive] [--] REFERENCE

Sets exactly one field of one entry to the bytes read from stdin (or from
the descriptor named by FOOSTORE_WRITE_VALUE_FD); exactly one trailing "\n"
is stripped, everything else is stored as is. NAME is one of Password,
UserName, URL, Notes, OTP; every other field of the entry is kept (an empty
OTP removes the attribute). REFERENCE follows the read rules: the exact
entry identity ("Group/Title"), no normalisation, -- before a reference
that starts with "-". A missing entry is exit 4 unless --create, which
creates it (canonical references only). The value must not come from a
terminal. A store changed on disk since it was opened is not overwritten.

Exit codes: 0 written; 1 unexpected failure, timeout or concurrent change;
2 usage; 4 not found; 5 ambiguous identity; 6 locked or unusable
credentials; 7 corrupt store; 8 store I/O.

Credentials resolve as for read: FOOSTORE_READ_PASSPHRASE_FD, then
kdbx_pass_file. No shell, no fzf, no editor, no git commit or sync.`

// Write executes the machine-facing write command and returns the process
// exit code. Like Read it runs before the interactive CLI initialisation.
func Write(ctx context.Context, argv []string) int {
	return writeCommand(ctx, argv, os.Stdin)
}

// writeCommand implements Write with an injectable stdin for tests.
func writeCommand(ctx context.Context, argv []string, stdin *os.File) int {
	if len(argv) == 1 && argv[0] == "--help" {
		fmt.Println(writeUsage)
		return 0
	}
	opts, create, err := parseWriteFlags(argv)
	if err != nil {
		return writeCmd.usagef("%s", err)
	}
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()

	cfg, code := writeCmd.loadConfig(ctx, opts)
	if code != 0 {
		return code
	}
	value, code := readWriteValueBounded(ctx, opts, stdin)
	if code != 0 {
		return code
	}
	return executeWrite(ctx, &cfg, opts, create, value)
}

// parseWriteFlags parses write's flags: read's flag set without --raw, plus
// --create. --field is required; which names are writable is
// keepass.WriteField's decision, so the list lives in one place.
func parseWriteFlags(argv []string) (opts readFlags, create bool, err error) {
	rest := make([]string, 0, len(argv))
	for i, arg := range argv {
		if arg == "--" {
			rest = append(rest, argv[i:]...)
			break
		}
		if arg == "--raw" {
			// read accepts --raw as a self-documenting no-op; for write it
			// means nothing, so it is refused rather than silently ignored.
			return opts, false, errors.New("--raw is a read flag; write always stores the value as is")
		}
		if arg == "--create" {
			if create {
				return opts, false, errors.New("--create given more than once")
			}
			create = true
			continue
		}
		rest = append(rest, arg)
	}
	opts, err = parseReadFlags(rest)
	if err != nil {
		return opts, false, err
	}
	if opts.field == "" {
		return opts, false, errors.New("--field NAME is required (Password, UserName, URL, Notes or OTP)")
	}
	return opts, create, nil
}

// readWriteValueBounded reads the value under the --timeout bound, mapping
// failures onto exit codes: a bad source is a usage error.
func readWriteValueBounded(ctx context.Context, opts readFlags, stdin *os.File) (string, int) {
	value, err := boundedCall(ctx, func() (string, error) { return readWriteValue(stdin) })
	if err != nil {
		if code, ok := writeCmd.ctxFailure(err, opts.timeout, "reading the value"); ok {
			return "", code
		}
		return "", writeCmd.usagef("%s", err)
	}
	return value, 0
}

// readWriteValue reads the value from FOOSTORE_WRITE_VALUE_FD when set, else
// from stdin, and strips exactly one trailing "\n". A terminal is refused:
// write is non-interactive and must not wait for typing. Errors never echo
// the value or the variable's content.
func readWriteValue(stdin *os.File) (string, error) {
	src, name, err := writeValueSource(stdin)
	if err != nil {
		return "", err
	}
	if src != stdin {
		defer func() { _ = src.Close() }()
	}
	if fi, err := src.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		return "", fmt.Errorf("the value must be piped or redirected into %s, not typed on a terminal", name)
	}
	data, err := readBoundedN(src, maxWriteValueBytes)
	if err != nil {
		return "", fmt.Errorf("reading the value from %s: %w", name, err)
	}
	return strings.TrimSuffix(string(data), "\n"), nil
}

// writeValueSource picks the value's source. The descriptor is validated like
// the passphrase descriptor and must not be the passphrase descriptor itself
// (which would hand the passphrase over as the value).
func writeValueSource(stdin *os.File) (*os.File, string, error) {
	fdStr, set := os.LookupEnv(writeValueFDEnv)
	if !set {
		if os.Getenv(passphraseFDEnv) == "0" {
			return nil, "", fmt.Errorf("%s=0 takes stdin for the passphrase; pass the value via %s", passphraseFDEnv, writeValueFDEnv)
		}
		return stdin, "stdin", nil
	}
	fd, err := strconv.Atoi(fdStr)
	if err != nil || fd < 0 || strconv.Itoa(fd) != fdStr {
		return nil, "", fmt.Errorf("%s must be a plain non-negative file descriptor number", writeValueFDEnv)
	}
	if fd == 1 || fd == 2 {
		return nil, "", fmt.Errorf("%s must not be 1 or 2", writeValueFDEnv)
	}
	if fdStr == os.Getenv(passphraseFDEnv) {
		return nil, "", fmt.Errorf("%s and %s must name different descriptors", writeValueFDEnv, passphraseFDEnv)
	}
	if fd == 0 {
		return stdin, "stdin", nil
	}
	if err := checkInheritedDescriptor(fd); err != nil {
		return nil, "", fmt.Errorf("%s: %w", writeValueFDEnv, err)
	}
	return os.NewFile(uintptr(fd), "foostore-write-value"), "the value descriptor", nil
}

// executeWrite opens the store and writes the one field, mapping every
// failure onto the documented exit code. A concurrent change of the file
// (keepass.ErrChangedOnDisk) falls through to the generic exit 1.
func executeWrite(ctx context.Context, cfg *config.Config, opts readFlags, create bool, value string) int {
	b, err := openKeepassBounded(ctx, cfg)
	if err != nil {
		if code, ok := writeCmd.ctxFailure(err, opts.timeout, "opening the store"); ok {
			return code
		}
		return writeCmd.fail(readExitFor(err), err)
	}
	_, err = boundedCall(ctx, func() (struct{}, error) {
		return struct{}{}, b.WriteField(ctx, opts.reference, opts.field, value, create)
	})
	if err != nil {
		if code, ok := writeCmd.ctxFailure(err, opts.timeout, "saving the store"); ok {
			return code
		}
		return writeCmd.fail(readExitFor(err), err)
	}
	return 0
}

// MachineWriteArgs reports whether args (os.Args[1:]) invoke the machine-facing
// write command: the first argument that is neither a flag nor a read-style
// flag's value is the word "write". The returned vector is args without that
// word. A value flag directly followed by "write" is the unset-shell-variable
// shape (see MachineReadArgs) and a usage error rather than a store or field
// literally named "write".
func MachineWriteArgs(args []string) (argv []string, isWrite bool, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case readFlagSpecs[arg].target != readNoValue && i+1 < len(args) && args[i+1] == "write":
			return nil, true, errCommandWordSwallowedBy(arg, "write")
		case readFlagSpecs[arg].target != readNoValue:
			i++ // skip the flag's value, whatever it is
		case strings.HasPrefix(arg, "-"):
		case arg == "write":
			argv = make([]string, 0, len(args)-1)
			argv = append(argv, args[:i]...)
			return append(argv, args[i+1:]...), true, nil
		default:
			return nil, false, nil
		}
	}
	return nil, false, nil
}
