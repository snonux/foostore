// Package cli — machine-facing `foostore read` command.
//
// These files implement the exact, raw, non-interactive read contract used by
// machine consumers (Gonf in particular): one exact entry reference, one
// explicit field or attachment selection, exact bytes on stdout, and distinct
// exit codes for every failure class. It deliberately bypasses the
// interactive CLI initialisation (no shell, no prompt, no clipboard, no fzf,
// no export, no git): a machine read either produces the requested bytes or a
// classified failure.
//
// Exit-code contract (documented in README.md and readUsage):
//
//	0 success — stdout contains exactly the requested bytes
//	  Carve-out: sole --help is gonf's exit-0 usage probe (usage text on
//	  stdout, empty stderr); it is not a secret read.
//	1 unexpected runtime failure (including timeouts and signal cancellation)
//	2 usage error (bad flags, missing reference, invalid selection)
//	4 not found — the only code a machine consumer may suppress
//	5 ambiguous — the exact identity matches more than one entry
//	6 locked — credentials rejected, missing, or unusable
//	7 corrupt — the store cannot be parsed
//	8 store I/O failure — including a missing database file
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"git.buetow.org/foostore/internal/config"
	"git.buetow.org/foostore/internal/keepass"
)

// Machine-facing read exit codes.
const (
	readExitUsage     = 2
	readExitNotFound  = 4
	readExitAmbiguous = 5
	readExitLocked    = 6
	readExitCorrupt   = 7
	readExitIO        = 8
)

// readDefaultTimeout bounds a machine read: opening a .kdbx involves the KDF
// and file I/O that can hang on a stuck mount. Scripts override it with
// --timeout.
const readDefaultTimeout = 30 * time.Second

// ReadExitUsage lets the entry point report an invocation problem found before Read ran.
const ReadExitUsage = readExitUsage

// readFlags holds the parsed machine-read invocation.
type readFlags struct {
	reference string
	field     string
	timeout   time.Duration
	backend   string
	kdbxPath  string
}

// Read executes the machine-facing read command and returns the process exit
// code. It is short-circuited in cmd/foostore/main.go before the interactive
// CLI initialisation, so FOOSTORE_SHELL and other interactive overrides can
// never turn a machine read into a shell or a prompt.
func Read(ctx context.Context, argv []string) int {
	return readCommand(ctx, argv, os.Stdout)
}

// readCommand implements Read against an injectable stdout so tests can
// capture the exact output bytes. Diagnostics always go to stderr; stdout
// carries only the requested bytes.
func readCommand(ctx context.Context, argv []string, stdout io.Writer) int {
	if wantsReadHelp(argv) {
		// Only sole --help may return usage on stdout with exit 0.
		_, _ = fmt.Fprintln(stdout, readUsage)
		return 0
	}
	if isSoleRejectedShortHelp(argv) {
		// Dedicated path: do not report sole -h as a generic unknown flag.
		return readUsagef("-h is not help; use --help (or -- before a reference literally named -h)")
	}
	opts, err := parseReadFlags(argv)
	if err != nil {
		return readUsagef("%s", err)
	}

	// The bound starts before anything can block — including reading the
	// config file, which may sit on a stalled mount or be a FIFO.
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()

	cfg, code := loadReadConfig(ctx, opts)
	if code != 0 {
		return code
	}
	return executeRead(ctx, &cfg, opts, stdout)
}

// boundedCall runs fn in a goroutine and stops waiting when ctx ends. The call
// itself cannot be interrupted (file reads take no context), so an abandoned
// one is left to die with the process, which exits right after a bound hit.
func boundedCall[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := fn()
		ch <- result{v, err}
	}()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// machineCmd names a machine-facing command (read, write) for the shared
// helpers below: its diagnostics prefix and the usage text printed after a
// usage error. read and write share config loading, credentials, timeouts and
// exit codes; only these strings differ.
type machineCmd struct {
	name  string
	usage string
}

// readCmd is the machine-facing read command.
var readCmd = machineCmd{name: "read", usage: readUsage}

// ctxFailure reports a timeout or signal cancellation that ended the read at
// the named stage and returns its exit code; ok is false when err is neither.
func ctxFailure(err error, timeout time.Duration, stage string) (code int, ok bool) {
	return readCmd.ctxFailure(err, timeout, stage)
}

// ctxFailure is the command-neutral form of the package-level ctxFailure.
func (m machineCmd) ctxFailure(err error, timeout time.Duration, stage string) (code int, ok bool) {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return m.fail(1, fmt.Errorf("%s timed out after %s while %s", m.name, timeout, stage)), true
	case errors.Is(err, context.Canceled):
		return m.fail(1, fmt.Errorf("%s cancelled by signal while %s", m.name, stage)), true
	}
	return 0, false
}

// loadReadConfig loads and validates the configuration for one machine read.
// A non-zero code means the failure was already reported on stderr.
//
// Loading is strict: a machine read must never silently fall back to the
// default database and credential sources when the operator's config is
// unreadable or malformed — that would read from the wrong store.
func loadReadConfig(ctx context.Context, opts readFlags) (config.Config, int) {
	return readCmd.loadConfig(ctx, opts)
}

// loadConfig is loadReadConfig for any machine command; write uses it too,
// so it never writes to a store a read would not have opened.
func (m machineCmd) loadConfig(ctx context.Context, opts readFlags) (config.Config, int) {
	cfg, err := boundedCall(ctx, config.LoadStrict)
	if err != nil {
		if code, ok := m.ctxFailure(err, opts.timeout, "loading the config file"); ok {
			return cfg, code
		}
		return cfg, m.fail(readExitIO, err)
	}
	if opts.kdbxPath != "" {
		cfg.KDBXPath = opts.kdbxPath
	}

	// Machine reads and writes are defined for the KeePass backend only: the
	// legacy geheim store is unauthenticated AES-CBC (and read-only) and must
	// not back new integrations. Unknown backend names fail here too — they
	// never silently fall through to a different store.
	switch effective := resolveBackend(opts.backend, cfg.Backend); effective {
	case "keepass":
		return cfg, 0
	case "geheim":
		return cfg, m.usagef("machine-facing %s requires the keepass backend (selected %q); the legacy geheim CBC store is not supported", m.name, effective)
	default:
		return cfg, m.usagef("unknown backend %q; machine-facing %s supports only keepass", effective, m.name)
	}
}

// executeRead opens the store, resolves the one requested value and writes its
// exact bytes to stdout, mapping every failure onto its documented exit code.
// ctx carries the --timeout bound and the signal cancellation.
func executeRead(ctx context.Context, cfg *config.Config, opts readFlags, stdout io.Writer) int {
	b, err := openKeepassBounded(ctx, cfg)
	if err != nil {
		if code, ok := ctxFailure(err, opts.timeout, "opening the store"); ok {
			return code
		}
		return readFail(readExitFor(err), err)
	}

	raw, err := b.ReadRaw(ctx, opts.reference, opts.field)
	if err != nil {
		return readFail(readExitFor(err), err)
	}

	if err := writeBounded(ctx, stdout, raw); err != nil {
		if code, ok := ctxFailure(err, opts.timeout, "writing stdout"); ok {
			return code
		}
		return readFail(readExitIO, fmt.Errorf("writing stdout: %w", err))
	}
	return 0
}

// writeBounded writes data to w but stops waiting when ctx ends: a consumer
// that never drains a full pipe must not hang the read past --timeout or
// swallow a termination signal. The write itself cannot be interrupted, so an
// abandoned one is left to die with the process, which exits right after; on
// a bound hit the consumer may have received a prefix, and the non-zero exit
// code tells it the bytes are not the requested value.
func writeBounded(ctx context.Context, w io.Writer, data []byte) error {
	done := make(chan error, 1)
	go func() {
		_, err := w.Write(data)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// readExitFor maps open and read errors onto the documented exit codes.
func readExitFor(err error) int {
	switch {
	case errors.Is(err, keepass.ErrNotFound):
		return readExitNotFound
	case errors.Is(err, keepass.ErrAmbiguous):
		return readExitAmbiguous
	case errors.Is(err, keepass.ErrLocked):
		return readExitLocked
	case errors.Is(err, keepass.ErrCorrupt):
		return readExitCorrupt
	case errors.Is(err, keepass.ErrIO):
		return readExitIO
	case errors.Is(err, keepass.ErrInvalidSelection):
		return readExitUsage
	default:
		return 1
	}
}

// readUsagef reports a usage error on stderr and returns its exit code.
func readUsagef(format string, args ...any) int {
	return readCmd.usagef(format, args...)
}

// usagef reports a usage error of m on stderr and returns its exit code.
func (m machineCmd) usagef(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "foostore "+m.name+": "+format+"\n", args...)
	fmt.Fprint(os.Stderr, m.usage)
	return readExitUsage
}

// readFail reports a classified failure on stderr and returns its exit code.
// Messages contain identities and error classes, never secret bytes.
func readFail(exitCode int, err error) int {
	return readCmd.fail(exitCode, err)
}

// fail reports a classified failure of m on stderr and returns exitCode.
func (m machineCmd) fail(exitCode int, err error) int {
	hint := ""
	switch {
	case m.name != "read":
		// The hints below describe read's selection rules only.
	case errors.Is(err, keepass.ErrFieldOnAttachment):
		hint = "; drop --field to read the raw attachment bytes"
	case errors.Is(err, keepass.ErrMissingField):
		hint = "; specify --field NAME (for example --field Password)"
	}
	fmt.Fprintf(os.Stderr, "foostore %s: %v%s\n", m.name, err, hint)
	return exitCode
}
