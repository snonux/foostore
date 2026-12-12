// Package cli — optional backend capabilities.
//
// backend.Backend is the contract every backend fulfils. The interfaces here
// are extras only the writable KeePass backend offers; the CLI discovers them
// with a type assertion and reports "not supported" on the read-only geheim
// store instead of widening Backend with methods it could only refuse.
// They are defined in this consumer package on purpose (interfaces belong
// where they are used).
package cli

import (
	"context"
	"fmt"
	"time"

	"git.buetow.org/foostore/internal/keepass"
)

// entryCreator creates brand-new entries (new/add) and lists groups for the
// group picker.
type entryCreator interface {
	Create(ctx context.Context, description string, f keepass.Fields) error
	Groups(ctx context.Context) []string
}

// fieldReader returns a single field of an entry (paste, user, url).
type fieldReader interface {
	Field(ctx context.Context, description, name string) (string, error)
}

// renamer moves or renames an entry (mv).
type renamer interface {
	Rename(ctx context.Context, oldDesc, newDesc string) error
}

// exactRemover deletes one entry or attachment by its exact description,
// without a prompt (rm --yes).
type exactRemover interface {
	RemoveExact(ctx context.Context, description string) error
}

// otpSource computes TOTP codes (otp).
type otpSource interface {
	OTP(ctx context.Context, description string, now time.Time) (code string, remaining int, err error)
}

// reloader is a backend that keeps the database in memory and can notice and
// pick up a file that changed underneath it (after sync, or another client).
type reloader interface {
	ChangedOnDisk() bool
	Reload() error
}

// errUnsupported is the uniform message for a command the active backend has
// no capability for.
func (c *CLI) errUnsupported(cmd string) error {
	return fmt.Errorf("%s is not supported by the %s backend (use the keepass backend)", cmd, c.effectiveBackend)
}

// reloadIfChanged re-reads the database when the file on disk is no longer
// the version in memory. Called before every command and after git
// operations, so reads are never stale and a write never hits
// keepass.ErrChangedOnDisk in normal use.
func (c *CLI) reloadIfChanged() {
	r, ok := c.st.(reloader)
	if !ok || !r.ChangedOnDisk() {
		return
	}
	if err := r.Reload(); err != nil {
		warn(fmt.Sprintf("database changed on disk but reloading failed: %v", err))
		return
	}
	logMsg("Database changed on disk; reloaded")
}
