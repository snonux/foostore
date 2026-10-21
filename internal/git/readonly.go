package git

import (
	"context"
	"fmt"
)

// ReadOnly is a git client for a store that must not change: it refuses every
// operation that would create, stage, commit or discard changes, and passes
// the read-side operations through to the wrapped *Git.
//
// The CLI wraps the legacy geheim data directory in a ReadOnly so that the
// commit, reset and fullcommit commands are refused at this single choke point
// instead of by per-command checks. Allowed operations:
//   - Status: read-only inspection.
//   - Sync: pull + push. It produces no new ciphertext; pulling lets a machine
//     fetch entries still written by older foostore installs before running
//     migrate-kdbx, and pushing only republishes commits that already exist.
//
// The refusal error is injected (store.ErrReadOnly in production) so this
// package stays free of any dependency on the store package.
type ReadOnly struct {
	inner   *Git
	refusal error
}

// NewReadOnly wraps inner so that mutating operations fail with an error that
// wraps refusal.
func NewReadOnly(inner *Git, refusal error) *ReadOnly {
	return &ReadOnly{inner: inner, refusal: refusal}
}

// Add is refused: staging a file would prepare a write to the store.
func (r *ReadOnly) Add(_ context.Context, _ string) error { return r.refuse("add") }

// Remove is refused: staging a deletion would prepare a write to the store.
func (r *ReadOnly) Remove(_ context.Context, _ string) error { return r.refuse("rm") }

// Commit is refused: it would record changes in the store's history.
func (r *ReadOnly) Commit(_ context.Context) error { return r.refuse("commit") }

// Reset is refused: git reset --hard rewrites the store's working tree.
func (r *ReadOnly) Reset(_ context.Context) error { return r.refuse("reset") }

// FullCommit is refused before its first sync, so nothing touches the network
// for a command that cannot complete.
func (r *ReadOnly) FullCommit(_ context.Context, _ []string) error {
	return r.refuse("fullcommit")
}

// Status delegates to the wrapped client.
func (r *ReadOnly) Status(ctx context.Context) error { return r.inner.Status(ctx) }

// Sync delegates to the wrapped client (see the type comment for why it stays
// allowed).
func (r *ReadOnly) Sync(ctx context.Context, syncRepos []string) error {
	return r.inner.Sync(ctx, syncRepos)
}

// refuse builds the "git <op> refused: <refusal>" error.
func (r *ReadOnly) refuse(op string) error {
	return fmt.Errorf("git %s refused: %w", op, r.refusal)
}
