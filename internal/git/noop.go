package git

import (
	"context"
	"fmt"
)

// noOpMessage is the message printed whenever a git operation is skipped
// because the kdbx file is not inside a git repository.
const noOpMessage = "kdbx file is not in a git repo; skipping"

// NoOp is a no-op git client whose every method prints an informational
// message and returns nil. It is used when the KeePass database file lives
// outside of a git repository so that sync/status/commit/reset commands remain
// functional and transparent rather than crashing or returning errors.
//
// Keeping the no-op behaviour in its own type (rather than nil-checking in the
// CLI dispatch) respects the Open/Closed Principle: the CLI is open for
// extension (new backends, new git behaviours) without modification.
//
// NoOp satisfies the Gitter interface defined in internal/cli (the consumer),
// not here in the producer — per Go best practice #6 from 100 Go Mistakes.
// The compile-time assertion lives in internal/cli/git.go.
type NoOp struct{}

// NewNoOp returns a *NoOp that satisfies Gitter with all operations being
// informational no-ops.
func NewNoOp() *NoOp {
	return &NoOp{}
}

// Add prints the no-op message and returns nil.
func (n *NoOp) Add(_ context.Context, _ string) error {
	fmt.Printf("> %s\n", noOpMessage)
	return nil
}

// Remove prints the no-op message and returns nil.
func (n *NoOp) Remove(_ context.Context, _ string) error {
	fmt.Printf("> %s\n", noOpMessage)
	return nil
}

// Status prints the no-op message and returns nil.
func (n *NoOp) Status(_ context.Context) error {
	fmt.Printf("> %s\n", noOpMessage)
	return nil
}

// Commit prints the no-op message and returns nil.
func (n *NoOp) Commit(_ context.Context) error {
	fmt.Printf("> %s\n", noOpMessage)
	return nil
}

// Reset prints the no-op message and returns nil.
func (n *NoOp) Reset(_ context.Context) error {
	fmt.Printf("> %s\n", noOpMessage)
	return nil
}

// Sync prints the no-op message and returns nil.
func (n *NoOp) Sync(_ context.Context, _ []string) error {
	fmt.Printf("> %s\n", noOpMessage)
	return nil
}

// FullCommit mirrors (*Git).FullCommit by running the no-op Sync, Commit and
// Sync in turn, so the user sees the same three skip messages as before
// fullcommit moved onto the git types.
func (n *NoOp) FullCommit(ctx context.Context, syncRepos []string) error {
	if err := n.Sync(ctx, syncRepos); err != nil {
		return err
	}
	if err := n.Commit(ctx); err != nil {
		return err
	}
	return n.Sync(ctx, syncRepos)
}
