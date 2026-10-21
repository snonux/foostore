package git_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/snonux/foostore/internal/git"
)

// errTestReadOnly stands in for store.ErrReadOnly.
var errTestReadOnly = errors.New("store is read-only")

// TestReadOnly_refusesMutations checks that every mutating operation is
// refused with the injected error and leaves the repository untouched: no
// staged file, no new commit, and uncommitted changes survive the refused reset.
func TestReadOnly_refusesMutations(t *testing.T) {
	dir := initRepo(t)
	writeFile(t, dir, "base.txt", "base")
	commitAll(t, dir, "base")
	headBefore := gitOutput(t, dir, "rev-parse", "HEAD")
	dirty := writeFile(t, dir, "base.txt", "uncommitted edit")

	ro := git.NewReadOnly(git.New(dir), errTestReadOnly)
	ctx := context.Background()

	table := []struct {
		op string
		fn func() error
	}{
		{"add", func() error { return ro.Add(ctx, dirty) }},
		{"rm", func() error { return ro.Remove(ctx, dirty) }},
		{"commit", func() error { return ro.Commit(ctx) }},
		{"reset", func() error { return ro.Reset(ctx) }},
		// A bogus remote proves FullCommit refuses before its first Sync: a
		// real Sync would fail with a git error instead of the refusal.
		{"fullcommit", func() error { return ro.FullCommit(ctx, []string{"no-such-remote"}) }},
	}
	for _, tt := range table {
		t.Run(tt.op, func(t *testing.T) {
			err := tt.fn()
			if !errors.Is(err, errTestReadOnly) {
				t.Fatalf("%s: error = %v; want wrapping errTestReadOnly", tt.op, err)
			}
			if !strings.Contains(err.Error(), "git "+tt.op+" refused") {
				t.Errorf("%s: error %q lacks %q", tt.op, err, "git "+tt.op+" refused")
			}
		})
	}

	if got := gitOutput(t, dir, "rev-parse", "HEAD"); got != headBefore {
		t.Errorf("HEAD moved from %s to %s", headBefore, got)
	}
	if staged := gitOutput(t, dir, "diff", "--cached", "--name-only"); staged != "" {
		t.Errorf("files staged by refused ops: %q", staged)
	}
	if st := gitOutput(t, dir, "status", "--porcelain"); !strings.Contains(st, "base.txt") {
		t.Errorf("uncommitted edit was discarded; status = %q", st)
	}
}

// TestReadOnly_allowsStatusAndSync checks that read-side operations still
// delegate to the wrapped *Git.
func TestReadOnly_allowsStatusAndSync(t *testing.T) {
	dir := initRepo(t)
	ro := git.NewReadOnly(git.New(dir), errTestReadOnly)
	ctx := context.Background()

	if err := ro.Status(ctx); err != nil {
		t.Errorf("Status: %v", err)
	}
	// No remotes configured: Sync only runs the final git status.
	if err := ro.Sync(ctx, nil); err != nil {
		t.Errorf("Sync with no remotes: %v", err)
	}
}
