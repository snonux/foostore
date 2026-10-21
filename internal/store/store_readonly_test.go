// store_readonly_test.go proves the geheim store is read-only: every write
// operation is refused with ErrReadOnly and leaves the data directory, the
// export directory and the caller's input untouched.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// TestStoreWritesRefused runs each geheim write operation against a seeded
// store and asserts the refusal contract (errors.Is ErrReadOnly, message
// points at migrate-kdbx and keepass) and that nothing on disk changed.
func TestStoreWritesRefused(t *testing.T) {
	srcFile := filepath.Join(t.TempDir(), "new.txt")
	if err := os.WriteFile(srcFile, []byte("would-be secret\n"), 0o600); err != nil {
		t.Fatalf("writing source file: %v", err)
	}
	srcDir := filepath.Dir(srcFile)

	cases := []struct {
		name string
		op   string
		call func(ctx context.Context, s *Store) error
	}{
		{"add", "add", func(ctx context.Context, s *Store) error {
			return s.Add(ctx, "new/entry", "secret")
		}},
		{"import", "import", func(ctx context.Context, s *Store) error {
			return s.Import(ctx, srcFile, "new/new.txt", false)
		}},
		{"import force (attach overwrite)", "import", func(ctx context.Context, s *Store) error {
			return s.Import(ctx, srcFile, "existing/note.txt", true)
		}},
		{"import_r", "import_r", func(ctx context.Context, s *Store) error {
			return s.ImportRecursive(ctx, srcDir, "backup")
		}},
		{"rm", "rm", func(ctx context.Context, s *Store) error {
			return s.Remove(ctx, "existing", strings.NewReader("y\n"))
		}},
		{"edit via Search", "edit", func(ctx context.Context, s *Store) error {
			_, err := s.Search(ctx, "existing", ActionEdit, failingActionFn(t), nil)
			return err
		}},
		{"CheckWritable", "add", func(_ context.Context, s *Store) error {
			return s.CheckWritable("add")
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, st, cfg, _ := testSetup(t)
			if err := seedAdd(t, st, "existing/note.txt", "original\n"); err != nil {
				t.Fatalf("seeding fixture: %v", err)
			}
			before := snapshotDir(t, cfg.DataDir)

			assertReadOnlyErr(t, tc.call(ctx, st), tc.op)

			if after := snapshotDir(t, cfg.DataDir); !slices.Equal(before, after) {
				t.Errorf("data dir changed by refused %s:\nbefore %v\nafter  %v", tc.op, before, after)
			}
			if exported := snapshotDir(t, cfg.ExportDir); len(exported) != 0 {
				t.Errorf("refused %s exported files: %v", tc.op, exported)
			}
		})
	}
}

// TestRemoveRefusedDoesNotReadInput checks that rm is refused before the
// confirmation prompt: the injected answer stays unread.
func TestRemoveRefusedDoesNotReadInput(t *testing.T) {
	ctx, st, _, _ := testSetup(t)
	input := strings.NewReader("y\n")

	assertReadOnlyErr(t, st.Remove(ctx, "anything", input), "rm")
	if input.Len() != len("y\n") {
		t.Errorf("Remove consumed %d bytes of confirmation input; want 0", len("y\n")-input.Len())
	}
}

// TestLoadDataWriteBackRefused covers the defence-in-depth hook: even a caller
// that bypasses Search and reimports an edited export cannot write geheim data.
func TestLoadDataWriteBackRefused(t *testing.T) {
	ctx, st, cfg, _ := testSetup(t)
	if err := seedAdd(t, st, "editable/note.txt", "original\n"); err != nil {
		t.Fatalf("seeding fixture: %v", err)
	}
	before := snapshotDir(t, cfg.DataDir)

	idx := findIndex(t, st, "editable/note.txt")
	d, err := st.LoadData(ctx, idx)
	if err != nil {
		t.Fatalf("LoadData: %v", err)
	}
	if string(d.Content) != "original\n" {
		t.Fatalf("LoadData content = %q; want %q", d.Content, "original\n")
	}
	if err := d.Export(ctx, cfg.ExportDir, "note.txt"); err != nil {
		t.Fatalf("Export: %v", err)
	}
	if err := os.WriteFile(d.ExportedPath, []byte("edited\n"), 0o600); err != nil {
		t.Fatalf("editing export: %v", err)
	}

	assertReadOnlyErr(t, d.ReimportAfterExport(ctx), "edit")
	if after := snapshotDir(t, cfg.DataDir); !slices.Equal(before, after) {
		t.Errorf("data dir changed by refused reimport")
	}
}

// TestNewRequiresExistingDataDir checks that the read-only store does not
// create a missing data directory (that would be a write) and fails instead.
func TestNewRequiresExistingDataDir(t *testing.T) {
	_, _, cfg, c := testSetup(t)
	missing := filepath.Join(t.TempDir(), "absent")
	cfg.DataDir = missing

	if _, err := New(cfg, c); err == nil {
		t.Fatal("New with missing data dir: expected error, got nil")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("New created %q (stat err = %v); want it left absent", missing, err)
	}
}

// assertReadOnlyErr checks the refusal contract shared by all write paths.
func assertReadOnlyErr(t *testing.T, err error, op string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected ErrReadOnly, got nil", op)
	}
	if !errors.Is(err, ErrReadOnly) {
		t.Fatalf("%s: error %q does not wrap ErrReadOnly", op, err)
	}
	msg := err.Error()
	for _, want := range []string{op + " refused", "read-only", "foostore migrate-kdbx", "keepass"} {
		if !strings.Contains(msg, want) {
			t.Errorf("%s: error %q lacks %q", op, msg, want)
		}
	}
}

// failingActionFn fails the test if the edit callback is ever invoked.
func failingActionFn(t *testing.T) func(context.Context, *Index, *Data) error {
	return func(context.Context, *Index, *Data) error {
		t.Error("edit action callback was invoked; Search must refuse ActionEdit first")
		return nil
	}
}

// findIndex returns the index whose description equals desc.
func findIndex(t *testing.T, st *Store, desc string) *Index {
	t.Helper()
	var found *Index
	if err := st.WalkIndexes(context.Background(), "", func(idx *Index) error {
		if idx.Description == desc {
			found = idx
		}
		return nil
	}); err != nil {
		t.Fatalf("WalkIndexes: %v", err)
	}
	if found == nil {
		t.Fatalf("entry %q not found", desc)
	}
	return found
}

// snapshotDir returns "relpath sha256" lines for every regular file under dir,
// sorted, so tests can assert a directory was left byte-for-byte unchanged.
func snapshotDir(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out = append(out, rel+" "+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %q: %v", dir, err)
	}
	sort.Strings(out)
	return out
}
