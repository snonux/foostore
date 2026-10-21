package storetest_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/snonux/foostore/internal/config"
	"github.com/snonux/foostore/internal/crypto"
	"github.com/snonux/foostore/internal/store"
	"github.com/snonux/foostore/internal/store/storetest"
)

// TestWriteEntryReadableByStore pins the fixture writer to the store's on-disk
// contract: HashPath matches the store's copy and an entry written here is
// found and decrypted by the read-only Store.
func TestWriteEntryReadableByStore(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("testkey1234567890"), 0o600); err != nil {
		t.Fatalf("writing key file: %v", err)
	}
	c, err := crypto.NewCipher(keyFile, 32, "testpin", "Hello world")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	cfg := &config.Config{DataDir: t.TempDir(), ExportDir: t.TempDir()}
	st, err := store.New(cfg, c)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}

	for _, desc := range []string{"plain", "a/b/c.txt", "a//b", "/lead"} {
		if got, want := storetest.HashPath(desc), st.HashPath(desc); got != want {
			t.Errorf("HashPath(%q) = %s; store has %s", desc, got, want)
		}
	}

	if err := storetest.WriteEntry(cfg.DataDir, c, "dir/note.txt", []byte("hello\n")); err != nil {
		t.Fatalf("WriteEntry: %v", err)
	}
	var got *store.Index
	if err := st.WalkIndexes(context.Background(), "", func(idx *store.Index) error {
		got = idx
		return nil
	}); err != nil {
		t.Fatalf("WalkIndexes: %v", err)
	}
	if got == nil || got.Description != "dir/note.txt" {
		t.Fatalf("WalkIndexes found %+v; want dir/note.txt", got)
	}
	d, err := st.LoadData(context.Background(), got)
	if err != nil {
		t.Fatalf("LoadData: %v", err)
	}
	if string(d.Content) != "hello\n" {
		t.Errorf("content = %q; want %q", d.Content, "hello\n")
	}
}
