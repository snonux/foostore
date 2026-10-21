// Package storetest writes legacy geheim fixtures for tests.
//
// foostore itself can no longer write the geheim format (AES-256-CBC with a
// static PIN-derived IV and no MAC): the store package is read-only. Tests of
// the read, export and migrate-kdbx paths still need encrypted .index/.data
// pairs to decrypt, so this package reproduces the old on-disk layout. It is
// test support only (like net/http/httptest) and must never be imported by
// production code.
package storetest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Encrypter is the fixture's crypto dependency; *crypto.Cipher satisfies it.
type Encrypter interface {
	Encrypt([]byte) ([]byte, error)
}

// WriteEntry stores content under description in dataDir exactly as the old
// geheim Add/Import did: <hash>.index holds the encrypted description and
// <hash>.data the encrypted content, where hash is HashPath(description).
// Existing files are overwritten. Nothing is git-staged.
func WriteEntry(dataDir string, enc Encrypter, description string, content []byte) error {
	stem := filepath.Join(dataDir, HashPath(description))
	if err := os.MkdirAll(filepath.Dir(stem), 0o700); err != nil {
		return fmt.Errorf("creating fixture directory for %q: %w", description, err)
	}
	if err := writeEncrypted(stem+".data", enc, content); err != nil {
		return fmt.Errorf("fixture data for %q: %w", description, err)
	}
	if err := writeEncrypted(stem+".index", enc, []byte(description)); err != nil {
		return fmt.Errorf("fixture index for %q: %w", description, err)
	}
	return nil
}

// writeEncrypted encrypts plain and writes it to path with owner-only mode.
func writeEncrypted(path string, enc Encrypter, plain []byte) error {
	ciphertext, err := enc.Encrypt(plain)
	if err != nil {
		return fmt.Errorf("encrypting %q: %w", path, err)
	}
	return os.WriteFile(path, ciphertext, 0o600)
}

// HashPath mirrors (*store.Store).HashPath: the SHA-256 hex digest of each
// "/"-separated component (after collapsing "//"), rejoined with "/". It is a
// copy rather than an import because store's internal tests import this
// package, and store importing back would be a cycle. Any drift shows up as
// "entry not found" in every store read test.
func HashPath(path string) string {
	parts := strings.Split(strings.ReplaceAll(path, "//", "/"), "/")
	for i, p := range parts {
		sum := sha256.Sum256([]byte(p))
		parts[i] = hex.EncodeToString(sum[:])
	}
	return strings.Join(parts, "/")
}
