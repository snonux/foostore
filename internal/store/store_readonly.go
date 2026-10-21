// store_readonly.go is the single choke point that refuses every geheim write.
//
// The legacy geheim format is AES-256-CBC with a static PIN-derived IV and no
// MAC: equal plaintext prefixes produce equal ciphertext and tampering goes
// undetected. foostore therefore keeps geheim only as a read/decrypt/export
// source for `foostore migrate-kdbx`. The mutating backend.Backend methods
// (Add, Import, ImportRecursive, Remove) and the edit action are implemented
// here as refusals that wrap ErrReadOnly, so callers (CLI commands, the
// interactive shell and the fzf picker) all hit the same error. The former
// encrypt-and-git-stage helpers were deleted rather than gated, and the Store
// only holds a Decryptor, so no geheim write path can be reached by mistake.
package store

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// ErrReadOnly is returned (wrapped) by every geheim operation that would
// encrypt or write store data. Callers can detect it with errors.Is.
var ErrReadOnly = errors.New("the legacy geheim backend (AES-256-CBC, static IV, no MAC) is " +
	"read-only and deprecated; run 'foostore migrate-kdbx' to copy it into a KeePass " +
	"database and switch to the keepass backend (default, or --backend keepass)")

// CheckWritable always reports ErrReadOnly (wrapped with op): the geheim store
// never accepts writes. The CLI calls it before prompting for input (the add
// command's secret) so the user is refused before typing anything.
func (s *Store) CheckWritable(op string) error {
	return refuseWrite(op)
}

// Add is refused: storing a secret would produce new geheim ciphertext.
func (s *Store) Add(_ context.Context, _, _ string) error {
	return refuseWrite("add")
}

// Import is refused: importing (and attaching, which the CLI maps onto Import)
// would produce new geheim ciphertext. The source file is not even read.
func (s *Store) Import(_ context.Context, _, _ string, _ bool) error {
	return refuseWrite("import")
}

// ImportRecursive is refused up front, before the source directory is walked.
func (s *Store) ImportRecursive(_ context.Context, _, _ string) error {
	return refuseWrite("import_r")
}

// Remove is refused before any entry is listed or any confirmation prompt is
// shown; input is never read. Deleting entries is left to the KeePass side
// after migration.
func (s *Store) Remove(_ context.Context, _ string, _ io.Reader) error {
	return refuseWrite("rm")
}

// refuseWrite wraps ErrReadOnly with the refused operation name so the CLI
// warning reads e.g. "add refused: the legacy geheim backend ...".
func refuseWrite(op string) error {
	return fmt.Errorf("%s refused: %w", op, ErrReadOnly)
}
