// Package backend defines the Backend interface that the CLI uses to interact
// with a secret store. Introducing this abstraction (Dependency Inversion
// Principle) allows the CLI to be decoupled from the concrete *store.Store
// type and makes it possible to add alternative backends (e.g. KeePass) without
// touching any CLI code.
//
// The types used in method signatures (store.Index, store.Data, store.Action,
// store.PickerResult) remain in the store package; they are cross-backend value
// types that carry no storage-implementation knowledge.
package backend

import (
	"context"
	"io"

	"git.buetow.org/foostore/internal/store"
)

// Backend is the narrow interface that the CLI calls on a secret store.
// Implementations: *keepass.Backend (default, writable) and *store.Store (the
// legacy geheim store, read-only).
//
// Interface segregation note: this is intentionally a single interface because
// the CLI treats the store as one cohesive unit. A read-only backend (the legacy
// geheim store) opts out of writes by returning a descriptive error from the
// mutating methods (Add, Import, ImportRecursive, Remove, the edit action of
// Search and Data.WriteBack) rather than splitting the interface; CheckWritable
// exposes the same decision up front.
type Backend interface {
	// CheckWritable returns nil when the backend accepts writes, or the error
	// every write would fail with (wrapped with op). Callers use it to refuse
	// before prompting for input; the write methods enforce it regardless.
	CheckWritable(op string) error

	// WalkIndexes iterates over every index entry whose description matches
	// searchTerm (empty matches all) and calls fn for each one.
	WalkIndexes(ctx context.Context, searchTerm string, fn func(*store.Index) error) error

	// LoadData decrypts and returns the data payload for the given index entry.
	LoadData(ctx context.Context, idx *store.Index) (*store.Data, error)

	// Search collects all indexes matching searchTerm, sorts them, applies action
	// to each, and returns the sorted list. The optional actionFn is called for
	// actions that require external tools (paste, open, edit); pass nil when not
	// needed. The optional onMatch is called for each match before applying action.
	// A read-only backend refuses store.ActionEdit before exporting anything.
	Search(
		ctx context.Context,
		searchTerm string,
		action store.Action,
		actionFn func(context.Context, *store.Index, *store.Data) error,
		onMatch func(*store.Index),
	) ([]*store.Index, error)

	// Add stores a new secret with the given description and plaintext data.
	// Refused (error) on a read-only backend; likewise Import, ImportRecursive
	// and Remove below.
	Add(ctx context.Context, description, data string) error

	// Import reads a file from srcPath and stores it under destPath.
	// force=true overwrites an existing entry; false skips silently.
	Import(ctx context.Context, srcPath, destPath string, force bool) error

	// ImportRecursive imports every regular file under directory into destDir.
	ImportRecursive(ctx context.Context, directory, destDir string) error

	// Remove finds all indexes matching searchTerm and prompts the user via input
	// before deleting each matching entry. Only "y" deletes; a backend reports
	// an entry that was not confirmed ("n", end of input) as an error so the
	// caller never mistakes a kept entry for a deletion.
	Remove(ctx context.Context, searchTerm string, input io.Reader) error

	// Fzf launches the fzf picker and returns only the selected description.
	Fzf(ctx context.Context) (string, error)

	// FzfInteractive launches the fzf picker with action key bindings and returns
	// both the selected description and the chosen action.
	FzfInteractive(ctx context.Context) (store.PickerResult, error)

	// ShredAllExported securely deletes every file in the export directory.
	ShredAllExported(ctx context.Context) error

	// ListAttachments returns attachment filenames stored on parentDesc.
	// Each name can be combined with parentDesc as parentDesc/name for export,
	// open, rm, and other commands.
	ListAttachments(ctx context.Context, parentDesc string) ([]string, error)
}

// Ensure *store.Store satisfies Backend at compile time.
// This line is the single source of truth that the concrete type and the
// interface stay in sync without requiring any runtime check.
var _ Backend = (*store.Store)(nil)
