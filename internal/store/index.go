// index.go represents a decrypted .index file and its associated .data path.
// Index files are only ever read: the geheim store is read-only, so there is
// no commit/remove counterpart any more.
// Each index entry maps a human-readable description to an encrypted .data file,
// using SHA-256-hashed paths for filenames (mirroring the Ruby Index class).
package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Index represents a decrypted .index file and its associated .data path.
// The Description field is the human-readable entry name; all path fields
// are derived from it via SHA-256 hashing (see HashPath in store.go).
type Index struct {
	Description string // decrypted human-readable entry name
	DataFile    string // relative path within data_dir (e.g. "abc/def.data")
	IndexPath   string // absolute path to .index file
	Hash        string // hex filename without extension (64-char SHA256 hex)

	// BinaryKnown is set by backends with authoritative binary knowledge (e.g.
	// KeePass attachments). When true, IsBinary returns Binary instead of the
	// extension heuristic below.
	BinaryKnown bool
	Binary      bool
}

// loadIndex decrypts an .index file and builds an Index struct.
// absoluteIndexPath is the full path to the .index file on disk;
// dataDir is the root of the secret store (used to compute the relative DataFile).
func loadIndex(_ context.Context, absoluteIndexPath, dataDir string, decryptor Decryptor) (*Index, error) {
	ciphertext, err := os.ReadFile(absoluteIndexPath)
	if err != nil {
		return nil, fmt.Errorf("reading index file %q: %w", absoluteIndexPath, err)
	}

	if decryptor == nil {
		return nil, fmt.Errorf("decrypting index file %q: missing decryptor", absoluteIndexPath)
	}
	plain, err := decryptor.Decrypt(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypting index file %q: %w", absoluteIndexPath, err)
	}

	// Build the relative DataFile by stripping the dataDir prefix and swapping the extension.
	relPath := strings.TrimPrefix(absoluteIndexPath, dataDir+"/")
	dataFile := strings.TrimSuffix(relPath, ".index") + ".data"

	// Hash is the bare filename (no extension) — a 64-char SHA-256 hex string.
	hash := strings.TrimSuffix(filepath.Base(absoluteIndexPath), ".index")

	return &Index{
		Description: string(plain),
		DataFile:    dataFile,
		IndexPath:   absoluteIndexPath,
		Hash:        hash,
	}, nil
}

// IsBinary returns true when the entry holds binary content. Backends that know
// the content type (KeePass attachments) set BinaryKnown and Binary; otherwise
// the Ruby-compatible extension heuristic on Description is used.
func (idx *Index) IsBinary() bool {
	if idx.BinaryKnown {
		return idx.Binary
	}
	d := idx.Description
	if strings.Contains(d, ".txt") {
		return false
	}
	if strings.Contains(d, ".README") {
		return false
	}
	if strings.Contains(d, ".conf") {
		return false
	}
	if strings.Contains(d, ".csv") {
		return false
	}
	if strings.Contains(d, ".md") {
		return false
	}
	return strings.Contains(d, ".")
}

// String formats the index entry for display.
// Format: "<description>; (BINARY) ...<hash[53:63]>\n"
// The "(BINARY) " prefix is omitted for text entries.
// The hash suffix is 10 characters taken from positions 53–62 of the 64-char hex hash,
// matching Ruby's @hash[-11...-1] (exclusive range on a 64-char string).
func (idx *Index) String() string {
	binary := ""
	if idx.IsBinary() {
		binary = "(BINARY) "
	}
	// Hash[53:63] matches Ruby's @hash[-11...-1] on a 64-char SHA-256 hex string.
	hashSuffix := idx.Hash[53:63]
	return fmt.Sprintf("%s; %s...%s\n", idx.Description, binary, hashSuffix)
}

// ---- sort.Interface for []*Index --------------------------------------------

// IndexSlice is a sortable slice of Index pointers, ordered by Description.
type IndexSlice []*Index

// Len returns the number of elements — required by sort.Interface.
func (s IndexSlice) Len() int { return len(s) }

// Less reports whether element i should sort before element j.
// Comparison is alphabetical on Description, mirroring Ruby's <=> operator.
func (s IndexSlice) Less(i, j int) bool { return s[i].Description < s[j].Description }

// Swap exchanges elements i and j — required by sort.Interface.
func (s IndexSlice) Swap(i, j int) { s[i], s[j] = s[j], s[i] }
