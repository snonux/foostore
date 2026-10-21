// data.go handles decrypting, exporting and re-importing (via WriteBack)
// individual secret data blobs. It mirrors the read side of the Ruby
// GeheimData class (geheim.rb lines 237-284); the encrypt-and-commit side was
// removed when the geheim backend became read-only.
package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Data holds a decrypted secret blob and the paths used to persist it.
// DataPath is the absolute path to the on-disk .data file (empty for
// backends without per-entry files, e.g. KeePass).
// ExportedPath is populated by Export() and consumed by ReimportAfterExport().
//
// WriteBack is the backend-specific persistence hook used by the edit command:
// ReimportAfterExport calls WriteBack(newContent) after the external editor
// exits. KeePass populates it with parse-fields+upsert+save; the read-only
// geheim store populates it with a refusal (ErrReadOnly). Data itself has no
// encrypt or git path any more, so it can never write geheim ciphertext.
type Data struct {
	Content      []byte
	DataPath     string // absolute path to .data file
	ExportedPath string // set by Export(), used by ReimportAfterExport()
	// WriteBack, when non-nil, is called by ReimportAfterExport with the
	// newly read content. A nil WriteBack means the entry cannot be saved back.
	WriteBack func([]byte) error
}

// loadData decrypts a .data file and returns a Data struct with Content populated.
// absoluteDataPath must be the full filesystem path to the encrypted .data file.
func loadData(_ context.Context, absoluteDataPath string, decryptor Decryptor) (*Data, error) {
	ciphertext, err := os.ReadFile(absoluteDataPath)
	if err != nil {
		return nil, fmt.Errorf("reading data file %q: %w", absoluteDataPath, err)
	}

	if decryptor == nil {
		return nil, fmt.Errorf("decrypting data file %q: missing decryptor", absoluteDataPath)
	}
	plain, err := decryptor.Decrypt(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypting data file %q: %w", absoluteDataPath, err)
	}

	return &Data{
		Content:  plain,
		DataPath: absoluteDataPath,
	}, nil
}

// String returns the content formatted for display with tab-indented lines.
// Mirrors Ruby: "\t#{@data.gsub("\n", "\n\t")}\n"
func (d *Data) String() string {
	indented := strings.ReplaceAll(string(d.Content), "\n", "\n\t")
	return "\t" + indented + "\n"
}

// Export writes the decrypted Content to exportDir/destinationFile, creating
// any intermediate directories as needed. ExportedPath is set to the resulting
// absolute path so that ReimportAfterExport() can locate the file later.
func (d *Data) Export(ctx context.Context, exportDir, destinationFile string) error {
	destination := filepath.Join(exportDir, destinationFile)

	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return fmt.Errorf("creating export directory for %q: %w", destination, err)
	}

	if err := os.WriteFile(destination, d.Content, 0o600); err != nil {
		return fmt.Errorf("exporting to %q: %w", destination, err)
	}

	d.ExportedPath = destination
	return nil
}

// ReimportAfterExport reads the (possibly edited) file from ExportedPath back
// into Content and persists it through WriteBack. This is used by the edit
// workflow: export → user edits in external editor → reimport.
//
// Persistence is entirely backend-owned (Open/Closed): KeePass saves the
// database, the read-only geheim store refuses with ErrReadOnly. A Data without
// a WriteBack hook (e.g. a KeePass attachment) is not editable and returns an
// error instead of silently dropping the edit.
func (d *Data) ReimportAfterExport(_ context.Context) error {
	content, err := os.ReadFile(d.ExportedPath)
	if err != nil {
		return fmt.Errorf("reading exported file %q: %w", d.ExportedPath, err)
	}

	d.Content = content

	if d.WriteBack == nil {
		return fmt.Errorf("saving edited %q: this entry has no write-back and cannot be edited", d.ExportedPath)
	}
	return d.WriteBack(content)
}
