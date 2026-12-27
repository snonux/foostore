package keepass

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// CheckWritable reports nil: the KeePass backend accepts writes (unlike the
// read-only legacy geheim store). op is unused; it only names the operation in
// a refusal.
func (b *Backend) CheckWritable(_ string) error {
	return nil
}

// Add creates or updates a KeePass entry from plaintext data.
//
// Attachment detection: if the last path component does not match any existing
// standalone entry but its parent does, the call is routed to addAttachment so
// that "Group/Title/file.bin" attaches raw bytes to "Group/Title".
// Otherwise the description is a text entry and data is mapped onto its fields
// by FieldsFromText, which never drops input: text without any "Password:"
// style header becomes the password (one line) or the notes (several lines).
func (b *Backend) Add(ctx context.Context, description, data string) error {
	if parentDesc, attachName, ok := b.isAttachmentPath(description); ok {
		return b.addAttachment(parentDesc, attachName, []byte(data))
	}
	return b.addTextEntry(description, FieldsFromText(data))
}

// Create adds a brand-new text entry and refuses to touch an existing one, so
// the new-entry flow can never overwrite a secret by accident.
func (b *Backend) Create(_ context.Context, description string, f Fields) error {
	if b.entryExists(description) {
		return fmt.Errorf("keepass create: entry %q already exists (use edit)", description)
	}
	return b.addTextEntry(description, f)
}

// addTextEntry creates or updates the KeePass entry at description with the
// given fields and saves. This is the normal (non-attachment) write path.
func (b *Backend) addTextEntry(description string, f Fields) error {
	groupPath, title, err := SplitDescriptionPath(description)
	if err != nil {
		return fmt.Errorf("keepass add: %w", err)
	}
	g := EnsureGroup(b.root(), groupPath)
	entry, _, err := UpsertEntryByTitle(g, title)
	if err != nil {
		return err
	}
	applyFields(entry, title, f)
	return b.save()
}

// Import reads a file from srcPath and stores it under destPath.
// When force is false and an entry already exists at destPath, the import is
// skipped silently (a warning is printed to stderr) and nil is returned —
// matching the interface contract and the behaviour of store.Store.Import.
func (b *Backend) Import(ctx context.Context, srcPath, destPath string, force bool) error {
	if !force && b.entryExists(destPath) {
		// Skip without error; warn on stderr so the operator knows something
		// was skipped, consistent with store.Store.Import(force=false).
		fmt.Fprintf(os.Stderr, "Warning: keepass entry %q already exists, skipping (use force to overwrite)\n", destPath)
		return nil
	}
	content, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("keepass import: reading %q: %w", srcPath, err)
	}
	// importBytes keeps the file data as []byte throughout, avoiding a
	// []byte→string→[]byte round-trip that would occur when routing through
	// the public Add(string) API for attachment entries (mistake #40).
	return b.importBytes(destPath, content)
}

// importBytes stores raw file bytes under destPath, never dropping content:
//
//   - destPath below an existing entry → attachment on that entry;
//   - a file in the Password/User/URL/Notes text format → text entry;
//   - any other file (binary, or text without those headers) → a new entry at
//     destPath carrying the file as an attachment named after the last path
//     component, the same shape migrate-kdbx gives legacy binary entries.
//
// The bytes stay []byte on the attachment paths so binary data never passes
// through a string conversion.
func (b *Backend) importBytes(destPath string, content []byte) error {
	if parentDesc, attachName, ok := b.isAttachmentPath(destPath); ok {
		return b.addAttachment(parentDesc, attachName, content)
	}
	if utf8.Valid(content) && LooksLikeFields(string(content)) {
		return b.addTextEntry(destPath, ParseFields(string(content)))
	}
	return b.addFileEntry(destPath, content)
}

// addFileEntry creates (or reuses) the entry at destPath and attaches content
// to it under the entry's own title, so "docs/scan.pdf" exports as scan.pdf.
func (b *Backend) addFileEntry(destPath string, content []byte) error {
	groupPath, title, err := SplitDescriptionPath(destPath)
	if err != nil {
		return fmt.Errorf("keepass import: %w", err)
	}
	g := EnsureGroup(b.root(), groupPath)
	entry, existed, err := UpsertEntryByTitle(g, title)
	if err != nil {
		return err
	}
	if !existed {
		applyFields(entry, title, Fields{Notes: "Imported file: " + title})
	}
	upsertAttachment(b.db, entry, title, content)
	touchEntry(entry)
	return b.save()
}

// entryExists reports whether an entry with the given description already
// exists in the KeePass database. Used by Import to detect duplicates.
func (b *Backend) entryExists(description string) bool {
	if _, e, _ := findEntry(b.root(), description); e != nil && isContact(e) {
		return true
	}
	for _, ve := range walkEntries(b.root()) {
		if ve.description == description {
			return true
		}
	}
	return false
}

// ImportRecursive walks directory recursively and imports every regular file
// under destDir, preserving the relative sub-directory structure in the
// description path. Uses filepath.WalkDir to descend into sub-directories.
func (b *Backend) ImportRecursive(ctx context.Context, directory, destDir string) error {
	baseDir := strings.TrimRight(destDir, "/")
	return walkDirFilesRecursive(directory, func(relFile string) error {
		destPath := filepath.Join(baseDir, relFile)
		srcPath := filepath.Join(directory, relFile)
		return b.Import(ctx, srcPath, destPath, false)
	})
}

// walkDirFilesRecursive walks a directory tree calling fn(relativeFilePath)
// for each regular file found at any depth. Uses filepath.WalkDir so that
// sub-directories are descended into.
func walkDirFilesRecursive(dir string, fn func(string) error) error {
	return filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("keepass: walking %q: %w", path, err)
		}
		if d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(dir, path)
		if relErr != nil {
			return fmt.Errorf("keepass: computing relative path for %q: %w", path, relErr)
		}
		// Use forward slashes in the description regardless of OS separator.
		return fn(filepath.ToSlash(rel))
	})
}
