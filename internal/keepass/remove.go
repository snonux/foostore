package keepass

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"git.buetow.org/foostore/internal/store"
)

// ErrNotConfirmed reports that Remove deleted nothing (or not everything it
// matched) because an entry was not confirmed: the user answered "n", or the
// input ended before a "y". Callers must not treat it as success: a script
// piping nothing into rm would otherwise exit 0 with the entry still there.
var ErrNotConfirmed = errors.New("nothing deleted: not confirmed")

// errEndOfInput marks the variant of ErrNotConfirmed where input ran out, so
// the CLI can point a headless caller at "rm --yes".
var errEndOfInput = fmt.Errorf("%w (end of input before a y/n answer)", ErrNotConfirmed)

// IsEndOfInput reports whether err is the ErrNotConfirmed raised because the
// confirmation input ended (no terminal, empty pipe) rather than a "n".
func IsEndOfInput(err error) bool { return errors.Is(err, errEndOfInput) }

// Remove finds all indexes matching searchTerm and prompts before deleting
// each. Only "y" deletes. A "n" keeps that entry and moves on; end of input
// stops at once. Either way Remove then returns ErrNotConfirmed, so a caller
// can tell "deleted" from "kept" by the error alone.
func (b *Backend) Remove(ctx context.Context, searchTerm string, input io.Reader) error {
	var indexes store.IndexSlice
	if err := b.WalkIndexes(ctx, searchTerm, func(idx *store.Index) error {
		indexes = append(indexes, idx)
		return nil
	}); err != nil {
		return err
	}
	sort.Sort(indexes)

	scanner := bufio.NewScanner(input)
	declined := false
	for _, idx := range indexes {
		// The list was collected up front: an attachment row disappears with
		// its parent entry, so rows that no longer exist are skipped instead
		// of failing the rest of the loop.
		if !b.entryExists(idx.Description) {
			continue
		}
		err := b.confirmAndRemove(idx, scanner)
		switch {
		case errors.Is(err, errEndOfInput):
			return err
		case errors.Is(err, ErrNotConfirmed):
			declined = true
		case err != nil:
			return err
		}
	}
	if declined {
		return ErrNotConfirmed
	}
	return nil
}

// RemoveExact deletes the entry or attachment whose description is exactly
// description, without a prompt. It backs "rm --yes", whose caller has
// already resolved the term to a single entry; the description is compared
// literally, never as a regex. A missing description is ErrNotFound and a
// duplicated one ErrAmbiguous: an unprompted delete must never guess.
func (b *Backend) RemoveExact(_ context.Context, description string) error {
	n := 0
	for _, ve := range walkEntries(b.root()) {
		if ve.description == description {
			n++
		}
	}
	switch {
	case n == 0:
		return fmt.Errorf("%w: %q", ErrNotFound, description)
	case n > 1:
		return fmt.Errorf("%w: %q exists %d times", ErrAmbiguous, description, n)
	}
	return b.removeEntry(description)
}

// confirmAndRemove prompts for deletion and removes the entry (or attachment)
// on "y". "n" returns ErrNotConfirmed, end of input errEndOfInput; any other
// answer asks again.
func (b *Backend) confirmAndRemove(idx *store.Index, scanner *bufio.Scanner) error {
	for {
		fmt.Print(idx.String())
		fmt.Print("You really want to delete this? (y/n): ")
		if !scanner.Scan() {
			fmt.Println()
			return errEndOfInput
		}
		switch strings.TrimSpace(scanner.Text()) {
		case "y":
			return b.removeEntry(idx.Description)
		case "n":
			return ErrNotConfirmed
		}
	}
}

// removeEntry deletes the KeePass entry (or attachment) matching description
// and saves the DB.
//
// If description is a virtual attachment path ("Group/Title/file.bin"), the
// attachment is removed from the parent entry rather than removing the entry
// itself. For regular entries the full entry is deleted from its group.
func (b *Backend) removeEntry(description string) error {
	// Detect virtual attachment paths: if the parent exists as a text entry but
	// description itself does not, route to attachment removal.
	if parentDesc, attachName, ok := b.isAttachmentPath(description); ok {
		return b.removeAttachment(parentDesc, attachName)
	}
	return b.removeTextEntry(description)
}

// removeTextEntry deletes a regular (non-attachment) entry from its group.
func (b *Backend) removeTextEntry(description string) error {
	// findEntry never creates groups, so a stale or mistyped description
	// cannot leave an empty group behind.
	g, entry, ok := findEntry(b.root(), description)
	if !ok {
		return fmt.Errorf("keepass remove: entry %q not found", description)
	}
	for i := range g.Entries {
		if &g.Entries[i] == entry {
			g.Entries = append(g.Entries[:i], g.Entries[i+1:]...)
			break
		}
	}
	return b.save()
}

// ShredAllExported securely deletes every regular file in cfg.ExportDir.
// Delegates to store.ShredFile for the actual destruction.
func (b *Backend) ShredAllExported(ctx context.Context) error {
	entries, err := os.ReadDir(b.cfg.ExportDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("listing export dir: %w", err)
	}
	var lastErr error
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		filePath := filepath.Join(b.cfg.ExportDir, e.Name())
		if err := store.ShredFile(ctx, filePath); err != nil {
			lastErr = err
		}
	}
	return lastErr
}
