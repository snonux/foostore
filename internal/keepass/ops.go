package keepass

import (
	"context"
	"fmt"
	"sort"
	"strings"

	gokeepasslib "github.com/tobischo/gokeepasslib/v3"
)

// fieldAliases maps the names users type (paste/user/url commands) onto the
// KeePass value keys. Unknown names are looked up literally so custom
// attributes stay reachable.
var fieldAliases = map[string]string{
	"password": "Password",
	"pass":     "Password",
	"user":     "UserName",
	"username": "UserName",
	"url":      "URL",
	"notes":    "Notes",
	"title":    "Title",
	"otp":      otpField,
}

// Field returns one field of the text entry at description (exact match, no
// regex). name is an alias from fieldAliases or a literal attribute key.
// Copying a single field this way is what keeps paste from ever having to
// guess the password out of formatted text.
func (b *Backend) Field(_ context.Context, description, name string) (string, error) {
	_, entry, ok := findEntry(b.root(), description)
	if !ok {
		return "", fmt.Errorf("keepass: entry %q not found", description)
	}
	key, known := fieldAliases[strings.ToLower(name)]
	if !known {
		key = name
	}
	return getEntryField(entry, key), nil
}

// Rename moves the entry at oldDesc to newDesc (another title, another group,
// or both). Attachments, custom attributes and history travel with the entry
// because the entry itself is moved, not re-created. An existing newDesc is
// never overwritten.
func (b *Backend) Rename(_ context.Context, oldDesc, newDesc string) error {
	groupPath, title, err := SplitDescriptionPath(newDesc)
	if err != nil {
		return fmt.Errorf("keepass mv: %w", err)
	}
	cleanNew := descriptionOf(groupPath, title, "")
	src, entry, ok := findEntry(b.root(), oldDesc)
	if !ok {
		return fmt.Errorf("keepass mv: entry %q not found", oldDesc)
	}
	if b.entryExists(cleanNew) {
		return fmt.Errorf("keepass mv: %q already exists", cleanNew)
	}

	// Copy the entry out before touching any slice: EnsureGroup and the
	// removal below both reallocate and would invalidate the pointer.
	moved := *entry
	removeEntryPtr(src, entry)
	SetEntryField(&moved, "Title", title)
	touchEntry(&moved)
	dst := EnsureGroup(b.root(), groupPath)
	dst.Entries = append(dst.Entries, moved)
	return b.save()
}

// removeEntryPtr deletes the entry that e points at from g.Entries.
func removeEntryPtr(g *gokeepasslib.Group, e *gokeepasslib.Entry) {
	for i := range g.Entries {
		if &g.Entries[i] == e {
			g.Entries = append(g.Entries[:i], g.Entries[i+1:]...)
			return
		}
	}
}

// Groups returns every group path in the database ("Work", "Work/Sub", ...),
// sorted, for the new-entry group picker. Empty groups are included: they are
// exactly the ones a user may want to file a first entry under.
func (b *Backend) Groups(_ context.Context) []string {
	var paths []string
	collectGroupPaths(&paths, b.root(), nil)
	sort.Strings(paths)
	return paths
}

// collectGroupPaths appends the path of every group below g, relative to the
// top-level group like descriptions are (see walkEntries). Unnamed groups are
// transparent.
func collectGroupPaths(paths *[]string, g *gokeepasslib.Group, parent []string) {
	for i := range g.Groups {
		child := parent
		if name := g.Groups[i].Name; name != "" {
			child = append(append([]string(nil), parent...), name)
			*paths = append(*paths, strings.Join(child, "/"))
		}
		collectGroupPaths(paths, &g.Groups[i], child)
	}
}
