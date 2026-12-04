package keepass

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"

	gokeepasslib "github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"

	"github.com/snonux/foostore/internal/store"
)

// unnamedAttachment gives an empty binary reference a usable identity.
const unnamedAttachment = "attachment"

// virtualEntry is an in-memory row produced by flattening the KeePass group
// tree. Each row corresponds to either a text entry or a binary attachment.
type virtualEntry struct {
	// description is the foostore-style "Group/Title" or "Group/Title/filename"
	// that uniquely identifies this entry across the flattened view.
	description string
	// isBinary is true for attachment rows; their content is raw bytes
	// rather than formatted text.
	isBinary bool
	// entry is the underlying KeePass entry. For binary rows this is the
	// parent entry; for text rows it is the entry itself.
	entry *gokeepasslib.Entry
	// attachmentName is non-empty only for binary attachment rows.
	attachmentName string
}

// toIndex converts a virtualEntry into a *store.Index using a SHA-256 of the
// description as the Hash field. This gives fzf key stability across restarts
// without requiring any on-disk index file.
func (v *virtualEntry) toIndex() *store.Index {
	sum := sha256.Sum256([]byte(v.description))
	hash := hex.EncodeToString(sum[:])
	return &store.Index{
		Description: v.description,
		Hash:        hash,
		BinaryKnown: true,
		Binary:      v.isBinary,
	}
}

// walkEntries flattens the entire KeePass group tree starting from root into
// a slice of virtualEntry rows. Groups are traversed depth-first; within each
// group, entries come before sub-groups. Binary attachments surface as extra
// virtual entries "Group/Title/filename" after their parent text entry.
//
// root is the database's single top-level group and never part of a
// description, whatever it is called ("Root" in files written by foostore,
// "Passwords" from keepassxc-cli, the database name in KeePass 2). This must
// match the write side, which resolves descriptions relative to root
// (EnsureGroup/findGroup): otherwise an entry is listed under a path it
// cannot be read, edited or moved by.
func walkEntries(root *gokeepasslib.Group) []virtualEntry {
	var rows []virtualEntry
	collectGroup(&rows, root, nil, true)
	return rows
}

// collectGroup recursively collects entries from g and its sub-groups.
// groupPath holds the ancestor group names (not including g itself). The
// top-level group contributes no path segment (see walkEntries); a nested
// group always does, even one named "Root". Groups with an empty name are
// transparent because an empty path segment cannot be addressed.
func collectGroup(rows *[]virtualEntry, g *gokeepasslib.Group, groupPath []string, top bool) {
	myPath := groupPath
	if !top && g.Name != "" {
		// Copy before appending: sibling groups share groupPath's backing array.
		myPath = append(append([]string(nil), groupPath...), g.Name)
	}

	for i := range g.Entries {
		collectEntry(rows, &g.Entries[i], myPath)
	}
	for i := range g.Groups {
		collectGroup(rows, &g.Groups[i], myPath, false)
	}
}

// collectEntry adds one text virtualEntry for e plus one virtualEntry per
// binary attachment found on e.
func collectEntry(rows *[]virtualEntry, e *gokeepasslib.Entry, groupPath []string) {
	title := e.GetTitle()
	if title == "" {
		title = "(untitled)"
	}
	desc := descriptionOf(groupPath, title, "")
	*rows = append(*rows, virtualEntry{
		description: desc,
		isBinary:    false,
		entry:       e,
	})

	for _, binRef := range e.Binaries {
		attName := attachmentDisplayName(binRef.Name)
		*rows = append(*rows, virtualEntry{
			description:    descriptionOf(groupPath, title, attName),
			isBinary:       true,
			entry:          e,
			attachmentName: attName,
		})
	}
}

// attachmentDisplayName maps a stored binary reference name onto the name used
// in descriptions. Every place that compares a description-derived attachment
// name with a stored reference name must go through it, or unnamed attachments
// become listed but unreadable.
func attachmentDisplayName(stored string) string {
	if stored == "" {
		return unnamedAttachment
	}
	return stored
}

// descriptionOf builds the foostore Description string from the group path
// components, an entry title, and an optional attachment filename.
// If attachmentName is empty, the result is "Group/Title";
// otherwise "Group/Title/attachmentName".
func descriptionOf(groupPath []string, title, attachmentName string) string {
	parts := make([]string, 0, len(groupPath)+2)
	parts = append(parts, groupPath...)
	parts = append(parts, title)
	if attachmentName != "" {
		parts = append(parts, attachmentName)
	}
	return strings.Join(parts, "/")
}

// getEntryField returns the value of the named field from an entry, or "".
func getEntryField(e *gokeepasslib.Entry, key string) string {
	for _, v := range e.Values {
		if v.Key == key {
			return v.Value.Content
		}
	}
	return ""
}

// protectedFields are the entry keys whose values are flagged Protected, so
// they are covered by the KDBX inner stream cipher and treated as secrets by
// other KeePass clients (masked display, in-memory protection).
var protectedFields = map[string]bool{"Password": true, otpField: true}

// otpField is the attribute KeePassXC and friends use for the TOTP
// configuration (an otpauth:// URI).
const otpField = "otp"

// SetEntryField sets key=value on entry, updating in place if the key already
// exists or appending a new ValueData otherwise. It never changes protection
// flags: callers that save through LockProtectedEntries follow up with
// ProtectSecrets (a protected value encoded without locking is garbage).
// Exported so that internal/migrate/kdbx_store.go can reuse it without duplication.
func SetEntryField(entry *gokeepasslib.Entry, key, value string) {
	for i := range entry.Values {
		if entry.Values[i].Key == key {
			entry.Values[i].Value.Content = value
			return
		}
	}
	entry.Values = append(entry.Values, gokeepasslib.ValueData{
		Key:   key,
		Value: gokeepasslib.V{Content: value},
	})
}

// ProtectSecrets flags the secret values of entry (protectedFields) as
// Protected. Only call it on a database that is saved via
// LockProtectedEntries, as Backend.save and the migrator's Save do.
func ProtectSecrets(entry *gokeepasslib.Entry) {
	for i := range entry.Values {
		if protectedFields[entry.Values[i].Key] {
			entry.Values[i].Value.Protected = w.NewBoolWrapper(true)
		}
	}
}

// removeEntryField deletes every value named key from entry.
func removeEntryField(entry *gokeepasslib.Entry, key string) {
	kept := entry.Values[:0]
	for _, v := range entry.Values {
		if v.Key != key {
			kept = append(kept, v)
		}
	}
	entry.Values = kept
}

// entryFields reads the editable text view of an entry.
func entryFields(e *gokeepasslib.Entry) Fields {
	return Fields{
		Password: getEntryField(e, "Password"),
		User:     getEntryField(e, "UserName"),
		URL:      getEntryField(e, "URL"),
		OTP:      getEntryField(e, otpField),
		Notes:    getEntryField(e, "Notes"),
	}
}

// applyFields writes title and f onto entry and stamps the modification time.
// It is the single place text entries are written, so Add, edit write-back and
// the new-entry flow cannot drift apart. An empty OTP removes the attribute
// instead of leaving an empty one behind; custom attributes are untouched.
func applyFields(entry *gokeepasslib.Entry, title string, f Fields) {
	SetEntryField(entry, "Title", title)
	SetEntryField(entry, "Password", f.Password)
	SetEntryField(entry, "UserName", f.User)
	SetEntryField(entry, "URL", f.URL)
	SetEntryField(entry, "Notes", f.Notes)
	if f.OTP == "" {
		removeEntryField(entry, otpField)
	} else {
		SetEntryField(entry, otpField, f.OTP)
	}
	ProtectSecrets(entry)
	touchEntry(entry)
}

// touchEntry stamps entry as modified now. Other KeePass clients merge and
// sort by this time, so every write must update it. The encoder rewrites the
// wrapper's format flag to match the database version.
func touchEntry(entry *gokeepasslib.Entry) {
	now := w.Now()
	entry.Times.LastModificationTime = &now
}

// findGroup follows groupPath below root WITHOUT creating anything, returning
// nil when a segment does not exist. Lookups (remove, list, attach) must use
// it: EnsureGroup would leave empty groups behind for every mistyped path.
func findGroup(root *gokeepasslib.Group, groupPath []string) *gokeepasslib.Group {
	g := root
	for _, segment := range groupPath {
		if segment == "" {
			continue
		}
		next := (*gokeepasslib.Group)(nil)
		for i := range g.Groups {
			if g.Groups[i].Name == segment {
				next = &g.Groups[i]
				break
			}
		}
		if next == nil {
			return nil
		}
		g = next
	}
	return g
}

// findEntry resolves a "Group/Title" description to its group and entry
// without creating anything. ok is false when either does not exist.
func findEntry(root *gokeepasslib.Group, description string) (g *gokeepasslib.Group, e *gokeepasslib.Entry, ok bool) {
	groupPath, title, err := SplitDescriptionPath(description)
	if err != nil {
		return nil, nil, false
	}
	if g = findGroup(root, groupPath); g == nil {
		return nil, nil, false
	}
	e, ok = findEntryByTitle(g, title)
	return g, e, ok
}

// EnsureGroup traverses the group tree from root following groupPath, creating
// sub-groups that do not yet exist. It returns a pointer to the leaf group.
// Exported so that internal/cli/kdbx_store.go can reuse it without duplication.
func EnsureGroup(root *gokeepasslib.Group, groupPath []string) *gokeepasslib.Group {
	g := root
	for _, segment := range groupPath {
		if segment == "" {
			continue
		}
		found := -1
		for i := range g.Groups {
			if g.Groups[i].Name == segment {
				found = i
				break
			}
		}
		if found == -1 {
			ng := gokeepasslib.NewGroup()
			ng.Name = segment
			g.Groups = append(g.Groups, ng)
			found = len(g.Groups) - 1
		}
		g = &g.Groups[found]
	}
	return g
}

// UpsertEntryByTitle finds an existing entry with the given title inside g, or
// appends a new blank entry. Returns a pointer to the entry and true if it was
// an update (title already existed).
// Exported so that internal/cli/kdbx_store.go can reuse it without duplication.
func UpsertEntryByTitle(g *gokeepasslib.Group, title string) (*gokeepasslib.Entry, bool) {
	for i := range g.Entries {
		if g.Entries[i].GetTitle() == title {
			return &g.Entries[i], true
		}
	}
	e := gokeepasslib.NewEntry()
	g.Entries = append(g.Entries, e)
	return &g.Entries[len(g.Entries)-1], false
}

// SplitDescriptionPath splits a foostore description ("Group/Title") into a
// group-path slice and a title, normalising and validating the path first.
// Exported so that internal/cli/kdbx_store.go can reuse it without duplication.
func SplitDescriptionPath(description string) ([]string, string, error) {
	safePath, err := SanitizeRelativePath(description)
	if err != nil {
		return nil, "", err
	}
	parts := strings.Split(safePath, "/")
	if len(parts) == 1 {
		return nil, parts[0], nil
	}
	return parts[:len(parts)-1], parts[len(parts)-1], nil
}

// SanitizeRelativePath normalises slashes, trims whitespace, and rejects paths
// that would escape the store root (empty, ".", "..", or starting with "../").
// Exported so that internal/cli/kdbx_store.go can reuse it without duplication.
//
// Entry descriptions always use "/", never the OS separator, so the path is
// cleaned with path.Clean rather than filepath.Clean: the latter would rewrite
// "/" to "\\" on Windows and defeat the leading-slash and "../" checks below.
func SanitizeRelativePath(description string) (string, error) {
	normalised := strings.ReplaceAll(description, "\\", "/")
	normalised = strings.TrimSpace(normalised)
	if normalised == "" {
		return "", fmt.Errorf("empty entry description")
	}
	clean := path.Clean(normalised)
	clean = strings.TrimPrefix(clean, "/")
	if clean == "." || clean == "" || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("unsafe entry description path %q", description)
	}
	return clean, nil
}
