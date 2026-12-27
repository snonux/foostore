package keepass

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	kdbx "github.com/tobischo/gokeepasslib/v3"
)

const (
	contactGroup  = "Address Book"
	contactMarker = "Foostore.Type"
	contactType   = "contact/v1"
)

// Contact is independent of the password entry format. Name is the unique
// display name within the book. Repeated values are stored one per line.
type Contact struct {
	UID                                              string // stable CardDAV identity, never editable
	Name, Company, Email, Phone, Address, URL, Notes string
}

type contactField struct {
	label, key string
	value      *string
}

func (c *Contact) fields() []contactField {
	return []contactField{
		{"Name", "Title", &c.Name},
		{"Company", "Company", &c.Company},
		{"Email", "Email", &c.Email},
		{"Phone", "Phone", &c.Phone},
		{"Address", "Address", &c.Address},
		{"URL", "URL", &c.URL},
		{"Notes", "Notes", &c.Notes},
	}
}

func (f contactField) repeated() bool {
	return f.label == "Phone" || f.label == "Email" || f.label == "Address"
}

func (c Contact) Format() string {
	var b strings.Builder
	for _, f := range c.fields() {
		if f.label == "Notes" {
			fmt.Fprintf(&b, "Notes:\n%s\n", *f.value)
		} else {
			for _, v := range strings.Split(*f.value, "\n") {
				fmt.Fprintf(&b, "%s: %s\n", f.label, v)
			}
		}
	}
	return b.String()
}

// ParseContact applies a field patch. Omitted fields survive piped edits,
// explicit blanks clear them, and all lines after Notes belong to Notes.
func ParseContact(input string, base Contact) (Contact, error) {
	fields := base.fields()
	seen := map[string]bool{}
	input = strings.TrimSuffix(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	for input != "" {
		line, rest, more := strings.Cut(input, "\n")
		input = rest
		if strings.TrimSpace(line) == "" {
			continue
		}
		label, value, ok := strings.Cut(line, ":")
		i := slices.IndexFunc(fields, func(f contactField) bool { return strings.EqualFold(strings.TrimSpace(label), f.label) })
		if !ok || i < 0 {
			return Contact{}, errors.New("unknown contact field (use Name, Company, Email, Phone, Address, URL, then Notes)")
		}
		f := fields[i]
		value = strings.TrimSpace(value)
		if seen[f.label] && f.repeated() {
			if value == "" {
				continue
			}
			if *f.value != "" {
				value = *f.value + "\n" + value
			}
		} else if seen[f.label] {
			return Contact{}, fmt.Errorf("duplicate contact field %s", f.label)
		}
		seen[f.label] = true

		if f.label == "Notes" && more {
			if value != "" {
				value += "\n"
			}
			value += rest
			input = ""
		}
		*f.value = value
	}
	if len(seen) == 0 {
		return Contact{}, errors.New("no contact fields supplied")
	}
	return base, base.Validate()
}

func (c Contact) Validate() error {
	if strings.TrimSpace(c.Name) == "" || c.Name != strings.TrimSpace(c.Name) {
		return errors.New("a contact name without surrounding whitespace is required")
	}
	for _, f := range append(c.fields(), contactField{"UID", "", &c.UID}) {
		if !utf8.ValidString(*f.value) || strings.IndexFunc(*f.value, func(r rune) bool {
			if f.repeated() && r == '\n' {
				return false
			}
			return unicode.IsControl(r) && !(f.label == "Notes" && (r == '\n' || r == '\t'))
		}) >= 0 {
			return fmt.Errorf("invalid characters in %s", f.label)
		}
	}
	return nil
}

func isContact(e *kdbx.Entry) bool {
	return getEntryField(e, contactMarker) == contactType
}

// Contacts searches field values literally, without including field labels.
func (b *Backend) Contacts(ctx context.Context, query string) ([]Contact, error) {
	g := findGroup(b.root(), []string{contactGroup})
	if g == nil {
		return nil, nil
	}
	var result []Contact
	query = strings.ToLower(query)
	for i := range g.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		e := &g.Entries[i]
		if !isContact(e) {
			continue
		}
		c := Contact{UID: getEntryField(e, "Foostore.UID")}
		match := false
		for _, f := range c.fields() {
			*f.value = getEntryField(e, f.key)
			if strings.Contains(strings.ToLower(*f.value), query) {
				match = true
			}
		}
		if match {
			result = append(result, c)
		}
	}
	sort.Slice(result, func(i, j int) bool { return strings.ToLower(result[i].Name) < strings.ToLower(result[j].Name) })
	return result, nil
}

// SaveContact creates when original is empty, otherwise updates one exact
// name in place, retaining UUID, attachments and unrelated custom fields.
func (b *Backend) SaveContact(ctx context.Context, original string, c Contact) error {
	return b.ApplyContactChanges(ctx, []ContactChange{{original, &c}}, "")
}

func (b *Backend) DeleteContact(ctx context.Context, name string) error {
	return b.ApplyContactChanges(ctx, []ContactChange{{name, nil}}, "")
}

// ContactChange targets an exact name. Empty Original creates, nil Next deletes.
type ContactChange struct {
	Original string
	Next     *Contact
}

// ApplyContactChanges writes the entire local side of a sync and its baseline
// in one KDBX save. Discard staged changes if validation or persistence fails.
func (b *Backend) ApplyContactChanges(ctx context.Context, changes []ContactChange, state string) (err error) {
	root, meta := b.root(), b.db.Content.Meta
	groups, data := root.Groups, meta.CustomData
	defer func() {
		if err != nil {
			root.Groups = groups
			meta.CustomData = data
		}
	}()
	if len(changes) > 0 {
		root.Groups = slices.Clone(groups)
		g := EnsureGroup(root, []string{contactGroup})
		g.Entries = slices.Clone(g.Entries)
		for _, change := range changes {
			if err := change.apply(g); err != nil {
				return err
			}
		}
	}
	if state != "" {
		b.setContactSyncState(state)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.save()
}

func (change ContactChange) apply(g *kdbx.Group) error {
	original, next := change.Original, change.Next
	if next != nil {
		if err := next.Validate(); err != nil {
			return err
		}
	} else if original == "" {
		return errors.New("missing contact name")
	}
	index := -1
	for i := range g.Entries {
		e := &g.Entries[i]
		if original != "" && isContact(e) && strings.EqualFold(e.GetTitle(), original) {
			if index >= 0 {
				return fmt.Errorf("ambiguous contact %q", original)
			}
			index = i
		} else if next != nil && strings.EqualFold(e.GetTitle(), next.Name) {
			return fmt.Errorf("an entry named %q already exists in %s", next.Name, contactGroup)
		}
	}
	if original != "" && index < 0 {
		return fmt.Errorf("contact %q not found", original)
	}

	if next == nil {
		removeEntryPtr(g, &g.Entries[index])
	} else {
		if index < 0 {
			index = len(g.Entries)
			g.Entries = append(g.Entries, kdbx.NewEntry())
		}
		e := &g.Entries[index]
		e.Values = slices.Clone(e.Values)
		if next.UID == "" {
			next.UID = getEntryField(e, "Foostore.UID")
			if next.UID == "" {
				next.UID = rand.Text()
			}
		}
		SetEntryField(e, "Foostore.UID", next.UID)
		SetEntryField(e, contactMarker, contactType)
		for _, f := range next.fields() {
			SetEntryField(e, f.key, *f.value)
		}
		touchEntry(e)
	}
	return nil
}

// ContactSyncState keeps the last successful sync inside the same KDBX.
const syncKey = "Foostore.CardDAV.v1"

func (b *Backend) ContactSyncState() string {
	for _, item := range b.db.Content.Meta.CustomData {
		if item.Key == syncKey {
			return item.Value
		}
	}
	return ""
}

func (b *Backend) setContactSyncState(value string) {
	meta := b.db.Content.Meta
	old := meta.CustomData
	data := slices.Clone(old)
	i := slices.IndexFunc(data, func(item kdbx.CustomData) bool { return item.Key == syncKey })
	if i < 0 {
		i = len(data)
		data = append(data, kdbx.CustomData{Key: syncKey})
	}
	data[i].Value = value
	meta.CustomData = data
}
