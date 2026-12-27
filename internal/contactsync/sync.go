package contactsync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"git.buetow.org/foostore/internal/keepass"
)

type Book interface {
	Contacts(context.Context, string) ([]keepass.Contact, error)
	ApplyContactChanges(context.Context, []keepass.ContactChange, string) error
	ContactSyncState() string
	ChangedOnDisk() bool
}

// A zero contact signifies deletion. Returning false leaves the pair pending.
type Resolve func(local, remote keepass.Contact) (keepass.Contact, bool, error)

type baseline struct {
	Contact keepass.Contact
	ETag    string
}
type state struct {
	URL     string
	Entries map[string]baseline
}

type pair struct {
	local  keepass.Contact
	remote object
	base   baseline
}

func (p pair) plan() (string, keepass.Contact) {
	l, r, b := p.local, p.remote.contact, p.base.Contact
	switch {
	case l == r:
		return "unchanged", l
	case b.UID == "" && l.UID == "":
		return "download", r
	case b.UID == "" && r.UID == "":
		return "upload", l
	case l.UID == "" || r.UID == "":
		return "confirm deletion", keepass.Contact{}
	case b.UID == "":
		if merged, ok := initialMerge(l, r); ok {
			return "merge", merged
		}
		return "conflict", keepass.Contact{}
	case l == b:
		return "download", r
	case r == b && p.base.ETag == p.remote.resource.ETag:
		return "upload", l
	default:
		return "conflict", keepass.Contact{}
	}
}

// On first sync, link identical cards and fill gaps only with evidence of a
// shared identity. Different non-empty values always need a human decision.
func initialMerge(l, r keepass.Contact) (keepass.Contact, bool) {
	sameID := l.UID == r.UID
	l.UID = r.UID
	if l == r {
		return r, true
	}
	if !sameID && !(l.Email != "" && l.Email == r.Email || l.Phone != "" && l.Phone == r.Phone) {
		return keepass.Contact{}, false
	}
	for _, f := range []struct {
		dst *string
		src string
	}{
		{&r.Name, l.Name}, {&r.Company, l.Company}, {&r.Email, l.Email}, {&r.Phone, l.Phone},
		{&r.Address, l.Address}, {&r.URL, l.URL}, {&r.Notes, l.Notes},
	} {
		if *f.dst == "" {
			*f.dst = f.src
		} else if f.src != "" && *f.dst != f.src {
			return keepass.Contact{}, false
		}
	}
	return r, true
}

// Pair by stable UID, with a name fallback for independent first imports.
func pairs(local []keepass.Contact, remote map[string]object, previous map[string]baseline) (map[string]pair, error) {
	result := map[string]pair{}
	for id, b := range previous {
		result[id] = pair{base: b}
	}
	names := map[string]string{}
	for id, o := range remote {
		name := strings.ToLower(o.contact.Name)
		if names[name] != "" {
			return nil, fmt.Errorf("duplicate CardDAV display name %q, disambiguate in CardDAV", o.contact.Name)
		}
		names[name] = id
		p := result[id]
		p.remote = o
		result[id] = p
	}
	for _, l := range local {
		id := l.UID
		if id == "" {
			return nil, errors.New("contact missing UID")
		}
		if other := names[strings.ToLower(l.Name)]; other != "" && other != id {
			if previous[id].Contact.UID != "" || previous[other].Contact.UID != "" || remote[id].contact.UID != "" {
				return nil, fmt.Errorf("different contacts share %q, rename one before syncing", l.Name)
			}
			id = other
		}
		p := result[id]
		if p.local.UID != "" {
			return nil, errors.New("duplicate local UID")
		}
		p.local = l
		result[id] = p
	}
	return result, nil
}

func (c *Client) Sync(ctx context.Context, book Book, out io.Writer, dry bool, resolve Resolve) error {
	s := state{URL: c.endpoint.String(), Entries: map[string]baseline{}}
	old := book.ContactSyncState()
	if old != "" {
		if err := json.Unmarshal([]byte(old), &s); err != nil {
			return err
		}
		if s.URL != c.endpoint.String() || s.Entries == nil {
			return errors.New("CardDAV sync state does not match configured collection")
		}
	}
	local, err := book.Contacts(ctx, "")
	if err != nil {
		return err
	}
	remote, err := c.fetch(ctx)
	if err != nil {
		return err
	}
	work, err := pairs(local, remote, s.Entries)
	if err != nil {
		return err
	}
	// Reserve both local and remote names, including earlier manual renames.
	names := map[string]string{}
	for id, p := range work {
		for _, name := range []string{p.local.Name, p.remote.contact.Name} {
			if name != "" {
				names[strings.ToLower(name)] = id
			}
		}
	}
	var updates []keepass.ContactChange
	pending := 0
	changes := 0
	for _, id := range slices.Sorted(maps.Keys(work)) {
		p := work[id]
		action, chosen := p.plan()
		if action != "unchanged" {
			changes++
			name := p.local.Name
			if name == "" {
				name = p.remote.contact.Name
			}
			fmt.Fprintf(out, "%s %q\n", action, name)
		}
		if dry {
			continue
		}
		if action == "conflict" || action == "confirm deletion" {
			var ok bool
			if resolve != nil {
				chosen, ok, err = resolve(p.local, p.remote.contact)
			}
			if err != nil {
				return err
			}
			if !ok {
				pending++
				continue
			}
		}
		if book.ChangedOnDisk() {
			return keepass.ErrChangedOnDisk
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if chosen.Name == "" {
			if p.remote.contact.UID != "" {
				if err := c.remove(ctx, p.remote.resource); err != nil {
					return err
				}
			}
			if p.local.UID != "" {
				updates = append(updates, keepass.ContactChange{Original: p.local.Name})
			}
			delete(s.Entries, id)
			continue
		}
		chosen.UID = id
		nameKey := strings.ToLower(chosen.Name)
		if other := names[nameKey]; other != "" && other != id {
			return fmt.Errorf("contact %q already exists", chosen.Name)
		}
		names[nameKey] = id
		etag := p.remote.resource.ETag
		if chosen != p.remote.contact {
			etag, err = c.put(ctx, p.remote, chosen)
			if err != nil {
				return err
			}
		}
		if chosen != p.local {
			updates = append(updates, keepass.ContactChange{Original: p.local.Name, Next: &chosen})
		}
		s.Entries[id] = baseline{chosen, etag}
	}
	fmt.Fprintf(out, "%d local, %d remote, %d differences\n", len(local), len(remote), changes)
	if dry {
		return nil
	}
	value, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if string(value) != old || len(updates) > 0 {
		if err := book.ApplyContactChanges(ctx, updates, string(value)); err != nil {
			return err
		}
	}
	if pending > 0 {
		return fmt.Errorf("%d unresolved contacts, run contacts sync interactively", pending)
	}
	return nil
}
