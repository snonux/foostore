// Package cli — resolving a search term to exactly one entry.
//
// Search terms are regular expressions and may match many entries. Commands
// that act on a single secret (paste, edit, open, rm, otp, ...) must never
// fan out over look-alikes ("mail/gmail" also matching "mail/gmail2"), so
// they resolve the term to one description first and then address it with an
// anchored, quoted pattern (exactTerm).
package cli

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"git.buetow.org/foostore/internal/picker"
	"git.buetow.org/foostore/internal/store"
)

// maxListedMatches bounds the "ambiguous" error listing.
const maxListedMatches = 10

// exactTerm returns the search pattern that matches description and nothing
// else, whatever regex metacharacters it contains.
func exactTerm(description string) string {
	return "^" + regexp.QuoteMeta(description) + "$"
}

// matches returns the entries matching term (empty = all), sorted.
// With textOnly, binary/attachment rows are left out.
func (c *CLI) matches(ctx context.Context, term string, textOnly bool) (store.IndexSlice, error) {
	var found store.IndexSlice
	err := c.st.WalkIndexes(ctx, term, func(idx *store.Index) error {
		if !textOnly || !idx.IsBinary() {
			found = append(found, idx)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Sort(found)
	return found, nil
}

// resolveOne turns term into the description of exactly one entry:
//
//   - one match                  → that entry
//   - a match equal to term      → that entry (so "a/b" wins over "a/b2")
//   - several matches, or no term → the fzf picker over the candidates
//
// ok is false without an error when the user cancelled the picker. No match,
// or several matches without a terminal to ask on, is an error.
func (c *CLI) resolveOne(ctx context.Context, term string, textOnly bool) (description string, ok bool, err error) {
	return c.resolveOneWith(ctx, term, textOnly, c.interactive())
}

// resolveOneWith is resolveOne with the picker made explicit: allowPick false
// turns "several matches" and "no term" into errors even on a terminal. Used
// by "rm --yes", which must delete only what the term alone pins down.
func (c *CLI) resolveOneWith(ctx context.Context, term string, textOnly, allowPick bool) (description string, ok bool, err error) {
	found, err := c.matches(ctx, term, textOnly)
	if err != nil {
		return "", false, err
	}
	switch {
	case len(found) == 0 && term == "":
		return "", false, fmt.Errorf("the store has no matching entries")
	case len(found) == 0:
		return "", false, fmt.Errorf("no entry matches %q", term)
	case len(found) == 1:
		return found[0].Description, true, nil
	}
	for _, idx := range found {
		if idx.Description == term {
			return term, true, nil
		}
	}
	if !allowPick {
		if term == "" {
			return "", false, fmt.Errorf("this command needs an entry name (there is no terminal to pick one on, or picking is off)")
		}
		return "", false, ambiguousError(term, found)
	}
	return pickAmong(ctx, found)
}

// ambiguousError lists the candidates so a script (or a user without fzf)
// can narrow the term.
func ambiguousError(term string, found store.IndexSlice) error {
	names := make([]string, 0, maxListedMatches)
	for i, idx := range found {
		if i == maxListedMatches {
			names = append(names, "...")
			break
		}
		names = append(names, idx.Description)
	}
	return fmt.Errorf("%q matches %d entries, be more specific: %s", term, len(found), strings.Join(names, ", "))
}

// pickAmong lets the user choose one of the candidates in fzf. Any accepting
// key selects; the action keys have no meaning here because the command is
// already known.
func pickAmong(ctx context.Context, found store.IndexSlice) (string, bool, error) {
	entries := make([]picker.Entry, 0, len(found))
	for i, idx := range found {
		kind := "TEXT"
		if idx.IsBinary() {
			kind = "BINARY"
		}
		entries = append(entries, picker.Entry{RowID: i + 1, Description: idx.Description, Kind: kind})
	}
	selection, err := picker.Run(ctx, entries)
	if err != nil {
		return "", false, err
	}
	return selection.Description, selection.Description != "", nil
}

// entryExists reports whether an entry with exactly this description exists.
func (c *CLI) entryExists(ctx context.Context, description string) (bool, error) {
	found, err := c.matches(ctx, exactTerm(description), false)
	return len(found) > 0, err
}
