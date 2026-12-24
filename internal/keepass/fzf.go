package keepass

import (
	"context"
	"sort"

	"git.buetow.org/foostore/internal/picker"
	"git.buetow.org/foostore/internal/store"
)

// Fzf launches fzf and returns only the selected description.
func (b *Backend) Fzf(ctx context.Context) (string, error) {
	result, err := b.FzfInteractive(ctx)
	if err != nil {
		return "", err
	}
	return result.Description, nil
}

// FzfInteractive launches fzf with action key bindings and returns the
// selected description plus the chosen action.
//
// The real fzf needs an interactive TTY, which CI lacks, so automated tests
// run this with a fake fzf on PATH (TestHandleEmptyInput_noMatch in
// internal/cli). Unit tests for buildPickerEntries and parsePickerAction cover
// the data-preparation and key-mapping logic that surrounds the fzf call; fzf's
// own behaviour is left to manual testing.
func (b *Backend) FzfInteractive(ctx context.Context) (store.PickerResult, error) {
	var indexes store.IndexSlice
	if err := b.WalkIndexes(ctx, "", func(idx *store.Index) error {
		indexes = append(indexes, idx)
		return nil
	}); err != nil {
		return store.PickerResult{}, err
	}
	if len(indexes) == 0 {
		return store.PickerResult{}, nil
	}

	sort.Sort(indexes)
	entries := b.buildPickerEntries(indexes)
	return runFzfInteractive(ctx, entries)
}

// buildPickerEntries converts a sorted IndexSlice into picker.Entry rows.
// Info carries the entry's user name and URL (never the password) so the
// picker list is searchable by account and the preview shows which login a
// row is; attachment rows get no Info.
func (b *Backend) buildPickerEntries(indexes store.IndexSlice) []picker.Entry {
	info := b.entryInfo()
	entries := make([]picker.Entry, 0, len(indexes))
	for i, idx := range indexes {
		kind := "TEXT"
		if idx.IsBinary() {
			kind = "BINARY"
		}
		entries = append(entries, picker.Entry{
			RowID:       i + 1,
			Description: idx.Description,
			Kind:        kind,
			Info:        info[idx.Description],
		})
	}
	return entries
}

// entryInfo maps each text entry description to its "user @ url" summary.
func (b *Backend) entryInfo() map[string]string {
	info := make(map[string]string)
	for _, ve := range walkEntries(b.root()) {
		if ve.isBinary {
			continue
		}
		user, url := getEntryField(ve.entry, "UserName"), getEntryField(ve.entry, "URL")
		switch {
		case user != "" && url != "":
			info[ve.description] = user + " @ " + url
		default:
			info[ve.description] = user + url
		}
	}
	return info
}

// runFzfInteractive calls picker.Run and maps the chosen key to a PickerAction.
// Without a row (cancelled, or the search matched nothing) the result is empty,
// except for PickerNew, which creates an entry and so needs none.
func runFzfInteractive(ctx context.Context, entries []picker.Entry) (store.PickerResult, error) {
	selection, err := picker.Run(ctx, entries)
	if err != nil {
		return store.PickerResult{}, err
	}
	action, ok := parsePickerAction(selection.Key)
	if !ok || (selection.Description == "" && action != store.PickerNew) {
		return store.PickerResult{}, nil
	}
	return store.PickerResult{
		Description: selection.Description,
		Action:      action,
	}, nil
}

// parsePickerAction maps an fzf key string to a PickerAction; the key table
// lives in the store package so both backends share it.
func parsePickerAction(keyLine string) (store.PickerAction, bool) {
	return store.ParsePickerAction(keyLine)
}
