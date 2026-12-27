// Package keepass — machine-facing exact field write.
//
// WriteField is the counterpart of ReadRaw for the "foostore write" command:
// one exact reference, one named field, the value stored byte for byte.
package keepass

import (
	"context"
	"errors"
	"fmt"

	gokeepasslib "github.com/tobischo/gokeepasslib/v3"
)

// writableFieldKeys maps the field names "foostore write" accepts onto the
// KeePass value keys. The names are exact (case-sensitive, like read's
// --field); everything else, Title included, is an invalid selection so a
// typo can never create a stray custom attribute.
var writableFieldKeys = map[string]string{
	"Password": "Password",
	"UserName": "UserName",
	"URL":      "URL",
	"Notes":    "Notes",
	"OTP":      otpField,
}

// WriteField sets one field of the text entry at reference to value and saves.
// Every other field, attachments and custom attributes stay as they are.
//
// The reference follows ReadRaw's exact identity rules (resolveExact): a
// respelling of a stored identity is ErrInvalidSelection, duplicates are
// ErrAmbiguous, an attachment reference is ErrFieldOnAttachment. A missing
// entry is ErrNotFound unless create is set; then it is created, but only for
// a canonical reference that does not point below an existing entry. An
// empty OTP removes the attribute, as everywhere else in foostore. A file
// changed on disk since it was opened fails with ErrChangedOnDisk.
func (b *Backend) WriteField(ctx context.Context, reference, field, value string, create bool) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("keepass write: %w", err)
	}
	key, ok := writableFieldKeys[field]
	if !ok {
		return fmt.Errorf("%w: field %q is not writable (use Password, UserName, URL, Notes or OTP)", ErrInvalidSelection, field)
	}
	if reference == "" {
		return fmt.Errorf("%w: empty entry reference", ErrInvalidSelection)
	}
	entry, err := b.writeTarget(reference, create)
	if err != nil {
		return err
	}
	if key == otpField && value == "" {
		removeEntryField(entry, otpField)
	} else {
		SetEntryField(entry, key, value)
	}
	ProtectSecrets(entry)
	touchEntry(entry)
	return b.save()
}

// writeTarget resolves reference to the entry WriteField changes, creating it
// when it is absent and create is set.
func (b *Backend) writeTarget(reference string, create bool) (*gokeepasslib.Entry, error) {
	ve, err := b.resolveExact(reference)
	switch {
	case err == nil && ve.isBinary:
		return nil, fmt.Errorf("%w: %w: attachment reference %q cannot select a field", ErrInvalidSelection, ErrFieldOnAttachment, reference)
	case err == nil:
		return ve.entry, nil
	case !errors.Is(err, ErrNotFound):
		return nil, err
	case !create:
		return nil, fmt.Errorf("%w (pass --create to create it)", err)
	}
	return b.createForWrite(reference)
}

// createForWrite adds an empty text entry at reference. The reference must
// already be in canonical form (what resolveExact and ls would show for the
// new entry), so the created identity is exactly the one the caller named,
// and it must not sit below an existing entry, where it would read as an
// attachment path.
func (b *Backend) createForWrite(reference string) (*gokeepasslib.Entry, error) {
	groupPath, title, err := SplitDescriptionPath(reference)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSelection, err)
	}
	if descriptionOf(groupPath, title, "") != reference {
		return nil, fmt.Errorf("%w: %q is not a canonical entry identity (expected %q)", ErrInvalidSelection, reference, descriptionOf(groupPath, title, ""))
	}
	if _, _, below := b.isAttachmentPath(reference); below {
		return nil, fmt.Errorf("%w: %q would sit below the existing entry; attachments are not created by write", ErrInvalidSelection, reference)
	}
	g := EnsureGroup(b.root(), groupPath)
	entry, _, err := UpsertEntryByTitle(g, title)
	if err != nil {
		return nil, err
	}
	applyFields(entry, title, Fields{})
	return entry, nil
}
