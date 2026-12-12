package keepass

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// TestWriteField pins the exact field write behind "foostore write": it sets
// only the named field, keeps every other field, resolves the reference with
// the same exact rules as ReadRaw, and creates entries only when asked.
func TestWriteField(t *testing.T) {
	cases := []struct {
		name, ref, field, value string
		create                  bool
		wantErr                 error
		wantKey, wantStored     string
	}{
		{"password", "Work/Email", "Password", "rotated", false, nil, "Password", "rotated"},
		{"username", "Work/Email", "UserName", "bob", false, nil, "UserName", "bob"},
		{"url", "Work/Email", "URL", "https://new.example.com", false, nil, "URL", "https://new.example.com"},
		{"multiline notes", "Work/Email", "Notes", "line 1\nline 2\n", false, nil, "Notes", "line 1\nline 2\n"},
		{"otp", "Work/Email", "OTP", "otpauth://totp/x?secret=GEZDGNBV", false, nil, otpField, "otpauth://totp/x?secret=GEZDGNBV"},
		{"missing without create", "Work/Nope", "Password", "x", false, ErrNotFound, "", ""},
		{"missing with create", "New/Group/Entry", "Password", "fresh", true, nil, "Password", "fresh"},
		{"unknown field", "Work/Email", "Title", "x", false, ErrInvalidSelection, "", ""},
		{"lowercase field is not a field name", "Work/Email", "password", "x", false, ErrInvalidSelection, "", ""},
		{"attachment reference", "Work/Report/report.pdf", "Password", "x", false, ErrFieldOnAttachment, "", ""},
		{"non-canonical spelling", "./Work/Email", "Password", "x", true, ErrInvalidSelection, "", ""},
		{"create under an entry is refused", "Work/Email/sub", "Password", "x", true, ErrInvalidSelection, "", ""},
		{"empty reference", "", "Password", "x", true, ErrInvalidSelection, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := createTestDB(t)
			b := newTestBackend(t, dbPath)
			err := b.WriteField(context.Background(), tc.ref, tc.field, tc.value, tc.create)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("WriteField error = %v; want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			got, err := newTestBackend(t, dbPath).ReadRaw(context.Background(), tc.ref, tc.wantKey)
			if err != nil || string(got) != tc.wantStored {
				t.Errorf("stored %s = %q, %v; want %q", tc.wantKey, got, err, tc.wantStored)
			}
		})
	}
}

// TestWriteFieldPreservesOtherFields guards against a write that rebuilds the
// entry from the fixed field set and so drops the others.
func TestWriteFieldPreservesOtherFields(t *testing.T) {
	dbPath := createTestDB(t)
	b := newTestBackend(t, dbPath)
	if err := b.WriteField(context.Background(), "Work/Email", "Password", "rotated", false); err != nil {
		t.Fatalf("WriteField: %v", err)
	}
	b2 := newTestBackend(t, dbPath)
	want := map[string]string{"Password": "rotated", "UserName": "alice", "URL": "https://mail.example.com", "Notes": "Work email account"}
	for key, v := range want {
		if got, err := b2.ReadRaw(context.Background(), "Work/Email", key); err != nil || string(got) != v {
			t.Errorf("%s = %q, %v; want %q", key, got, err, v)
		}
	}
}

// TestWriteFieldRefusesConcurrentChange: a kdbx rewritten after it was opened
// must not be overwritten.
func TestWriteFieldRefusesConcurrentChange(t *testing.T) {
	dbPath := createTestDB(t)
	b := newTestBackend(t, dbPath)
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(dbPath, later, later); err != nil {
		t.Fatal(err)
	}
	err := b.WriteField(context.Background(), "Work/Email", "Password", "rotated", false)
	if !errors.Is(err, ErrChangedOnDisk) {
		t.Fatalf("WriteField error = %v; want ErrChangedOnDisk", err)
	}
}
