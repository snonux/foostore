package keepass

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/snonux/foostore/internal/store"
)

// descriptions returns every description in b, for existence assertions.
func descriptions(t *testing.T, b *Backend) []string {
	t.Helper()
	var out []string
	if err := b.WalkIndexes(context.Background(), "", func(idx *store.Index) error {
		out = append(out, idx.Description)
		return nil
	}); err != nil {
		t.Fatalf("WalkIndexes: %v", err)
	}
	return out
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// TestAddKeepsFreeText guards against Add dropping input that is not in the
// "Password: ..." header format (a bare typed secret used to be lost).
func TestAddKeepsFreeText(t *testing.T) {
	tests := []struct {
		name, data, wantPass, wantNotes string
	}{
		{"bare line is the password", "hunter2\n", "hunter2", ""},
		{"bare line without newline", "hunter2", "hunter2", ""},
		{"several lines become notes", "line one\nline two\n", "", "line one\nline two"},
		{"header format is parsed", "Password: pw\nUser: bob\n", "pw", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := createTestDB(t)
			b := newTestBackend(t, dbPath)
			ctx := context.Background()
			if err := b.Add(ctx, "Work/Free", tc.data); err != nil {
				t.Fatalf("Add: %v", err)
			}
			b2 := newTestBackend(t, dbPath)
			pass, _ := b2.Field(ctx, "Work/Free", "password")
			notes, _ := b2.Field(ctx, "Work/Free", "notes")
			if pass != tc.wantPass || notes != tc.wantNotes {
				t.Errorf("got password=%q notes=%q; want %q / %q", pass, notes, tc.wantPass, tc.wantNotes)
			}
		})
	}
}

// TestImportFileRoundTrip guards against Import storing an empty entry for
// files that are not in the header text format: the bytes must come back
// identical through the attachment row.
func TestImportFileRoundTrip(t *testing.T) {
	payloads := map[string][]byte{
		"scan.pdf":   {0x25, 0x50, 0x44, 0x46, 0x00, 0xff, 0xfe, '\n', 0x01},
		"readme.txt": []byte("just some prose\nwithout any headers\n"),
	}
	for name, content := range payloads {
		t.Run(name, func(t *testing.T) {
			dbPath := createTestDB(t)
			b := newTestBackend(t, dbPath)
			ctx := context.Background()
			src := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(src, content, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := b.Import(ctx, src, "docs/"+name, false); err != nil {
				t.Fatalf("Import: %v", err)
			}
			b2 := newTestBackend(t, dbPath)
			d, err := b2.LoadData(ctx, &store.Index{Description: "docs/" + name + "/" + name})
			if err != nil {
				t.Fatalf("LoadData attachment: %v", err)
			}
			if !bytes.Equal(d.Content, content) {
				t.Errorf("content = %q; want %q", d.Content, content)
			}
		})
	}
}

// TestRemoveParentWithAttachments guards the stale-index loop: removing an
// entry and its attachment rows in one Remove must neither fail nor leave a
// bogus group named after the entry.
func TestRemoveParentWithAttachments(t *testing.T) {
	dbPath := createTestDB(t)
	b := newTestBackend(t, dbPath)
	ctx := context.Background()

	if err := b.Remove(ctx, "^Work/Report", strings.NewReader("y\ny\ny\n")); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	b2 := newTestBackend(t, dbPath)
	if got := descriptions(t, b2); contains(got, "Work/Report") || contains(got, "Work/Report/report.pdf") {
		t.Errorf("entry still present: %v", got)
	}
	if contains(b2.Groups(ctx), "Work/Report") {
		t.Error("Remove left an empty group Work/Report behind")
	}
}

// TestLookupsDoNotCreateGroups guards against read/remove lookups creating
// groups for paths that do not exist.
func TestLookupsDoNotCreateGroups(t *testing.T) {
	b := newTestBackend(t, createTestDB(t))
	ctx := context.Background()
	if _, err := b.ListAttachments(ctx, "Nope/Missing"); err == nil {
		t.Error("ListAttachments on a missing entry should fail")
	}
	if err := b.removeEntry("Nope2/Missing"); err == nil {
		t.Error("removeEntry on a missing entry should fail")
	}
	for _, g := range b.Groups(ctx) {
		if strings.HasPrefix(g, "Nope") {
			t.Errorf("lookup created group %q", g)
		}
	}
}

// TestUnnamedAttachmentIsRemovable covers the display-name mapping: an
// attachment stored with an empty name is listed as "attachment" and must be
// removable under that name.
func TestUnnamedAttachmentIsRemovable(t *testing.T) {
	b := newTestBackend(t, createTestDB(t))
	ctx := context.Background()
	_, entry, ok := findEntry(b.root(), "Work/Email")
	if !ok {
		t.Fatal("Work/Email missing")
	}
	bin := b.db.AddBinary([]byte("x"))
	entry.Binaries = append(entry.Binaries, bin.CreateReference(""))

	if err := b.removeEntry("Work/Email/" + unnamedAttachment); err != nil {
		t.Fatalf("removing unnamed attachment: %v", err)
	}
	if names, _ := b.ListAttachments(ctx, "Work/Email"); len(names) != 0 {
		t.Errorf("attachments left: %v", names)
	}
}

// TestWritesProtectAndStamp verifies new entries carry a protected password
// that survives a reopen, and a fresh modification time.
func TestWritesProtectAndStamp(t *testing.T) {
	dbPath := createTestDB(t)
	b := newTestBackend(t, dbPath)
	ctx := context.Background()
	before := time.Now().Add(-time.Minute)
	if err := b.Create(ctx, "Web/Site", Fields{Password: "s3cr3t", User: "me"}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := b.Create(ctx, "Web/Site", Fields{Password: "other"}); err == nil {
		t.Error("Create over an existing entry should fail")
	}

	b2 := newTestBackend(t, dbPath)
	_, entry, ok := findEntry(b2.root(), "Web/Site")
	if !ok {
		t.Fatal("Web/Site missing after reopen")
	}
	if got := getEntryField(entry, "Password"); got != "s3cr3t" {
		t.Errorf("password after reopen = %q", got)
	}
	if v := entry.Get("Password"); v == nil || !v.Value.Protected.Bool {
		t.Error("password is not flagged Protected")
	}
	if mt := entry.Times.LastModificationTime; mt == nil || mt.Time.Before(before) {
		t.Errorf("modification time not stamped: %v", mt)
	}
}

// TestSaveRefusesWhenFileChanged guards against clobbering a database that
// was replaced on disk (e.g. by `sync`) with stale in-memory state.
func TestSaveRefusesWhenFileChanged(t *testing.T) {
	dbPath := createTestDB(t)
	stale := newTestBackend(t, dbPath)
	other := newTestBackend(t, dbPath)
	ctx := context.Background()

	if err := other.Add(ctx, "Work/FromElsewhere", "Password: remote\n"); err != nil {
		t.Fatalf("other.Add: %v", err)
	}
	// Make sure the stamp differs even on coarse-mtime filesystems.
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(dbPath, future, future); err != nil {
		t.Fatal(err)
	}

	if !stale.ChangedOnDisk() {
		t.Fatal("ChangedOnDisk = false after external write")
	}
	if err := stale.Add(ctx, "Work/Local", "Password: local\n"); !errors.Is(err, ErrChangedOnDisk) {
		t.Fatalf("Add on stale backend = %v; want ErrChangedOnDisk", err)
	}
	if err := stale.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := descriptions(t, stale); !contains(got, "Work/FromElsewhere") || contains(got, "Work/Local") {
		t.Errorf("after Reload: %v", got)
	}
	if err := stale.Add(ctx, "Work/Local", "Password: local\n"); err != nil {
		t.Fatalf("Add after Reload: %v", err)
	}
}

// TestRename moves an entry with its attachment and refuses to overwrite.
func TestRename(t *testing.T) {
	dbPath := createTestDB(t)
	b := newTestBackend(t, dbPath)
	ctx := context.Background()

	if err := b.Rename(ctx, "Work/Report", "Work/Email"); err == nil {
		t.Error("Rename onto an existing entry should fail")
	}
	if err := b.Rename(ctx, "Work/Report", "Archive/2024/Report2"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	b2 := newTestBackend(t, dbPath)
	got := descriptions(t, b2)
	if contains(got, "Work/Report") || !contains(got, "Archive/2024/Report2/report.pdf") {
		t.Errorf("after Rename: %v", got)
	}
	d, err := b2.LoadData(ctx, &store.Index{Description: "Archive/2024/Report2/report.pdf"})
	if err != nil || string(d.Content) != "PDF content here" {
		t.Errorf("attachment after Rename = %q, %v", d, err)
	}
}

// TestOTP checks the RFC 6238 test vectors and the edit round trip of the
// OTP line.
func TestOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA1, secret "12345678901234567890", 8 digits.
	const uri = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"
	vectors := map[int64]string{59: "94287082", 1111111109: "07081804", 2000000000: "69279037"}
	cfg, err := parseTOTP(uri)
	if err != nil {
		t.Fatalf("parseTOTP: %v", err)
	}
	for ts, want := range vectors {
		if got := totpCode(cfg, ts); got != want {
			t.Errorf("totpCode(%d) = %s; want %s", ts, got, want)
		}
	}

	dbPath := createTestDB(t)
	b := newTestBackend(t, dbPath)
	ctx := context.Background()
	if _, _, err := b.OTP(ctx, "Work/Email", time.Unix(59, 0)); err == nil {
		t.Error("OTP without a secret should fail")
	}
	d, _ := b.LoadData(ctx, &store.Index{Description: "Work/Email"})
	edited := strings.Replace(string(d.Content), "Notes:", "OTP: gezd gnbv gy3t qojq gezd gnbv gy3t qojq\nNotes:", 1)
	if err := d.WriteBack([]byte(edited)); err != nil {
		t.Fatalf("WriteBack: %v", err)
	}
	b2 := newTestBackend(t, dbPath)
	code, remaining, err := b2.OTP(ctx, "Work/Email", time.Unix(59, 0))
	if err != nil || code != "287082" || remaining != 1 {
		t.Errorf("OTP = %q, %d, %v; want 287082, 1, nil", code, remaining, err)
	}
	if pass, _ := b2.Field(ctx, "Work/Email", "password"); pass != "secret" {
		t.Errorf("password changed by OTP edit: %q", pass)
	}
}

// TestGroups lists nested group paths without the synthetic root.
func TestGroups(t *testing.T) {
	b := newTestBackend(t, createTestDB(t))
	got := b.Groups(context.Background())
	if len(got) != 2 || got[0] != "Personal" || got[1] != "Work" {
		t.Errorf("Groups = %v; want [Personal Work]", got)
	}
}

// TestTopLevelGroupNameIsNotPartOfDescriptions is the regression test for
// databases whose root group is not called "Root" (keepassxc-cli names it
// "Passwords"): what ls shows must be what every other command accepts.
func TestTopLevelGroupNameIsNotPartOfDescriptions(t *testing.T) {
	dbPath := createTestDB(t)
	b := newTestBackend(t, dbPath)
	ctx := context.Background()
	b.root().Name = "Passwords"
	nested := EnsureGroup(b.root(), []string{"Work", "Root"})
	nested.Name = "Root"
	if err := b.Add(ctx, "Work/Root/deep", "Password: deep\n"); err != nil {
		t.Fatalf("Add: %v", err)
	}

	b2 := newTestBackend(t, dbPath)
	got := descriptions(t, b2)
	for _, want := range []string{"Work/Email", "Work/Root/deep"} {
		if !contains(got, want) {
			t.Errorf("descriptions %v lack %q", got, want)
		}
	}
	// Every listed text entry must resolve through the write-side lookup.
	for _, ve := range walkEntries(b2.root()) {
		if _, _, ok := findEntry(b2.root(), ve.description); !ve.isBinary && !ok {
			t.Errorf("listed entry %q cannot be resolved", ve.description)
		}
	}
	if pass, err := b2.Field(ctx, "Work/Root/deep", "password"); err != nil || pass != "deep" {
		t.Errorf("Field = %q, %v", pass, err)
	}
}
