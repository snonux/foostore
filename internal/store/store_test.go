// store_test.go provides integration-level tests for the read-only Store.
// All tests use temporary directories and a real crypto.Cipher. Because the
// store can no longer write geheim data, fixtures are written with
// internal/store/storetest (the old on-disk layout) and then read back through
// the Store, exercising the real decrypt path end-to-end.
package store

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.buetow.org/foostore/internal/config"
	"git.buetow.org/foostore/internal/crypto"
	"git.buetow.org/foostore/internal/store/storetest"
)

// --- test helpers ------------------------------------------------------------

// testSetup creates temporary dataDir/exportDir/keyFile, builds a Cipher and a
// read-only Store, and returns them ready for use. The temp dirs are cleaned
// up automatically by the testing framework.
func testSetup(t *testing.T) (context.Context, *Store, *config.Config, *crypto.Cipher) {
	t.Helper()
	ctx := context.Background()

	dataDir := t.TempDir()
	exportDir := t.TempDir()

	keyFile := filepath.Join(t.TempDir(), "keyfile")
	if err := os.WriteFile(keyFile, []byte("testkey1234567890"), 0o600); err != nil {
		t.Fatalf("writing key file: %v", err)
	}

	c, err := crypto.NewCipher(keyFile, 32, "testpin", "Hello world")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}

	cfg := &config.Config{
		DataDir:   dataDir,
		ExportDir: exportDir,
		KeyFile:   keyFile,
		KeyLength: 32,
		AddToIV:   "Hello world",
	}

	store, err := New(cfg, c)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return ctx, store, cfg, c
}

// seedAdd writes a geheim fixture entry (what the removed Store.Add used to
// produce) into s's data directory, encrypted with s's own cipher.
func seedAdd(t *testing.T, s *Store, description, data string) error {
	t.Helper()
	enc, ok := s.cipher.(storetest.Encrypter)
	if !ok {
		t.Fatalf("test store cipher %T cannot encrypt fixtures", s.cipher)
	}
	return storetest.WriteEntry(s.cfg.DataDir, enc, description, []byte(data))
}

// seedImport writes the content of srcPath as a geheim fixture entry under
// destPath (what the removed Store.Import used to produce).
func seedImport(t *testing.T, s *Store, srcPath, destPath string) error {
	t.Helper()
	content, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	return seedAdd(t, s, destPath, string(content))
}

// --- TestHashPath ------------------------------------------------------------

// TestHashPath verifies that HashPath produces SHA-256 hex digests for each
// path component, joined by "/". Expected values were computed independently:
//
//	echo -n "foo" | sha256sum
//	echo -n "bar" | sha256sum
func TestHashPath(t *testing.T) {
	_, store, _, _ := testSetup(t)

	fooHash := "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
	barHash := "fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9"

	cases := []struct {
		input string
		want  string
	}{
		{"foo", fooHash},
		{"foo/bar", fooHash + "/" + barHash},
		// Double slash must be normalised before hashing.
		{"foo//bar", fooHash + "/" + barHash},
	}

	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			got := store.HashPath(tc.input)
			if got != tc.want {
				t.Errorf("HashPath(%q)\n  got  %s\n  want %s", tc.input, got, tc.want)
			}
		})
	}
}

// --- TestWalkAndLoadFixture -------------------------------------------------

// TestWalkAndLoadFixture seeds a geheim entry, then walks indexes to verify the
// description and content decrypt correctly through the read-only Store.
func TestWalkAndLoadFixture(t *testing.T) {
	ctx, store, cfg, c := testSetup(t)

	description := "my/secret/note"
	content := "super secret content\nline two\n"

	if err := seedAdd(t, store, description, content); err != nil {
		t.Fatalf("seeding fixture: %v", err)
	}

	var found []*Index
	if err := store.WalkIndexes(ctx, "", func(idx *Index) error {
		found = append(found, idx)
		return nil
	}); err != nil {
		t.Fatalf("WalkIndexes: %v", err)
	}

	if len(found) != 1 {
		t.Fatalf("expected 1 index entry; got %d", len(found))
	}

	idx := found[0]
	if idx.Description != description {
		t.Errorf("Description = %q; want %q", idx.Description, description)
	}

	dataPath := filepath.Join(cfg.DataDir, idx.DataFile)
	d, err := loadData(ctx, dataPath, c)
	if err != nil {
		t.Fatalf("loadData: %v", err)
	}
	if string(d.Content) != content {
		t.Errorf("Content = %q; want %q", d.Content, content)
	}
}

// --- TestSearchFilter --------------------------------------------------------

// TestSearchFilter seeds multiple entries and confirms that WalkIndexes filters
// correctly by regex search term.
func TestSearchFilter(t *testing.T) {
	ctx, store, _, _ := testSetup(t)

	entries := map[string]string{
		"alpha/secret":   "data alpha",
		"beta/secret":    "data beta",
		"gamma/password": "data gamma",
	}
	for desc, data := range entries {
		if err := seedAdd(t, store, desc, data); err != nil {
			t.Fatalf("seeding fixture %q: %v", desc, err)
		}
	}

	var found []string
	if err := store.WalkIndexes(ctx, "secret", func(idx *Index) error {
		found = append(found, idx.Description)
		return nil
	}); err != nil {
		t.Fatalf("WalkIndexes: %v", err)
	}

	if len(found) != 2 {
		t.Errorf("expected 2 matches for 'secret'; got %d: %v", len(found), found)
	}
	for _, desc := range found {
		if desc != "alpha/secret" && desc != "beta/secret" {
			t.Errorf("unexpected match: %q", desc)
		}
	}
}

// --- TestExport --------------------------------------------------------------

// TestExport seeds an entry from a file and exports it to the export directory, verifying
// the exported file has the correct content.
func TestExport(t *testing.T) {
	ctx, store, cfg, c := testSetup(t)

	wantContent := "exported content\n"
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "note.txt")
	if err := os.WriteFile(srcPath, []byte(wantContent), 0o600); err != nil {
		t.Fatalf("writing source: %v", err)
	}

	destPath := "docs/note.txt"
	if err := seedImport(t, store, srcPath, destPath); err != nil {
		t.Fatalf("seeding fixture: %v", err)
	}

	var idx *Index
	if err := store.WalkIndexes(ctx, "", func(i *Index) error { idx = i; return nil }); err != nil {
		t.Fatalf("WalkIndexes: %v", err)
	}
	if idx == nil {
		t.Fatal("no index found after seeding")
	}

	dataPath := filepath.Join(cfg.DataDir, idx.DataFile)
	d, err := loadData(ctx, dataPath, c)
	if err != nil {
		t.Fatalf("loadData: %v", err)
	}

	if err := d.Export(ctx, cfg.ExportDir, filepath.Base(idx.Description)); err != nil {
		t.Fatalf("Export: %v", err)
	}

	exportedPath := filepath.Join(cfg.ExportDir, filepath.Base(idx.Description))
	gotBytes, err := os.ReadFile(exportedPath)
	if err != nil {
		t.Fatalf("reading exported file: %v", err)
	}
	if string(gotBytes) != wantContent {
		t.Errorf("exported content = %q; want %q", gotBytes, wantContent)
	}
}

// --- TestWalkIndexesInvalidRegex ---------------------------------------------

// TestWalkIndexesInvalidRegex confirms that WalkIndexes returns an error when
// the search term is not a valid regular expression.
func TestWalkIndexesInvalidRegex(t *testing.T) {
	ctx, store, _, _ := testSetup(t)

	err := store.WalkIndexes(ctx, "[invalid", func(*Index) error { return nil })
	if err == nil {
		t.Error("WalkIndexes with invalid regex: expected error, got nil")
	}
}

// --- TestHashPathEdgeCases ---------------------------------------------------

// TestHashPathEdgeCases exercises edge inputs: empty string and a lone slash.
func TestHashPathEdgeCases(t *testing.T) {
	_, store, _, _ := testSetup(t)

	// Empty string — HashPath("") should return sha256("") without panicking.
	got := store.HashPath("")
	if len(got) != 64 {
		t.Errorf("HashPath(\"\") length = %d; want 64", len(got))
	}

	// Leading slash produces an empty first component after split on "/".
	// Verify it does not panic and returns a non-empty result.
	got2 := store.HashPath("/only")
	if got2 == "" {
		t.Error("HashPath(\"/only\") returned empty string")
	}
}

// --- TestSearch --------------------------------------------------------------

// TestSearch seeds two entries, then calls Search with ActionNone and verifies
// both descriptions are returned sorted without store-layer stdout side effects.
func TestSearch(t *testing.T) {
	ctx, store, _, _ := testSetup(t)

	for _, desc := range []string{"zebra/entry", "apple/entry"} {
		if err := seedAdd(t, store, desc, "data"); err != nil {
			t.Fatalf("seeding fixture %q: %v", desc, err)
		}
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("creating pipe: %v", err)
	}
	oldStdout := os.Stdout
	os.Stdout = w

	results, err := store.Search(ctx, "", ActionNone, nil, nil)

	w.Close()
	os.Stdout = oldStdout
	var out strings.Builder
	io.Copy(&out, r)

	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results; got %d", len(results))
	}
	// Search returns results sorted by Description.
	if results[0].Description != "apple/entry" || results[1].Description != "zebra/entry" {
		t.Errorf("unexpected sort order: %v, %v", results[0].Description, results[1].Description)
	}
	if out.String() != "" {
		t.Errorf("Search(ActionNone) wrote unexpected stdout: %q", out.String())
	}
}

// --- TestSearchActionCat -----------------------------------------------------

// TestSearchActionCat verifies that Search with ActionCat prints decrypted
// content to stdout (we capture os.Stdout via a temp file redirect).
func TestSearchActionCat(t *testing.T) {
	ctx, store, _, _ := testSetup(t)

	if err := seedAdd(t, store, "my/note.txt", "hello cat content\n"); err != nil {
		t.Fatalf("seeding fixture: %v", err)
	}

	// Redirect stdout to capture output.
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("creating pipe: %v", err)
	}
	os.Stdout = w

	results, err := store.Search(ctx, "note.txt", ActionCat, nil, nil)

	w.Close()
	os.Stdout = oldStdout
	var buf strings.Builder
	io.Copy(&buf, r)

	if err != nil {
		t.Fatalf("Search ActionCat: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result; got %d", len(results))
	}
	// The cat output should contain the decrypted content (tab-prefixed).
	if !strings.Contains(buf.String(), "hello cat content") {
		t.Errorf("stdout does not contain expected content: %q", buf.String())
	}
}

// --- TestSearchActionCatBinarySkip -------------------------------------------

// TestSearchActionCatBinarySkip confirms that ActionCat prints a skip message
// rather than binary content when the description implies a binary file.
func TestSearchActionCatBinarySkip(t *testing.T) {
	ctx, store, _, _ := testSetup(t)

	// A .jpg description is detected as binary by IsBinary().
	if err := seedAdd(t, store, "photo.jpg", "\x89PNG\r\n\x1a\n"); err != nil {
		t.Fatalf("seeding fixture: %v", err)
	}

	// Capture stdout to verify the skip message is printed.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("creating pipe: %v", err)
	}
	oldStdout := os.Stdout
	os.Stdout = w

	results, searchErr := store.Search(ctx, "photo.jpg", ActionCat, nil, nil)

	w.Close()
	os.Stdout = oldStdout
	var buf strings.Builder
	io.Copy(&buf, r)

	if searchErr != nil {
		t.Fatalf("Search ActionCat (binary): %v", searchErr)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result; got %d", len(results))
	}
	// The "binary" warning must be present; the raw bytes must NOT be printed.
	if !strings.Contains(buf.String(), "Not displaying") {
		t.Errorf("expected binary-skip message; stdout = %q", buf.String())
	}
}

// --- TestShredAllExported ----------------------------------------------------

// TestShredAllExported writes two files to the export dir, calls ShredAllExported,
// and verifies both files have been removed.
func TestShredAllExported(t *testing.T) {
	ctx, store, cfg, _ := testSetup(t)

	// Write two plaintext files to the export directory.
	for _, name := range []string{"secret1.txt", "secret2.txt"} {
		p := filepath.Join(cfg.ExportDir, name)
		if err := os.WriteFile(p, []byte("sensitive"), 0o600); err != nil {
			t.Fatalf("writing export file: %v", err)
		}
	}

	if err := store.ShredAllExported(ctx); err != nil {
		t.Fatalf("ShredAllExported: %v", err)
	}

	// Both files should be gone.
	for _, name := range []string{"secret1.txt", "secret2.txt"} {
		p := filepath.Join(cfg.ExportDir, name)
		if _, err := os.Stat(p); err == nil {
			t.Errorf("file %q still exists after ShredAllExported", name)
		}
	}
}

// --- TestSearchActionExport --------------------------------------------------

// TestSearchActionExport verifies that Search with ActionExport writes the
// decrypted content to cfg.ExportDir using the basename of the description.
func TestSearchActionExport(t *testing.T) {
	ctx, store, cfg, _ := testSetup(t)

	wantContent := "exported via search\n"
	if err := seedAdd(t, store, "docs/report.txt", wantContent); err != nil {
		t.Fatalf("seeding fixture: %v", err)
	}

	results, err := store.Search(ctx, "report.txt", ActionExport, nil, nil)
	if err != nil {
		t.Fatalf("Search ActionExport: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result; got %d", len(results))
	}

	// ActionExport uses the basename of the description as the export filename.
	exportedPath := filepath.Join(cfg.ExportDir, "report.txt")
	got, err := os.ReadFile(exportedPath)
	if err != nil {
		t.Fatalf("reading exported file: %v", err)
	}
	if string(got) != wantContent {
		t.Errorf("exported content = %q; want %q", got, wantContent)
	}
}

// --- TestSearchActionPathExport ----------------------------------------------

// TestSearchActionPathExport verifies that ActionPathExport preserves the full
// description path (not just the basename) when writing to the export dir.
func TestSearchActionPathExport(t *testing.T) {
	ctx, store, cfg, _ := testSetup(t)

	wantContent := "path export content\n"
	if err := seedAdd(t, store, "docs/subdir/report.txt", wantContent); err != nil {
		t.Fatalf("seeding fixture: %v", err)
	}

	results, err := store.Search(ctx, "report.txt", ActionPathExport, nil, nil)
	if err != nil {
		t.Fatalf("Search ActionPathExport: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result; got %d", len(results))
	}

	// ActionPathExport uses the full description as the export path.
	exportedPath := filepath.Join(cfg.ExportDir, "docs/subdir/report.txt")
	got, err := os.ReadFile(exportedPath)
	if err != nil {
		t.Fatalf("reading exported file at full path: %v", err)
	}
	if string(got) != wantContent {
		t.Errorf("exported content = %q; want %q", got, wantContent)
	}
}

// --- TestSearchActionWithCallback --------------------------------------------

// TestSearchActionWithCallback verifies that Search passes the correct Index and
// Data to the actionFn for actions that delegate to the caller (ActionPaste etc.).
func TestSearchActionWithCallback(t *testing.T) {
	ctx, store, _, _ := testSetup(t)

	wantContent := "callback content\n"
	if err := seedAdd(t, store, "cb/entry.txt", wantContent); err != nil {
		t.Fatalf("seeding fixture: %v", err)
	}

	var gotDesc string
	var gotContent string
	actionFn := func(_ context.Context, idx *Index, d *Data) error {
		gotDesc = idx.Description
		gotContent = string(d.Content)
		return nil
	}

	// ActionPaste falls through to the default/actionFn branch of applyAction.
	results, err := store.Search(ctx, "cb/entry.txt", ActionPaste, actionFn, nil)
	if err != nil {
		t.Fatalf("Search with callback: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result; got %d", len(results))
	}
	if gotDesc != "cb/entry.txt" {
		t.Errorf("callback got description %q; want %q", gotDesc, "cb/entry.txt")
	}
	if gotContent != wantContent {
		t.Errorf("callback got content %q; want %q", gotContent, wantContent)
	}
}

// --- TestSearchActionNilCallback ---------------------------------------------

// TestSearchActionNilCallback confirms that passing a nil actionFn for a
// callback-delegated action (ActionPaste) is handled gracefully without panic.
func TestSearchActionNilCallback(t *testing.T) {
	ctx, store, _, _ := testSetup(t)

	if err := seedAdd(t, store, "nil/cb.txt", "data"); err != nil {
		t.Fatalf("seeding fixture: %v", err)
	}

	// nil actionFn: applyAction must return nil without calling anything.
	_, err := store.Search(ctx, "nil/cb.txt", ActionPaste, nil, nil)
	if err != nil {
		t.Fatalf("Search with nil callback: %v", err)
	}
}

// --- TestFzfEmpty ------------------------------------------------------------

// TestFzfEmpty calls Fzf on an empty store and confirms it returns ("", nil)
// without attempting to launch fzf.
func TestFzfEmpty(t *testing.T) {
	ctx, store, _, _ := testSetup(t)
	// No entries added — Fzf must return immediately.
	result, err := store.Fzf(ctx)
	if err != nil {
		t.Fatalf("Fzf on empty store: %v", err)
	}
	if result != "" {
		t.Errorf("Fzf on empty store = %q; want empty string", result)
	}
}

// TestParsePickerAction verifies fzf key line parsing for supported picker
// actions and unknown values.
func TestParsePickerAction(t *testing.T) {
	cases := []struct {
		name    string
		keyLine string
		want    PickerAction
		ok      bool
	}{
		{name: "enter", keyLine: "enter", want: PickerSelect, ok: true},
		{name: "blank means enter", keyLine: "", want: PickerSelect, ok: true},
		{name: "cat", keyLine: "ctrl-t", want: PickerCat, ok: true},
		{name: "paste", keyLine: "ctrl-y", want: PickerPaste, ok: true},
		{name: "open", keyLine: "ctrl-o", want: PickerOpen, ok: true},
		{name: "edit", keyLine: "ctrl-e", want: PickerEdit, ok: true},
		{name: "unknown", keyLine: "ctrl-x", want: "", ok: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parsePickerAction(tc.keyLine)
			if ok != tc.ok {
				t.Fatalf("parsePickerAction(%q) ok = %v; want %v", tc.keyLine, ok, tc.ok)
			}
			if got != tc.want {
				t.Fatalf("parsePickerAction(%q) = %q; want %q", tc.keyLine, got, tc.want)
			}
		})
	}
}

// TestParsePickerResult checks output decoding from fzf --expect mode.
func TestParsePickerResult(t *testing.T) {
	idMap := map[string]string{
		"1": "alpha/secret.txt",
		"2": "photo.jpg",
	}

	cases := []struct {
		name   string
		output string
		want   PickerResult
	}{
		{
			name:   "ctrl-y paste",
			output: "ctrl-y\n1\talpha/secret.txt\tTEXT\tabcdef1234\n",
			want:   PickerResult{Description: "alpha/secret.txt", Action: PickerPaste},
		},
		{
			name:   "enter select",
			output: "enter\n2\tphoto.jpg\tBINARY\tff00ff00ff\n",
			want:   PickerResult{Description: "photo.jpg", Action: PickerSelect},
		},
		{
			name:   "cancel or empty output",
			output: "",
			want:   PickerResult{},
		},
		{
			name:   "unknown key ignored",
			output: "ctrl-x\n1\talpha/secret.txt\tTEXT\tabcdef1234\n",
			want:   PickerResult{},
		},
		{
			name:   "unknown id ignored",
			output: "enter\n999\tmissing\tTEXT\tabcdef1234\n",
			want:   PickerResult{},
		},
		// Nothing matched the search: fzf prints the key and no row.
		{
			name:   "alt-n needs no row",
			output: "alt-n\n",
			want:   PickerResult{Action: PickerNew},
		},
		{
			name:   "enter without a row",
			output: "enter\n",
			want:   PickerResult{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parsePickerResult(tc.output, idMap)
			if got != tc.want {
				t.Fatalf("parsePickerResult() = %+v; want %+v", got, tc.want)
			}
		})
	}
}

// TestPickerColorTheme verifies supported theme presets and fallback behavior.
func TestPickerColorTheme(t *testing.T) {
	if got := pickerColorTheme("bold"); got == "" {
		t.Fatal("pickerColorTheme(bold) returned empty string")
	}
	if got := pickerColorTheme("clean"); got == "" {
		t.Fatal("pickerColorTheme(clean) returned empty string")
	}
	if got := pickerColorTheme("mono"); got == "" {
		t.Fatal("pickerColorTheme(mono) returned empty string")
	}
	// Unknown themes must fall back to bold.
	if pickerColorTheme("unknown") != pickerColorTheme("bold") {
		t.Fatal("unknown theme did not fall back to bold")
	}
}

// TestBuildFzfArgs_envOverrides verifies default args and extra user opts.
func TestBuildFzfArgs_envOverrides(t *testing.T) {
	t.Setenv("FOOSTORE_TUI_THEME", "clean")
	t.Setenv("FOOSTORE_FZF_OPTS", "--cycle --no-mouse")

	args := buildFzfArgs(12)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--expect=enter,ctrl-t,ctrl-y,ctrl-o,ctrl-e") {
		t.Fatalf("expected --expect in args, got: %v", args)
	}
	if !strings.Contains(joined, "--cycle") || !strings.Contains(joined, "--no-mouse") {
		t.Fatalf("expected FOOSTORE_FZF_OPTS to be appended, got: %v", args)
	}
	if !strings.Contains(joined, "--color=") {
		t.Fatalf("expected color option, got: %v", args)
	}
}
