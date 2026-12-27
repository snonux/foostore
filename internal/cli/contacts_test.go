package cli

import (
	"os"
	"strings"
	"testing"

	"git.buetow.org/foostore/internal/keepass"
)

func TestContacts(t *testing.T) {
	c, cfg := keepassCLI(t)
	ctx := t.Context()
	command := func(input string, success bool, args ...string) string {
		t.Helper()
		code, out, msg := run(t, c, input, append([]string{"contacts"}, args...)...)
		if (code == 0) != success {
			t.Fatalf("%v: %d %s %s", args, code, out, msg)
		}
		return out
	}
	command("Email: a@example.org\nPhone: +1 234\nNotes:\nextra\nName: literal", true, "new", "Ann [B]")
	command("Phone: 1", false, "new", "ann [b]")
	command("What: x", false, "edit", "Ann [B]")
	command("Name: Anne\nEmail:", true, "edit", "ann [b]")
	c.st = reopen(t, cfg)
	if !strings.Contains(command("", true, "search", "+1 2"), "Anne") || !strings.Contains(command("", true, "search", "LITERAL"), "Anne") {
		t.Fatal("missing contact")
	}
	if out := command("", true, "show", "Anne"); strings.Contains(out, "example.org") || !strings.Contains(out, "Name: literal") {
		t.Fatal(out)
	}
	b := c.st.(*keepass.Backend)
	path := "Address Book/Anne"
	if _, err := b.ReadRaw(ctx, path, "Notes"); err == nil {
		t.Fatal("visible as password")
	}
	if err := b.WriteField(ctx, path, "Password", "x", true); err == nil {
		t.Fatal("overwritten by write")
	}
	if err := b.Add(ctx, path, "x"); err == nil {
		t.Fatal("overwritten by add")
	}
	if err := b.Create(ctx, "Address Book/Other", keepass.Fields{Password: "x"}); err != nil {
		t.Fatal(err)
	}
	command("Phone: x", false, "new", "Other")
	command("", false, "rm", "Anne")
	command("", false, "rm", "--yes", "Ann")
	c.isTTY = func() bool { return true }
	cfg.EditCmd = writeEditorScript(t, `sed 's/^Phone: .*/Phone: 999/' "$1" > "$1.tmp" && mv "$1.tmp" "$1"`)
	fakeFzf(t, `printf 'alt-e\n1\tAnne\n'`)
	command("", true)
	if !strings.Contains(command("", true, "show", "Anne"), "999") {
		t.Fatal("picker edit failed")
	}
	c.isTTY = nil
	command("", true, "rm", "--yes", "Anne")
	c.st = reopen(t, cfg)
	if command("", true, "list") != "" {
		t.Fatal("delete failed")
	}
	if files, err := os.ReadDir(cfg.ExportDir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestContactMerge(t *testing.T) {
	c, cfg := keepassCLI(t)
	cfg.EditCmd = writeEditorScript(t, `grep -q '# Phone: 111' "$1" && grep -q '# Phone: 222' "$1" || exit 1
 sed 's/^Phone: .*/Phone: 333/' "$1" > "$1.tmp" && mv "$1.tmp" "$1"`)
	stdinFile(t, "m\n")
	merged, ok, err := c.contactResolver(t.Context())(keepass.Contact{Name: "A", Phone: "111"}, keepass.Contact{Name: "A", Phone: "222"})
	if err != nil || !ok || merged.Phone != "333" || merged.Name != "A" {
		t.Fatal(merged, ok, err)
	}
	if files, err := os.ReadDir(cfg.ExportDir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}
