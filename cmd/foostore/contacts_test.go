//go:build unix

package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Run a separate process for each step. This exercises the real argument
// routing, piped edits and KDBX persistence without relying on shell state.
func TestContactsEndToEnd(t *testing.T) {
	bin, db, home := buildBinary(t), writeFixtureDB(t), t.TempDir()
	invoke := func(input string, success bool, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, append([]string{"--kdbx-path", db}, args...)...)
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "PIN=testpass"}
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if (err == nil) != success || ctx.Err() != nil {
			t.Fatalf("%q: %v: %s", args, err, out)
		}
		return string(out)
	}
	const name = "Ada [B]."
	invoke("Phone: 111\nPhone: 222\nNotes:\nСофия\nName: literal", true, "contacts", "new", name)
	invoke("Phone: 333", false, "contacts", "new", strings.ToLower(name))
	for _, term := range []string{"[B].", "222", "СОФИЯ", "Name: literal"} {
		if out := invoke("", true, "contacts", "search", term); !strings.Contains(out, name) {
			t.Fatalf("search %q: %q", term, out)
		}
	}
	if out := invoke("", true, "ls"); !strings.Contains(out, "Machine/token") || strings.Contains(out, name) {
		t.Fatalf("password listing: %q", out)
	}
	invoke("Name: Ada Bell\nEmail: a@example.org", true, "contacts", "edit", name)
	invoke("", false, "contacts", "show", name)
	if out := invoke("", true, "contacts", "show", "Ada Bell"); !strings.Contains(out, "Phone: 111\nPhone: 222") || !strings.Contains(out, "Email: a@example.org") {
		t.Fatalf("edited contact: %q", out)
	}
	invoke("", false, "contacts", "rm", "Ada Bell")
	invoke("", false, "contacts", "rm", "--yes", "Ada")
	invoke("", true, "contacts", "rm", "--yes", "Ada Bell")
	if out := invoke("", true, "contacts", "list"); strings.TrimSpace(out) != "" {
		t.Fatalf("after deletion: %q", out)
	}
}
