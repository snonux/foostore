package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"git.buetow.org/foostore/internal/keepass"
)

func TestContactSyncConflict(t *testing.T) {
	var mu sync.Mutex
	version := 1
	card := "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:abc\r\nFN:Test\r\nTEL;TYPE=HOME:111\r\nTEL;TYPE=WORK:222\r\nNOTE:Hello\\; world\r\nX-KEEP:yes\r\nEND:VCARD\r\n"
	var writes int
	stale := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if u, p, ok := r.BasicAuth(); !ok || u != "test" || p != "dummy" {
			http.Error(w, "auth", 401)
			return
		}
		switch r.Method {
		case "REPORT":
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(207)
			fmt.Fprintf(w, `<multistatus xmlns="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><response><href>/book/test.vcf</href><propstat><prop><getetag>"%d"</getetag><c:address-data><![CDATA[%s]]></c:address-data></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>`, version, card)
		case "PUT":
			if stale || r.Header.Get("If-Match") != fmt.Sprintf("\"%d\"", version) {
				http.Error(w, "stale", 412)
				return
			}
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			card = string(b)
			writes++
			version++
			w.Header().Set("ETag", fmt.Sprintf("\"%d\"", version))
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected method %s", r.Method)
			http.Error(w, "method", 405)
		}
	}))
	defer server.Close()
	c, cfg := keepassCLI(t)
	cfg.CardDAVURL = server.URL + "/book/"
	cfg.CardDAVEntry = "dav"
	if err := c.st.(*keepass.Backend).Create(t.Context(), "dav", keepass.Fields{User: "test", Password: "dummy"}); err != nil {
		t.Fatal(err)
	}
	cmd := func(input string, success bool, args ...string) string {
		t.Helper()
		c.st = reopen(t, cfg)
		code, out, msg := run(t, c, input, append([]string{"contacts"}, args...)...)
		if (code == 0) != success {
			t.Fatalf("%v: %d %s %s", args, code, out, msg)
		}
		return out
	}
	cmd("", true, "sync", "--dry-run")
	if cmd("", true, "list") != "" {
		t.Fatal("dry run wrote local data")
	}
	cmd("", true, "sync")
	if !strings.Contains(cmd("", true, "show", "Test"), "Phone: 111\nPhone: 222") {
		t.Fatal("lost phone")
	}
	cmd("Phone: 333\nPhone: 222", true, "edit", "Test")
	if !strings.Contains(cmd("", true, "show", "Test"), "Hello; world") {
		t.Fatal("escaped semicolon in notes")
	}
	mu.Lock()
	card = strings.Replace(card, "111", "444", 1)
	version++
	mu.Unlock()
	cmd("", false, "sync")
	c.isTTY = func() bool { return true }
	cmd("s\n", false, "sync")
	mu.Lock()
	if writes != 0 {
		t.Error("automatic conflict overwrite")
	}
	stale = true
	mu.Unlock()
	cmd("l\n", false, "sync")
	mu.Lock()
	stale = false
	mu.Unlock()
	cfg.EditCmd = writeEditorScript(t, `grep -q "# Phone: 444" "$1" || exit 1
 sed "s/^Phone: 333/Phone: 555/" "$1" > "$1.tmp" && mv "$1.tmp" "$1"`)
	cmd("m\n", true, "sync")
	if !strings.Contains(cmd("", true, "sync"), "0 differences") {
		t.Fatal("not idempotent")
	}
	mu.Lock()
	defer mu.Unlock()
	if writes != 1 || !strings.Contains(card, "TEL;TYPE=HOME:555") || !strings.Contains(card, "TEL;TYPE=WORK:222") || !strings.Contains(card, "X-KEEP:yes") || !strings.Contains(card, "NOTE:Hello; world") {
		t.Fatalf("writes %d, card %s", writes, card)
	}
}
