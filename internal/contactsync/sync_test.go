package contactsync

import (
	"git.buetow.org/foostore/internal/keepass"
	"testing"
)

func TestPlan(t *testing.T) {
	base := keepass.Contact{UID: "a", Name: "Ada", Email: "a@example.org"}
	local := base
	local.Phone = "123"
	remote := base
	remote.Phone = "456"
	independent := base
	independent.UID = "b"
	for _, tt := range []struct {
		name    string
		l, r, b keepass.Contact
		action  string
	}{
		{"download", keepass.Contact{}, base, keepass.Contact{}, "download"},
		{"upload", local, keepass.Contact{}, keepass.Contact{}, "upload"},
		{"independent", local, independent, keepass.Contact{}, "merge"},
		{"independent conflict", local, remote, keepass.Contact{}, "conflict"},
		{"incoming", base, remote, base, "download"},
		{"outgoing", local, base, base, "upload"},
		{"both edited", local, remote, base, "conflict"},
		{"deleted", keepass.Contact{}, base, base, "confirm deletion"},
		{"edited vs deleted", local, keepass.Contact{}, base, "confirm deletion"},
		{"same", local, local, base, "unchanged"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := pair{local: tt.l, remote: object{contact: tt.r}, base: baseline{Contact: tt.b}}
			got, chosen := p.plan()
			if got != tt.action {
				t.Fatalf("got %s, want %s", got, tt.action)
			}
			if got == "merge" && (chosen.UID != "b" || chosen.Phone != "123") {
				t.Fatal(chosen)
			}
		})
	}
}
