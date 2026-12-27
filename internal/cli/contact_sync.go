package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"git.buetow.org/foostore/internal/contactsync"
	"git.buetow.org/foostore/internal/keepass"
)

func (c *CLI) syncContacts(ctx context.Context, args []string) error {
	dry := len(args) == 1 && args[0] == "--dry-run"
	if len(args) != 0 && !dry {
		return errors.New("usage: contacts sync [--dry-run]")
	}
	b, ok := c.st.(*keepass.Backend)
	if !ok {
		return c.errUnsupported("contacts sync")
	}
	if c.cfg.CardDAVURL == "" || c.cfg.CardDAVEntry == "" {
		return errors.New("set carddav_url and carddav_entry in ~/.config/foostore.json")
	}
	user, pass, err := cardDAVLogin(ctx, b, c.cfg.CardDAVEntry, c.cfg.CardDAVUser)
	if err != nil {
		return err
	}
	if len(user) == 0 || len(pass) == 0 {
		return errors.New("CardDAV entry requires UserName and Password")
	}
	client, err := contactsync.New(c.cfg.CardDAVURL, user, pass)
	if err != nil {
		return err
	}
	var resolve contactsync.Resolve
	if c.interactive() {
		resolve = c.contactResolver(ctx)
	}
	return client.Sync(ctx, b, os.Stdout, dry, resolve)
}

func contactVersion(p keepass.Contact) string {
	if p.Name == "" {
		return "(deleted)\n"
	}
	return p.Format()
}

func (c *CLI) contactResolver(ctx context.Context) contactsync.Resolve {
	reader := bufio.NewReader(os.Stdin)
	return func(local, remote keepass.Contact) (keepass.Contact, bool, error) {
		versions := "LOCAL\n" + contactVersion(local) + "\nCARDDAV\n" + contactVersion(remote)
		fmt.Fprintln(os.Stderr, versions)
		for {
			fmt.Fprint(os.Stderr, "Use [l]ocal, [r]emote, [m]erge in editor, or [s]kip? [s] ")
			answer, err := reader.ReadString('\n')
			if err != nil {
				return keepass.Contact{}, false, err
			}
			switch strings.ToLower(strings.TrimSpace(answer)) {
			case "", "s":
				return keepass.Contact{}, false, nil
			case "l":
				return local, true, nil
			case "r":
				return remote, true, nil
			case "m":
				seed := local
				if seed.Name == "" {
					seed = remote
				}
				header := "# " + strings.ReplaceAll(versions, "\n", "\n# ") + "\n# Edit the result below. Leave unchanged to skip.\n"
				edited, err := c.contactEditor(ctx, header+seed.Format())
				if err != nil {
					return keepass.Contact{}, false, err
				}
				body := string(edited)
				for strings.HasPrefix(body, "#") {
					_, body, _ = strings.Cut(body, "\n")
				}
				if strings.TrimSpace(body) == "" || body == seed.Format() {
					return keepass.Contact{}, false, nil
				}
				merged, err := keepass.ParseContact(body, keepass.Contact{})
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					continue
				}
				return merged, true, nil
			}
		}
	}
}

// Legacy migrated entries can hold several user:password lines in Notes.
// Require an explicit, unique user before using this format.
func cardDAVLogin(ctx context.Context, b *keepass.Backend, entry, legacyUser string) (string, string, error) {
	read := func(key string) (string, error) { v, err := b.ReadRaw(ctx, entry, key); return string(v), err }
	if legacyUser == "" {
		user, err := read("UserName")
		if err != nil {
			return "", "", err
		}
		password, err := read("Password")
		return user, password, err
	}
	notes, err := read("Notes")
	if err != nil {
		return "", "", err
	}
	var matches []string
	for _, line := range strings.Split(notes, "\n") {
		if pass, ok := strings.CutPrefix(line, legacyUser+":"); ok {
			matches = append(matches, strings.TrimSuffix(pass, "\r"))
		}
	}
	if len(matches) != 1 {
		return "", "", errors.New("expected one matching carddav_user line in Notes")
	}
	return legacyUser, matches[0], nil
}
