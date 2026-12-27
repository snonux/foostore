// Package contactsync reconciles one KeePass address book with one CardDAV collection.
package contactsync

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"git.buetow.org/foostore/internal/keepass"
	"github.com/emersion/go-vcard"
	"github.com/emersion/go-webdav"
	"github.com/emersion/go-webdav/carddav"
)

type Client struct {
	endpoint *url.URL
	dav      *carddav.Client
	http     webdav.HTTPClient
}

func New(endpoint, user, password string) (*Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(u.Path, "/") ||
		!(u.Scheme == "https" || (u.Scheme == "http" && u.Hostname() == "127.0.0.1")) {
		return nil, errors.New("carddav_url must be an HTTPS address book URL ending in /")
	}
	h := webdav.HTTPClientWithBasicAuth(&http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, user, password)
	dav, err := carddav.NewClient(h, u.String())
	if err != nil {
		return nil, err
	}
	return &Client{u, dav, h}, nil
}

type object struct {
	contact  keepass.Contact
	resource carddav.AddressObject
}

func singleLine(value string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(value))
}

func displayValue(key, value string) string {
	value = singleLine(value)
	if key == "ADR" && strings.Count(value, ";") == 6 && strings.HasPrefix(value, ";;") && strings.HasSuffix(value, ";;;;") {
		return strings.TrimSuffix(strings.TrimPrefix(value, ";;"), ";;;;")
	}
	return value
}

func fromCard(card vcard.Card) keepass.Contact {
	values := func(key string) string {
		var result []string
		for _, f := range card[key] {
			if v := displayValue(key, f.Value); v != "" {
				result = append(result, v)
			}
		}
		return strings.Join(result, "\n")
	}
	return keepass.Contact{
		UID: card.Value("UID"), Name: singleLine(card.PreferredValue("FN")),
		Company: singleLine(card.PreferredValue("ORG")), Email: values("EMAIL"),
		Phone: values("TEL"), Address: values("ADR"), URL: singleLine(card.PreferredValue("URL")),
		Notes: strings.ReplaceAll(card.PreferredValue("NOTE"), "\r\n", "\n"),
	}
}

// Match unchanged values first so removing a number does not move its label
// onto another number. Reuse remaining property parameters for edited values.
func replaceValues(card vcard.Card, key, text string) {
	var values []string
	if text != "" {
		values = strings.Split(text, "\n")
	}
	old := slices.Clone(card[key])
	fields := make([]*vcard.Field, len(values))
	for i, value := range values {
		for j, f := range old {
			if f != nil && displayValue(key, f.Value) == value {
				fields[i] = f
				old[j] = nil
				break
			}
		}
	}
	for i, value := range values {
		if fields[i] != nil {
			continue
		}
		f := new(vcard.Field)
		for j, unused := range old {
			if unused != nil {
				f = unused
				old[j] = nil
				break
			}
		}
		if key == "ADR" && !strings.Contains(value, ";") {
			value = ";;" + value + ";;;;"
		}
		f.Value = value
		fields[i] = f
	}
	card[key] = fields
}

func updateCard(card vcard.Card, p keepass.Contact) error {
	before := fromCard(card)
	for _, f := range []struct{ key, old, value string }{
		{"FN", before.Name, p.Name},
		{"ORG", before.Company, p.Company},
		{"EMAIL", before.Email, p.Email},
		{"TEL", before.Phone, p.Phone},
		{"ADR", before.Address, p.Address},
		{"URL", before.URL, p.URL},
		{"NOTE", before.Notes, p.Notes},
	} {
		if f.old == f.value {
			continue
		}
		switch {
		case f.key == "EMAIL" || f.key == "TEL" || f.key == "ADR":
			replaceValues(card, f.key, f.value)
		case f.value == "":
			if len(card[f.key]) > 1 {
				return fmt.Errorf("multiple %s values, clear them in CardDAV first", f.key)
			}
			delete(card, f.key)
		case card.Preferred(f.key) != nil:
			card.Preferred(f.key).Value = f.value
		default:
			card.SetValue(f.key, f.value)
		}
	}
	card.SetRevision(time.Now())
	if fromCard(card) != p {
		return errors.New("contact cannot round-trip through vCard, check whitespace and address separators")
	}
	return nil
}

func (c *Client) fetch(ctx context.Context) (map[string]object, error) {
	objects, err := c.dav.QueryAddressBook(ctx, c.endpoint.Path, &carddav.AddressBookQuery{})
	if err != nil {
		return nil, err
	}
	result := map[string]object{}
	for _, o := range objects {
		// Radicale escapes semicolons in text. go-vcard leaves that
		// escape intact for structured properties such as ADR and N.
		// Decode it once in plain text, before comparing or re-encoding.
		for _, key := range []string{"FN", "NOTE"} {
			for _, field := range o.Card[key] {
				field.Value = strings.ReplaceAll(field.Value, `\;`, ";")
			}
		}
		p := fromCard(o.Card)
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if path.Dir(o.Path)+"/" != c.endpoint.Path || path.Clean(o.Path) != o.Path || o.ETag == "" || p.UID == "" || p.Name == "" || result[p.UID].contact.UID != "" {
			return nil, errors.New("invalid or duplicate CardDAV resource, expected direct child with UID, FN and ETag")
		}
		result[p.UID] = object{p, o}
	}
	return result, nil
}

func (c *Client) put(ctx context.Context, remote object, p keepass.Contact) (string, error) {
	o := remote.resource
	opts := &carddav.PutAddressObjectOptions{}
	if o.Path == "" {
		o.Path = c.endpoint.Path + rand.Text() + ".vcf"
		o.Card = vcard.Card{}
		o.Card.SetValue("VERSION", "3.0")
		o.Card.SetValue("UID", p.UID)
		o.Card.SetValue("N", ";;;;")
		opts.IfNoneMatch = "*"
	} else {
		opts.IfMatch = webdav.ConditionalMatch(strconv.Quote(o.ETag))
	}
	if err := updateCard(o.Card, p); err != nil {
		return "", err
	}
	saved, err := c.dav.PutAddressObject(ctx, o.Path, o.Card, opts)
	if err != nil {
		return "", err
	}
	return strings.Trim(saved.ETag, "\""), nil
}

func (c *Client) remove(ctx context.Context, o carddav.AddressObject) error {
	u := *c.endpoint
	u.Path = o.Path
	u.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("If-Match", strconv.Quote(o.ETag))
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 && resp.StatusCode != 200 {
		return fmt.Errorf("CardDAV delete: %s", resp.Status)
	}
	return nil
}
