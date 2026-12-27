package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"git.buetow.org/foostore/internal/keepass"
	"git.buetow.org/foostore/internal/picker"
)

type addressBook interface {
	Contacts(context.Context, string) ([]keepass.Contact, error)
	SaveContact(context.Context, string, keepass.Contact) error
	DeleteContact(context.Context, string) error
}

func (c *CLI) contacts(ctx context.Context, args []string) error {
	book, ok := c.st.(addressBook)
	if !ok {
		return c.errUnsupported("contacts")
	}
	if len(args) == 0 {
		args = []string{"list"}
		if c.interactive() {
			var err error
			args, err = pickContact(ctx, book)
			if err != nil || len(args) == 0 {
				return err
			}
		}
	}
	op, args := args[0], args[1:]
	switch op {
	case "sync":
		return c.syncContacts(ctx, args)
	case "list", "ls", "search":
		query := ""
		if op == "search" && len(args) == 1 {
			query = args[0]
		} else if op == "search" || len(args) != 0 {
			return errors.New("use contacts list or contacts search TEXT")
		}
		matches, err := book.Contacts(ctx, query)
		if err != nil {
			return err
		}
		for _, p := range matches {
			fmt.Printf("%s\t%s\t%s\t%s\n", p.Name, p.Company, strings.ReplaceAll(p.Email, "\n", ", "), strings.ReplaceAll(p.Phone, "\n", ", "))
		}
		return nil
	case "new", "add":
		if len(args) > 1 {
			return errors.New("usage: contacts new [NAME]")
		}
		var p keepass.Contact
		if len(args) == 1 {
			p.Name = args[0]
		}
		return c.editContact(ctx, book, "", p)
	case "show", "edit", "rm", "delete":
	default:
		return errors.New("unknown address book command (see help contacts)")
	}
	yes := false
	if (op == "rm" || op == "delete") && len(args) == 2 && (args[0] == "--yes" || args[0] == "-y") {
		yes = true
		args = args[1:]
	}
	if len(args) != 1 || args[0] == "" {
		return fmt.Errorf("contacts %s requires one exact name", op)
	}
	all, err := book.Contacts(ctx, "")
	if err != nil {
		return err
	}
	var found *keepass.Contact
	for _, p := range all {
		if strings.EqualFold(p.Name, args[0]) {
			if found != nil {
				return errors.New("ambiguous contact name")
			}
			found = &p
		}
	}
	if found == nil {
		return fmt.Errorf("contact %q not found", args[0])
	}
	switch op {
	case "show":
		fmt.Print(found.Format())
		return nil
	case "edit":
		return c.editContact(ctx, book, found.Name, *found)
	}
	if !yes {
		if !c.interactive() {
			return errors.New("use contacts rm --yes NAME to confirm deletion without a terminal")
		}
		fmt.Fprintf(os.Stderr, "Delete contact %q? [y/N] ", found.Name)
		answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(answer), "y") {
			return nil
		}
	}
	return book.DeleteContact(ctx, found.Name)
}

func (c *CLI) editContact(ctx context.Context, book addressBook, original string, p keepass.Contact) error {
	var data []byte
	var err error
	if c.interactive() {
		data, err = c.contactEditor(ctx, p.Format())
		if err == nil && (strings.TrimSpace(string(data)) == "" || string(data) == p.Format()) {
			return nil
		}
		p = keepass.Contact{UID: p.UID}
	} else {
		data, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		return err
	}
	updated, err := keepass.ParseContact(string(data), p)
	if err != nil {
		return err
	}
	return book.SaveContact(ctx, original, updated)
}

func (c *CLI) contactEditor(ctx context.Context, template string) ([]byte, error) {
	dir := c.cfg.ExportDir
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, "contact-*.txt")
	if err != nil {
		return nil, err
	}
	defer shredQuietly(ctx, f.Name())
	_, err = f.WriteString(template)
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err := externalEdit(ctx, dir, c.cfg.EditCmd, filepath.Base(f.Name())); err != nil {
		return nil, err
	}
	return os.ReadFile(f.Name())
}

func pickContact(ctx context.Context, book addressBook) ([]string, error) {
	all, err := book.Contacts(ctx, "")
	if err != nil {
		return nil, err
	}
	rows := make([]picker.Entry, 0, len(all))
	for i, p := range all {
		rows = append(rows, picker.Entry{
			RowID: i + 1, Description: p.Name, Kind: p.Company,
			Info: strings.Join([]string{p.Email, p.Phone, p.Address, p.URL}, " "),
		})
	}
	pick, err := picker.RunContacts(ctx, rows)
	if err != nil {
		return nil, err
	}
	if pick.Key == "alt-n" {
		return []string{"new"}, nil
	}
	if pick.Description == "" {
		return nil, nil
	}
	action := map[string]string{"alt-e": "edit", "alt-d": "rm", "enter": "show"}[pick.Key]
	return []string{action, pick.Description}, nil
}
