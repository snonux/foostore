// Package keepass provides the default, writable backend.Backend
// implementation that stores secrets in a KeePass (.kdbx) database. It flattens KeePass groups
// into Description="Group/Subgroup/Title" entries and formats content as
// "Password:...\nUser:...\nURL:...\nNotes:\n..." text.
package keepass

import (
	"bytes"
	"regexp"
	"strings"
)

// Content field patterns — compiled once at package init to avoid
// per-call regex allocation.
var (
	passwordPattern = regexp.MustCompile(`(?i)^\s*pass(?:word)?\s*:\s*(.*)\s*$`)
	userPattern     = regexp.MustCompile(`(?i)^\s*user(?:name)?\s*:\s*(.*)\s*$`)
	urlPattern      = regexp.MustCompile(`(?i)^\s*url\s*:\s*(.*)\s*$`)
	// otpPattern matches the optional "OTP:" line carrying an otpauth:// URI
	// or a bare base32 TOTP secret (stored in the KeePassXC "otp" attribute).
	otpPattern = regexp.MustCompile(`(?i)^\s*otp\s*:\s*(.*)\s*$`)
	// notesPattern matches the "Notes:" header with nothing after the colon.
	// This is intentional: formatContent always emits "Notes:\n" on its own
	// line so that everything following the header is treated as multi-line
	// notes body. A "Notes: value" form on the same line is not produced by
	// formatContent and would be silently ignored during parseContent; that
	// case is explicitly unsupported to keep the parser simple.
	notesPattern = regexp.MustCompile(`(?i)^\s*notes\s*:\s*$`)
)

// Fields is the editable text view of one KeePass entry: the four standard
// fields plus the optional TOTP configuration (KeePassXC "otp" attribute).
type Fields struct {
	Password string
	User     string
	URL      string
	OTP      string
	Notes    string
}

// FormatFields builds the canonical multi-line text representation of an
// entry. The stable field order (Password / User / URL / [OTP] / Notes) keeps
// round-trips through ParseFields lossless.
//
// Output format:
//
//	Password: <value>
//	User: <value>
//	URL: <value>
//	OTP: <value>      (only when set, or when showEmptyOTP asks for the line)
//	Notes:
//	<notes lines>
//
// The OTP line is omitted for entries without TOTP so existing output stays
// unchanged; the "new entry" template passes showEmptyOTP so the user sees
// where a secret can go.
func FormatFields(f Fields, showEmptyOTP bool) []byte {
	var b bytes.Buffer
	b.WriteString("Password: " + f.Password + "\n")
	b.WriteString("User: " + f.User + "\n")
	b.WriteString("URL: " + f.URL + "\n")
	if f.OTP != "" || showEmptyOTP {
		b.WriteString("OTP: " + f.OTP + "\n")
	}
	b.WriteString("Notes:\n")
	if f.Notes != "" {
		b.WriteString(f.Notes)
		if !strings.HasSuffix(f.Notes, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// ParseFields is the inverse of FormatFields. It tolerates missing or
// reordered fields and a multi-line Notes section: lines before a "Notes:"
// header are matched against the field patterns (first occurrence wins);
// everything after the header is collected verbatim.
func ParseFields(content string) Fields {
	var f Fields
	var notesLines []string
	inNotes := false
	for _, line := range strings.Split(content, "\n") {
		switch {
		case inNotes:
			notesLines = append(notesLines, line)
		case notesPattern.MatchString(line):
			inNotes = true
		default:
			parseFieldLine(&f, line)
		}
	}
	f.Notes = strings.TrimRight(strings.Join(notesLines, "\n"), "\n")
	return f
}

// parseFieldLine stores the value of a "Key: value" header line in f, keeping
// the first value seen for each key. Lines that match no key are ignored.
func parseFieldLine(f *Fields, line string) {
	targets := []struct {
		re  *regexp.Regexp
		dst *string
	}{
		{passwordPattern, &f.Password},
		{userPattern, &f.User},
		{urlPattern, &f.URL},
		{otpPattern, &f.OTP},
	}
	for _, t := range targets {
		if m := t.re.FindStringSubmatch(line); len(m) == 2 && *t.dst == "" {
			*t.dst = strings.TrimSpace(m[1])
			return
		}
	}
}

// LooksLikeFields reports whether content carries at least one recognised
// header line (Password/User/URL/OTP/Notes). Content without any header is
// not an entry description at all: parsing it with ParseFields would yield
// empty fields and silently drop everything the caller supplied.
func LooksLikeFields(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		if notesPattern.MatchString(line) || passwordPattern.MatchString(line) ||
			userPattern.MatchString(line) || urlPattern.MatchString(line) ||
			otpPattern.MatchString(line) {
			return true
		}
	}
	return false
}

// FieldsFromText turns free text supplied to Add (typed or piped) into entry
// fields without losing any of it: header-shaped text is parsed, a single bare
// line is the password, and anything longer becomes the notes.
func FieldsFromText(content string) Fields {
	if LooksLikeFields(content) {
		return ParseFields(content)
	}
	trimmed := strings.TrimRight(content, "\r\n")
	if !strings.Contains(trimmed, "\n") {
		return Fields{Password: trimmed}
	}
	return Fields{Notes: trimmed}
}

// formatContent is the four-field form of FormatFields kept for callers and
// tests that do not deal with TOTP.
func formatContent(password, user, url, notes string) []byte {
	return FormatFields(Fields{Password: password, User: user, URL: url, Notes: notes}, false)
}

// parseContent is the four-field form of ParseFields.
func parseContent(content string) (password, user, url, notes string) {
	f := ParseFields(content)
	return f.Password, f.User, f.URL, f.Notes
}
