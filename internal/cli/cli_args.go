// Package cli — shell line tokenizer.
package cli

import (
	"fmt"
	"strings"
)

// splitArgs splits one interactive shell line into arguments, shell style, so
// entry names containing spaces can be typed:
//
//	cat "Bank/My Account"     double quotes (backslash escapes inside)
//	cat 'Bank/My Account'     single quotes (everything literal)
//	cat Bank/My\ Account      backslash escapes the next character
//
// An unterminated quote or a trailing backslash is an error rather than a
// guess: the caller would otherwise act on a different entry than intended.
func splitArgs(line string) ([]string, error) {
	var (
		args    []string
		cur     strings.Builder
		inWord  bool
		quote   rune // 0, '\'' or '"'
		escaped bool
	)
	for _, r := range line {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			escaped, inWord = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			if inWord {
				args = append(args, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated %c quote", quote)
	}
	if escaped {
		return nil, fmt.Errorf("trailing backslash")
	}
	if inWord {
		args = append(args, cur.String())
	}
	return args, nil
}

// escapeArg renders s so that splitArgs reads it back as one argument; used
// for tab-completion candidates.
func escapeArg(s string) string {
	return strings.NewReplacer(`\`, `\\`, ` `, `\ `, `'`, `\'`, `"`, `\"`).Replace(s)
}
