// Package shell provides interactive readline-based shell integration for foostore.
// It wraps github.com/ergochat/readline to offer vi mode, tab completion,
// history deduplication (matching the Ruby reference implementation), and
// password reading without echo.
package shell

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ergochat/readline"
	"golang.org/x/term"
)

// ErrInterrupt is returned by ReadLine and Prompt when the user pressed
// Ctrl+C: the current line is abandoned, the shell keeps running.
var ErrInterrupt = errors.New("interrupted")

// Shell manages an interactive readline loop with vi mode and tab completion.
type Shell struct {
	rl *readline.Instance
	// lastSaved is the most recent history entry, kept to drop immediate
	// duplicates (readline's own history is not inspectable).
	lastSaved string
}

func shellPrompt() string {
	if os.Getenv("NO_COLOR") != "" {
		return "% "
	}
	// Bright cyan prompt marker for better visibility.
	return "\x1b[1;96m%\x1b[0m "
}

// ctrlRightBracket is Ctrl-], the reliable "leave insert mode" key.
const ctrlRightBracket = 29

// viInputFilter adapts the keyboard to readline's built-in vi mode.
//
// The editing itself (h j k l w b e 0 ^ $ x r dd dw cc cw s S i I a A p f t)
// is readline's VimMode. The one thing it cannot do reliably is see a bare
// Esc: the terminal layer treats Esc as the start of an escape sequence and
// swallows the next key (Esc then "h" arrives as Alt-h). Ctrl-] has no such
// ambiguity, so it is translated to Esc here and documented as the key to use.
type viInputFilter struct{}

func newVIInputFilter() *viInputFilter {
	return &viInputFilter{}
}

// filter maps typed runes into readline runes.
// Returns (mappedRune, true) to pass into readline, or (_, false) to swallow.
func (v *viInputFilter) filter(r rune) (rune, bool) {
	if r == ctrlRightBracket {
		return readline.CharEsc, true
	}
	return r, true
}

// prefixCompleter implements readline.AutoCompleter by delegating to a
// caller-supplied function that returns completions for a given prefix.
// This mirrors the Ruby implementation's Readline.completion_proc.
type prefixCompleter struct {
	fn func(before, prefix string) []string
}

// Do satisfies the readline.AutoCompleter interface.
// It extracts the current word (characters after the last space) from the
// line buffer up to the cursor, calls the completion function with the text
// before that word (so it can tell a command position from an argument
// position) and the word itself, and returns the suffix portions that
// readline should append.
func (p *prefixCompleter) Do(line []rune, pos int) (newLine [][]rune, length int) {
	// Work only with the portion of the line up to the cursor.
	lineStr := string(line[:pos])

	// Find the start of the current word being typed.
	wordStart := strings.LastIndex(lineStr, " ") + 1
	prefix := lineStr[wordStart:]

	// Ask the caller for all candidates matching the prefix.
	candidates := p.fn(lineStr[:wordStart], prefix)

	// Return the suffix of each candidate (the part still to be typed),
	// plus a trailing space so readline inserts a space after completion.
	for _, c := range candidates {
		if strings.HasPrefix(c, prefix) {
			suffix := c[len(prefix):]
			newLine = append(newLine, []rune(suffix+" "))
		}
	}

	// length is the number of runes in the prefix that have already been typed.
	length = len([]rune(prefix))
	return
}

// New creates a readline instance configured with:
//   - "% " prompt (matching the Ruby shell_loop prompt)
//   - vi mode (readline's VimMode plus the Ctrl-] filter, see viInputFilter)
//   - 500-entry in-memory history limit
//   - tab completion via completionFn(textBeforeWord, word)
//   - manual history saving so we can deduplicate entries ourselves
func New(completionFn func(before, prefix string) []string) (*Shell, error) {
	viFilter := newVIInputFilter()
	cfg := &readline.Config{
		Prompt:       shellPrompt(),
		VimMode:      true,
		HistoryLimit: 500,
		AutoComplete: &prefixCompleter{fn: completionFn},
		FuncFilterInputRune: func(r rune) (rune, bool) {
			return viFilter.filter(r)
		},
		// Disable automatic history saving so ReadLine can deduplicate
		// entries before committing them, matching the Ruby behaviour:
		//   Readline::HISTORY.pop if argv.empty? ||
		//     (Readline::HISTORY.length > 1 && HISTORY[-1] == HISTORY[-2])
		DisableAutoSaveHistory: true,
		HistoryFile:            "", // no persistent history file
	}

	rl, err := readline.NewFromConfig(cfg)
	if err != nil {
		return nil, err
	}

	return &Shell{rl: rl}, nil
}

// ReadLine reads one line from the terminal, applying history deduplication.
//
// Behaviour:
//   - Ctrl+D (EOF)       → returns ("", io.EOF) — caller should exit
//   - Ctrl+C (interrupt) → returns ("", ErrInterrupt) — the line is dropped,
//     the caller should prompt again (Ctrl+D is the way out)
//   - non-empty line     → saved to history unless it repeats the previous
//     entry, then returned to the caller
//
// The ctx parameter is reserved for future cancellation support; the
// underlying readline call is blocking and does not yet respect context.
func (s *Shell) ReadLine(ctx context.Context) (string, error) {
	line, err := s.rl.Readline()
	if err != nil {
		if err == readline.ErrInterrupt {
			return "", ErrInterrupt
		}
		return "", err // io.EOF (Ctrl+D) included
	}

	line = strings.TrimSpace(line)
	if shouldSaveHistory(line, s.lastSaved) {
		// A history save failure is non-fatal: the command still runs.
		if err := s.rl.SaveToHistory(line); err == nil {
			s.lastSaved = line
		}
	}
	return line, nil
}

// shouldSaveHistory implements the history rule: empty lines and immediate
// repeats of the previous entry are not recorded.
func shouldSaveHistory(line, last string) bool {
	return line != "" && line != last
}

// Prompt asks a one-off question on the shell's terminal (label as prompt,
// def pre-filled and editable) and returns the trimmed answer. The answer is
// not added to the command history. Ctrl+C returns ErrInterrupt.
func (s *Shell) Prompt(label, def string) (string, error) {
	s.rl.SetPrompt(label)
	defer s.rl.SetPrompt(shellPrompt())
	line, err := s.rl.ReadLineWithDefault(def)
	if err != nil {
		if err == readline.ErrInterrupt {
			return "", ErrInterrupt
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// Close releases the underlying readline instance and restores terminal state.
func (s *Shell) Close() {
	_ = s.rl.Close()
}

// ReadPassword reads a password from the shell's terminal without echoing
// characters.  Use this after the shell has already been created (e.g. for
// PIN re-entry during a session).
func (s *Shell) ReadPassword(prompt string) (string, error) {
	bytes, err := s.rl.ReadPassword(prompt)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

// ReadPassword prints prompt then reads a password from the terminal using
// readline in vi mode (same keys as the shell) with masked feedback ("*").
//
// For non-interactive input (stdin is not a terminal), it falls back to
// reading a single line from stdin.
func ReadPassword(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		fmt.Print(prompt)
		defer fmt.Println() // move to next line after input is complete

		r := bufio.NewReader(os.Stdin)
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}

	viFilter := newVIInputFilter()
	rl, err := readline.NewFromConfig(&readline.Config{
		FuncFilterInputRune: func(r rune) (rune, bool) {
			return viFilter.filter(r)
		},
		Prompt:                 prompt,
		VimMode:                true,
		EnableMask:             true,
		MaskRune:               '*',
		HistoryFile:            "",
		DisableAutoSaveHistory: true,
	})
	if err != nil {
		return "", err
	}
	defer rl.Close()

	line, err := rl.Readline()
	if err != nil {
		if err == readline.ErrInterrupt {
			return "", fmt.Errorf("interrupted")
		}
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
