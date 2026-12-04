// Package pwgen generates random passwords from crypto/rand.
package pwgen

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

// Character classes. Look-alikes are kept: the passwords are pasted, not
// typed, so entropy per character matters more than legibility.
const (
	lower   = "abcdefghijklmnopqrstuvwxyz"
	upper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits  = "0123456789"
	symbols = "!#$%&*+-=?@^_~"
)

// MinLength is the shortest password Generate produces: one character per
// class must fit, and anything shorter is not worth storing.
const MinLength = 8

// DefaultLength is used when the caller has no configured length.
const DefaultLength = 20

// Generate returns a random password of the given length that contains at
// least one character of every enabled class (lower, upper, digit and, with
// useSymbols, a symbol), so it passes the usual site composition rules.
func Generate(length int, useSymbols bool) (string, error) {
	if length < MinLength {
		return "", fmt.Errorf("password length %d is below the minimum of %d", length, MinLength)
	}
	classes := []string{lower, upper, digits}
	if useSymbols {
		classes = append(classes, symbols)
	}
	all := ""
	for _, c := range classes {
		all += c
	}

	out := make([]byte, 0, length)
	// One guaranteed character per class, then fill from the whole alphabet.
	for _, class := range classes {
		ch, err := pick(class)
		if err != nil {
			return "", err
		}
		out = append(out, ch)
	}
	for len(out) < length {
		ch, err := pick(all)
		if err != nil {
			return "", err
		}
		out = append(out, ch)
	}
	// Shuffle so the guaranteed characters are not always at the front.
	if err := shuffle(out); err != nil {
		return "", err
	}
	return string(out), nil
}

// pick returns a uniformly random byte of alphabet.
func pick(alphabet string) (byte, error) {
	n, err := randInt(len(alphabet))
	if err != nil {
		return 0, err
	}
	return alphabet[n], nil
}

// shuffle is a Fisher-Yates shuffle driven by crypto/rand.
func shuffle(b []byte) error {
	for i := len(b) - 1; i > 0; i-- {
		j, err := randInt(i + 1)
		if err != nil {
			return err
		}
		b[i], b[j] = b[j], b[i]
	}
	return nil
}

// randInt returns a uniform random int in [0, n) without modulo bias.
func randInt(n int) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, fmt.Errorf("reading random bytes: %w", err)
	}
	return int(v.Int64()), nil
}
