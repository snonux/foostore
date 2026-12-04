package pwgen

import (
	"strings"
	"testing"
)

func TestGenerate(t *testing.T) {
	tests := []struct {
		name       string
		length     int
		useSymbols bool
		wantErr    bool
	}{
		{"default", DefaultLength, true, false},
		{"minimum", MinLength, true, false},
		{"no symbols", 32, false, false},
		{"too short", MinLength - 1, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Repeat: the class guarantee must hold for every draw.
			for range 200 {
				pw, err := Generate(tc.length, tc.useSymbols)
				if (err != nil) != tc.wantErr {
					t.Fatalf("Generate error = %v; wantErr %v", err, tc.wantErr)
				}
				if tc.wantErr {
					return
				}
				assertPassword(t, pw, tc.length, tc.useSymbols)
			}
		})
	}
}

func assertPassword(t *testing.T, pw string, length int, useSymbols bool) {
	t.Helper()
	if len(pw) != length {
		t.Fatalf("len(%q) = %d; want %d", pw, len(pw), length)
	}
	for _, class := range []string{lower, upper, digits} {
		if !strings.ContainsAny(pw, class) {
			t.Fatalf("%q lacks a character of %q", pw, class)
		}
	}
	if got := strings.ContainsAny(pw, symbols); got != useSymbols {
		t.Fatalf("%q symbols present = %v; want %v", pw, got, useSymbols)
	}
}

func TestGenerateDiffers(t *testing.T) {
	a, _ := Generate(DefaultLength, true)
	b, _ := Generate(DefaultLength, true)
	if a == b {
		t.Errorf("two generated passwords are identical: %q", a)
	}
}
