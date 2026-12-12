//go:build unix

package cli

import (
	"context"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// writeStdin returns a file holding content, standing in for a piped stdin.
func writeStdin(t *testing.T, content string) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// runWrite runs writeCommand in a fresh HOME with a passphrase file, value as
// stdin and env on top of a scrubbed credential environment. It returns the
// exit code and stderr, and checks stderr never leaks the passphrase or the
// value written.
func runWrite(t *testing.T, value string, env map[string]string, argv []string) (int, string) {
	t.Helper()
	t.Setenv("HOME", newReadHome(t, readTestPassphrase, nil))
	unsetenv(t, "PIN")
	unsetenv(t, passphraseFDEnv)
	unsetenv(t, writeValueFDEnv)
	for k, v := range env {
		t.Setenv(k, v)
	}
	stderrFile, err := os.CreateTemp(t.TempDir(), "stderr-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stderrFile.Close() }()
	oldStderr := os.Stderr
	os.Stderr = stderrFile
	code := writeCommand(context.Background(), argv, writeStdin(t, value))
	os.Stderr = oldStderr

	_, _ = stderrFile.Seek(0, 0)
	data, _ := io.ReadAll(stderrFile)
	stderr := string(data)
	for _, secret := range []string{readTestPassphrase, "new-secret"} {
		if strings.Contains(stderr, secret) {
			t.Errorf("stderr %q leaks %q", stderr, secret)
		}
	}
	return code, stderr
}

// readBack reads one field with the machine read, proving the write persisted.
func readBack(t *testing.T, dbPath, ref, field string) (int, string) {
	t.Helper()
	code, out, _ := runReadMachine(t, readTestPassphrase, []string{"--kdbx-path", dbPath, "--field", field, ref})
	return code, out
}

// TestWriteMachineFields covers each writable field, the newline rule and
// that the other fields survive.
func TestWriteMachineFields(t *testing.T) {
	cases := []struct {
		name, field, key, value, want string
	}{
		{"password", "Password", "Password", "new-secret\n", "new-secret"},
		{"username", "UserName", "UserName", "alice\n", "alice"},
		{"url", "URL", "URL", "https://example.com", "https://example.com"},
		{"multiline notes keep inner and one of two final newlines", "Notes", "Notes", "a\nb\n\n", "a\nb\n"},
		{"otp", "OTP", "otp", "otpauth://totp/x?secret=GEZDGNBV\n", "otpauth://totp/x?secret=GEZDGNBV"},
		{"trailing CR and spaces stay", "Password", "Password", "new-secret \r\n", "new-secret \r"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := createReadCLITestDB(t)
			code, stderr := runWrite(t, tc.value, nil, []string{"--kdbx-path", dbPath, "--field", tc.field, "--exact", "--non-interactive", "--", "Machine/token"})
			if code != 0 {
				t.Fatalf("write exit = %d (%s)", code, stderr)
			}
			if code, got := readBack(t, dbPath, "Machine/token", tc.key); code != 0 || got != tc.want {
				t.Errorf("%s = %q (exit %d); want %q", tc.key, got, code, tc.want)
			}
			if tc.field != "Password" {
				if _, got := readBack(t, dbPath, "Machine/token", "Password"); got != readTestSecret {
					t.Errorf("Password changed to %q by a %s write", got, tc.field)
				}
			}
		})
	}
}

// TestWriteMachineFailures pins the exit codes shared with read.
func TestWriteMachineFailures(t *testing.T) {
	cases := []struct {
		name   string
		env    map[string]string
		argv   func(db string) []string
		wantEC int
	}{
		{"missing entry exits 4", nil, func(db string) []string { return []string{"--kdbx-path", db, "--field", "Password", "Machine/nope"} }, readExitNotFound},
		{"missing --field is usage", nil, func(db string) []string { return []string{"--kdbx-path", db, "Machine/token"} }, readExitUsage},
		{"unwritable field is usage", nil, func(db string) []string { return []string{"--kdbx-path", db, "--field", "Title", "Machine/token"} }, readExitUsage},
		{"attachment reference is usage", nil, func(db string) []string {
			return []string{"--kdbx-path", db, "--field", "Password", "Machine/blob/blob.bin"}
		}, readExitUsage},
		{"non-canonical spelling is usage", nil, func(db string) []string { return []string{"--kdbx-path", db, "--field", "Password", "./Machine/token"} }, readExitUsage},
		{"ambiguous identity exits 5", nil, func(string) []string {
			return []string{"--kdbx-path", createDuplicateTitleDB(t), "--field", "Password", "Dupes/dupe"}
		}, readExitAmbiguous},
		{"geheim backend refused", nil, func(db string) []string {
			return []string{"--backend", "geheim", "--kdbx-path", db, "--field", "Password", "Machine/token"}
		}, readExitUsage},
		{"--raw is refused", nil, func(db string) []string {
			return []string{"--kdbx-path", db, "--raw", "--field", "Password", "Machine/token"}
		}, readExitUsage},
		{"two references are usage", nil, func(db string) []string { return []string{"--kdbx-path", db, "--field", "Password", "a", "b"} }, readExitUsage},
		{"value fd 1 refused", map[string]string{writeValueFDEnv: "1"}, func(db string) []string {
			return []string{"--kdbx-path", db, "--field", "Password", "Machine/token"}
		}, readExitUsage},
		{"value fd equal to passphrase fd refused", map[string]string{writeValueFDEnv: "7", passphraseFDEnv: "7"}, func(db string) []string {
			return []string{"--kdbx-path", db, "--field", "Password", "Machine/token"}
		}, readExitUsage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := createReadCLITestDB(t)
			if code, stderr := runWrite(t, "new-secret", tc.env, tc.argv(dbPath)); code != tc.wantEC {
				t.Fatalf("exit = %d (%s); want %d", code, stderr, tc.wantEC)
			}
			if _, got := readBack(t, dbPath, "Machine/token", "Password"); got != readTestSecret {
				t.Errorf("a failed write changed Password to %q", got)
			}
		})
	}
}

// TestWriteMachineCreate: --create makes a missing entry with only the named
// field set; without it the entry stays absent (exit 4, covered above).
func TestWriteMachineCreate(t *testing.T) {
	dbPath := createReadCLITestDB(t)
	argv := []string{"--kdbx-path", dbPath, "--field", "UserName", "--create", "New/Group/login"}
	if code, stderr := runWrite(t, "bob\n", nil, argv); code != 0 {
		t.Fatalf("write --create exit = %d (%s)", code, stderr)
	}
	if code, got := readBack(t, dbPath, "New/Group/login", "UserName"); code != 0 || got != "bob" {
		t.Errorf("UserName = %q (exit %d); want bob", got, code)
	}
	if code, got := readBack(t, dbPath, "New/Group/login", "Password"); code != 0 || got != "" {
		t.Errorf("Password of the new entry = %q (exit %d); want empty", got, code)
	}
}

// TestWriteMachineValueFD reads the value from FOOSTORE_WRITE_VALUE_FD, so
// stdin stays free (here it carries something else that must be ignored).
func TestWriteMachineValueFD(t *testing.T) {
	dbPath := createReadCLITestDB(t)
	fd := passphraseFD(t, "new-secret\n", true)
	env := map[string]string{writeValueFDEnv: strconv.Itoa(fd)}
	if code, stderr := runWrite(t, "from-stdin\n", env, []string{"--kdbx-path", dbPath, "--field", "Password", "Machine/token"}); code != 0 {
		t.Fatalf("exit = %d (%s)", code, stderr)
	}
	if _, got := readBack(t, dbPath, "Machine/token", "Password"); got != "new-secret" {
		t.Errorf("Password = %q; want new-secret", got)
	}
}

// TestMachineWriteArgs pins command detection: write is found after leading
// flags, its word is removed, and anything else is not a write.
func TestMachineWriteArgs(t *testing.T) {
	cases := []struct {
		args    []string
		want    []string
		isWrite bool
		wantErr bool
	}{
		{[]string{"write", "--field", "Password", "X"}, []string{"--field", "Password", "X"}, true, false},
		{[]string{"--kdbx-path", "p", "write", "X"}, []string{"--kdbx-path", "p", "X"}, true, false},
		{[]string{"--field", "Password", "write", "X"}, []string{"--field", "Password", "X"}, true, false},
		{[]string{"--kdbx-path", "write", "X"}, nil, true, true},
		{[]string{"read", "write"}, nil, false, false},
		{[]string{"rm", "x"}, nil, false, false},
	}
	for _, tc := range cases {
		got, isWrite, err := MachineWriteArgs(tc.args)
		if isWrite != tc.isWrite || (err != nil) != tc.wantErr || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("MachineWriteArgs(%q) = %q, %v, %v; want %q, %v, err %v", tc.args, got, isWrite, err, tc.want, tc.isWrite, tc.wantErr)
		}
	}
}

// TestInteractiveWriteDispatchIsNeverSuccess mirrors the read guard.
func TestInteractiveWriteDispatchIsNeverSuccess(t *testing.T) {
	code, _, handled := (&CLI{}).dispatchSimple(context.Background(), []string{"write", "x"}, "write")
	if !handled || code != readExitUsage {
		t.Fatalf("write in the interactive CLI = %d, handled %v; want usage", code, handled)
	}
}
