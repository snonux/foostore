package clipboard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// ClearHelperArg is the hidden first argument that turns the foostore binary
// into the clipboard auto-clear helper (see RunClearHelper). The binary
// re-executes itself because a one-shot `foostore paste` exits long before
// the delay is over.
const ClearHelperArg = "__clipboard-clear"

// clearJob is what the parent hands the helper on stdin. The secret itself is
// never passed: only its SHA-256, so it appears in neither argv nor the
// environment of the lingering helper.
type clearJob struct {
	AfterMillis int64    `json:"after_ms"`
	SHA256      string   `json:"sha256"`
	Read        []string `json:"read"`
	Clear       []string `json:"clear"`
}

// scheduleClear starts the detached helper that clears the clipboard after
// the delay, provided it still holds value by then.
func scheduleClear(copyArgv []string, value string, after time.Duration) error {
	t := toolsByName[filepath.Base(copyArgv[0])]
	sum := sha256.Sum256([]byte(value))
	job, err := json.Marshal(clearJob{
		AfterMillis: after.Milliseconds(),
		SHA256:      hex.EncodeToString(sum[:]),
		Read:        t.read,
		Clear:       t.clear,
	})
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locating own binary: %w", err)
	}
	helper := exec.Command(self, ClearHelperArg) //nolint:gosec // re-exec of this binary
	helper.Stdin = bytes.NewReader(job)
	detach(helper)
	if err := helper.Start(); err != nil {
		return err
	}
	// Not waited for: it outlives this process by design.
	return helper.Process.Release()
}

// RunClearHelper is the body of the hidden helper process: it reads a
// clearJob from in, sleeps, and clears the clipboard only if its content
// still hashes to the copied value (so something the user copied meanwhile is
// left alone). It returns a process exit code.
func RunClearHelper(in io.Reader) int {
	var job clearJob
	if err := json.NewDecoder(in).Decode(&job); err != nil || len(job.Read) == 0 || len(job.Clear) == 0 {
		return 2
	}
	time.Sleep(time.Duration(job.AfterMillis) * time.Millisecond)

	current, err := exec.Command(job.Read[0], job.Read[1:]...).Output() //nolint:gosec // from toolsByName
	if err != nil {
		return 1
	}
	sum := sha256.Sum256(current)
	if hex.EncodeToString(sum[:]) != job.SHA256 {
		return 0
	}
	if err := exec.Command(job.Clear[0], job.Clear[1:]...).Run(); err != nil { //nolint:gosec // from toolsByName
		return 1
	}
	return 0
}
