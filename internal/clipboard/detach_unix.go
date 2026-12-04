//go:build unix

package clipboard

import (
	"os/exec"
	"syscall"
)

// detach puts the helper in its own session so a Ctrl-C in the terminal (or
// the terminal closing) does not kill it before it cleared the clipboard.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
