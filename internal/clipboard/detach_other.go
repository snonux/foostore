//go:build !unix

package clipboard

import "os/exec"

// detach is a no-op where sessions do not exist; the helper is still started
// as an independent process.
func detach(_ *exec.Cmd) {}
