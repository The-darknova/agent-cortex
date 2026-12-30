//go:build !unix

package execproxy

import "os/exec"

func exitedSignalCode(err *exec.ExitError) (int, bool) {
	return 0, false
}

func setupChildProcessGroup(cmd *exec.Cmd) {}
