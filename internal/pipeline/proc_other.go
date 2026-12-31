//go:build !unix

package pipeline

import "os/exec"

func setupWorkerProcessGroup(cmd *exec.Cmd) {}
