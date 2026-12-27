//go:build linux

package health

import (
	"errors"
	"fmt"
	"syscall"
)

// ProcessExists reports whether a process with the specified PID exists.
func ProcessExists(pid int) (bool, error) {
	if pid <= 0 {
		return false, errors.New("process ID must be greater than zero")
	}

	err := syscall.Kill(pid, 0)
	if err == nil {
		return true, nil
	}

	if errors.Is(err, syscall.ESRCH) {
		return false, nil
	}

	if errors.Is(err, syscall.EPERM) {
		return true, nil
	}

	return false, fmt.Errorf("check process %d: %w", pid, err)
}
