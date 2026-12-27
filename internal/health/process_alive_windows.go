//go:build windows

package health

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// ProcessExists reports whether a process with the specified PID exists.
func ProcessExists(pid int) (bool, error) {
	if pid <= 0 {
		return false, errors.New("process ID must be greater than zero")
	}

	if uint64(pid) > uint64(^uint32(0)) {
		return false, errors.New("process ID exceeds Windows PID range")
	}

	handle, err := windows.OpenProcess(
		windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false,
		uint32(pid),
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return false, nil
		}

		return false, fmt.Errorf("open process %d: %w", pid, err)
	}

	if err := windows.CloseHandle(handle); err != nil {
		return false, fmt.Errorf("close process handle %d: %w", pid, err)
	}

	return true, nil
}
