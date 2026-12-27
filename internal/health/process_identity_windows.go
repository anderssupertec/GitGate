//go:build windows

package health

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// ProcessIdentity returns a stable identity for the lifetime of a Windows process.
// The process creation FILETIME prevents PID reuse from being mistaken
// for the original process.
func ProcessIdentity(pid int) (string, error) {
	if pid <= 0 {
		return "", errors.New("process ID must be greater than zero")
	}

	if uint64(pid) > uint64(^uint32(0)) {
		return "", errors.New("process ID exceeds Windows PID range")
	}

	handle, err := windows.OpenProcess(
		windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false,
		uint32(pid),
	)
	if err != nil {
		return "", fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(handle)

	var (
		creationTime windows.Filetime
		exitTime     windows.Filetime
		kernelTime   windows.Filetime
		userTime     windows.Filetime
	)

	if err := windows.GetProcessTimes(
		handle,
		&creationTime,
		&exitTime,
		&kernelTime,
		&userTime,
	); err != nil {
		return "", fmt.Errorf("get process %d creation time: %w", pid, err)
	}

	value := uint64(creationTime.HighDateTime)<<32 |
		uint64(creationTime.LowDateTime)

	return fmt.Sprintf("windows:%d", value), nil
}
