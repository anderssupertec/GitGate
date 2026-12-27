//go:build linux

package health

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ProcessIdentity returns a stable identity for the lifetime of a Linux process.
// The kernel start-time counter from /proc/<pid>/stat prevents PID reuse
// from being mistaken for the original process.
func ProcessIdentity(pid int) (string, error) {
	if pid <= 0 {
		return "", errors.New("process ID must be greater than zero")
	}

	path := fmt.Sprintf("/proc/%d/stat", pid)

	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read process %d stat: %w", pid, err)
	}

	// The command name is enclosed in parentheses and may contain spaces
	// or closing parentheses. The final ')' separates it from the fields.
	stat := string(data)
	closeParen := strings.LastIndex(stat, ")")
	if closeParen < 0 || closeParen+1 >= len(stat) {
		return "", fmt.Errorf("invalid stat data for process %d", pid)
	}

	fields := strings.Fields(stat[closeParen+1:])

	// The remaining fields start with field 3 (state).
	// Process start time is field 22, therefore index 19.
	const startTimeIndex = 19

	if len(fields) <= startTimeIndex {
		return "", fmt.Errorf("incomplete stat data for process %d", pid)
	}

	startTime := fields[startTimeIndex]
	if _, err := strconv.ParseUint(startTime, 10, 64); err != nil {
		return "", fmt.Errorf(
			"invalid start time for process %d: %w",
			pid,
			err,
		)
	}

	return "linux:" + startTime, nil
}
