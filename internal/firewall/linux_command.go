package firewall

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// LinuxCommandRunner executes Linux firewall utilities.
type LinuxCommandRunner interface {
	LookPath(command string) (string, error)

	Run(
		ctx context.Context,
		command string,
		args ...string,
	) (string, error)
}

// SystemLinuxCommandRunner executes commands using the operating system.
type SystemLinuxCommandRunner struct{}

// LookPath searches for an executable in the system PATH.
func (SystemLinuxCommandRunner) LookPath(
	command string,
) (string, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return "", errors.New("command name is required")
	}

	return exec.LookPath(command)
}

// Run executes a command and returns its combined output.
func (SystemLinuxCommandRunner) Run(
	ctx context.Context,
	command string,
	args ...string,
) (string, error) {
	if ctx == nil {
		return "", errors.New("command context is required")
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}

	command = strings.TrimSpace(command)
	if command == "" {
		return "", errors.New("command name is required")
	}

	cmd := exec.CommandContext(ctx, command, args...)

	output, err := cmd.CombinedOutput()
	if err != nil {
		details := strings.TrimSpace(string(output))

		if details == "" {
			return "", fmt.Errorf(
				"execute %s: %w",
				command,
				err,
			)
		}

		return "", fmt.Errorf(
			"execute %s: %w: %s",
			command,
			err,
			details,
		)
	}

	return string(output), nil
}
