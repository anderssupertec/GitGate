package firewall

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestSystemLinuxCommandRunnerRejectsNilContext(t *testing.T) {
	runner := SystemLinuxCommandRunner{}

	_, err := runner.Run(nil, "test-command")
	if err == nil {
		t.Fatal("Run() expected error for nil context")
	}
}

func TestSystemLinuxCommandRunnerRejectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	runner := SystemLinuxCommandRunner{}

	_, err := runner.Run(ctx, "test-command")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf(
			"Run() error = %v, want context.Canceled",
			err,
		)
	}
}

func TestSystemLinuxCommandRunnerRejectsEmptyCommand(t *testing.T) {
	runner := SystemLinuxCommandRunner{}

	_, err := runner.Run(context.Background(), "  ")
	if err == nil {
		t.Fatal("Run() expected error for empty command")
	}
}

func TestSystemLinuxCommandRunnerExecutesCommand(t *testing.T) {
	const expected = "GitGate command runner test"

	runner := SystemLinuxCommandRunner{}

	output, err := runner.Run(
		context.Background(),
		os.Args[0],
		"-test.run=^TestLinuxCommandRunnerHelperProcess$",
		"--",
		expected,
	)

	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if strings.TrimSpace(output) != expected {
		t.Errorf(
			"Run() output = %q, want %q",
			output,
			expected,
		)
	}
}

func TestLinuxCommandRunnerHelperProcess(t *testing.T) {
	if !strings.HasSuffix(os.Args[0], ".test") &&
		!strings.HasSuffix(os.Args[0], ".test.exe") {
		return
	}

	separator := -1
	for i, arg := range os.Args {
		if arg == "--" {
			separator = i
			break
		}
	}

	if separator == -1 || separator+1 >= len(os.Args) {
		return
	}

	_, _ = os.Stdout.WriteString(os.Args[separator+1])
	os.Exit(0)
}

func TestSystemLinuxCommandRunnerReturnsCommandError(t *testing.T) {
	runner := SystemLinuxCommandRunner{}

	_, err := runner.Run(
		context.Background(),
		"gitgate-command-that-does-not-exist",
	)

	if err == nil {
		t.Fatal("Run() expected error for missing command")
	}
}
