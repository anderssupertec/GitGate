package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/health"
)

func writeTestConfig(t *testing.T) (string, string) {
	t.Helper()

	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	configPath := filepath.Join(dir, "gitgate.yaml")

	config := fmt.Sprintf(`
server:
  id: "123e4567-e89b-42d3-a456-426614174000"

github:
  repository: "example/GitGateControl"
  branch: "main"
  poll_interval: "30s"

access:
  global_max_ttl: "24h"

firewall:
  mode: "preserve"

state:
  path: %s
`, strconv.Quote(statePath))

	if err := os.WriteFile(
		configPath,
		[]byte(strings.TrimSpace(config)+"\n"),
		0600,
	); err != nil {
		t.Fatalf("write test configuration: %v", err)
	}

	return configPath, statePath
}

func TestRunHealthyGitGate(t *testing.T) {
	configPath, statePath := writeTestConfig(t)

	now := time.Now().UTC()

	if err := health.WriteProcessHeartbeat(
		statePath,
		now,
		os.Getpid(),
	); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}

	err := run([]string{
		"-config",
		configPath,
	})

	if err != nil {
		t.Fatalf("run() error = %v", err)
	}
}

func TestRunUnhealthyWhenHeartbeatIsMissing(t *testing.T) {
	configPath, _ := writeTestConfig(t)

	err := run([]string{
		"-config",
		configPath,
	})

	if err == nil {
		t.Fatal("run() error = nil, want heartbeat error")
	}

	if !strings.Contains(err.Error(), "read GitGate heartbeat") {
		t.Errorf(
			"run() error = %q, want heartbeat read error",
			err,
		)
	}
}

func TestRunRejectsNegativeMaxAge(t *testing.T) {
	configPath, _ := writeTestConfig(t)

	err := run([]string{
		"-config",
		configPath,
		"-max-age",
		"-1s",
	})

	if err == nil {
		t.Fatal("run() error = nil, want negative max-age error")
	}

	if !strings.Contains(err.Error(), "must not be negative") {
		t.Errorf("run() error = %q, want negative max-age error", err)
	}
}

func TestRunRejectsUnexpectedArguments(t *testing.T) {
	configPath, _ := writeTestConfig(t)

	err := run([]string{
		"-config",
		configPath,
		"unexpected",
	})

	if err == nil {
		t.Fatal("run() error = nil, want unexpected arguments error")
	}

	if !strings.Contains(err.Error(), "unexpected arguments") {
		t.Errorf("run() error = %q, want unexpected arguments error", err)
	}
}

func TestRunRejectsMissingConfig(t *testing.T) {
	err := run([]string{
		"-config",
		filepath.Join(t.TempDir(), "missing.yaml"),
	})

	if err == nil {
		t.Fatal("run() error = nil, want configuration error")
	}

	if !strings.Contains(err.Error(), "load configuration") {
		t.Errorf("run() error = %q, want configuration error", err)
	}
}

func TestRunWatchPerformsInitialCheckAndStopsOnCancellation(t *testing.T) {
	configPath, statePath := writeTestConfig(t)

	if err := health.WriteProcessHeartbeat(
		statePath,
		time.Now().UTC(),
		os.Getpid(),
	); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := runWithContext(ctx, []string{
		"-config",
		configPath,
		"-watch",
	})

	if err != nil {
		t.Fatalf("runWithContext() error = %v", err)
	}
}

func TestRunWatchRejectsNonPositiveInterval(t *testing.T) {
	configPath, _ := writeTestConfig(t)

	err := run([]string{
		"-config",
		configPath,
		"-watch",
		"-interval",
		"-1s",
	})

	if err == nil {
		t.Fatal("run() error = nil, want invalid interval error")
	}

	if !strings.Contains(err.Error(), "monitoring interval") {
		t.Errorf(
			"run() error = %q, want monitoring interval error",
			err,
		)
	}
}
