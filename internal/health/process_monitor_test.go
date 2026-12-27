package health

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckGitGateWithCurrentProcess(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	now := time.Now().UTC()

	if err := WriteHeartbeat(statePath, now, currentProcessID()); err != nil {
		t.Fatalf("WriteHeartbeat() error = %v", err)
	}

	report, err := CheckGitGate(statePath, now, time.Minute)
	if err != nil {
		t.Fatalf("CheckGitGate() error = %v", err)
	}

	if report.State != StateHealthy {
		t.Errorf("State = %q, want %q", report.State, StateHealthy)
	}

	if !report.ProcessChecked {
		t.Error("ProcessChecked = false, want true")
	}

	if !report.ProcessExists {
		t.Error("ProcessExists = false, want true")
	}
}

func TestCheckGitGateWithMissingProcess(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	now := time.Now().UTC()

	if err := WriteHeartbeat(statePath, now, 2147483647); err != nil {
		t.Fatalf("WriteHeartbeat() error = %v", err)
	}

	report, err := CheckGitGate(statePath, now, time.Minute)
	if err != nil {
		t.Fatalf("CheckGitGate() error = %v", err)
	}

	if report.State != StateUnhealthy {
		t.Errorf("State = %q, want %q", report.State, StateUnhealthy)
	}

	if !report.ProcessChecked {
		t.Error("ProcessChecked = false, want true")
	}

	if report.ProcessExists {
		t.Error("ProcessExists = true, want false")
	}

	if !strings.Contains(report.Reason, "does not exist") {
		t.Errorf("Reason = %q, want missing process explanation", report.Reason)
	}
}

func TestCheckGitGateWithStaleHeartbeatAndExistingPID(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	now := time.Now().UTC()

	if err := WriteHeartbeat(
		statePath,
		now.Add(-2*time.Minute),
		currentProcessID(),
	); err != nil {
		t.Fatalf("WriteHeartbeat() error = %v", err)
	}

	report, err := CheckGitGate(statePath, now, time.Minute)
	if err != nil {
		t.Fatalf("CheckGitGate() error = %v", err)
	}

	if report.State != StateUnhealthy {
		t.Errorf("State = %q, want %q", report.State, StateUnhealthy)
	}

	if !report.ProcessChecked || !report.ProcessExists {
		t.Error("expected existing process to be reported")
	}

	if !strings.Contains(report.Reason, "identity is not verified") {
		t.Errorf("Reason = %q, want identity warning", report.Reason)
	}
}

func TestCheckGitGateReportsMissingHeartbeat(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")

	report, err := CheckGitGate(statePath, time.Now(), time.Minute)
	if err == nil {
		t.Fatal("CheckGitGate() error = nil, want error")
	}

	if report.State != StateUnhealthy {
		t.Errorf("State = %q, want %q", report.State, StateUnhealthy)
	}

	if report.ProcessChecked {
		t.Error("ProcessChecked = true, want false")
	}
}
