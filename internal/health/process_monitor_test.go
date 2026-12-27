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

	if err := WriteProcessHeartbeat(
		statePath,
		now,
		currentProcessID(),
	); err != nil {
		t.Fatalf("WriteProcessHeartbeat() error = %v", err)
	}

	report, err := CheckGitGate(statePath, now, time.Minute)
	if err != nil {
		t.Fatalf("CheckGitGate() error = %v", err)
	}

	if report.State != StateHealthy {
		t.Errorf("State = %q, want %q", report.State, StateHealthy)
	}

	if !report.ProcessChecked || !report.ProcessExists {
		t.Error("expected existing process to be reported")
	}

	if !report.ProcessIdentityChecked {
		t.Error("ProcessIdentityChecked = false, want true")
	}

	if !report.ProcessIdentityMatches {
		t.Error("ProcessIdentityMatches = false, want true")
	}
}

func TestCheckGitGateWithMissingProcess(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	now := time.Now().UTC()

	if err := writeHeartbeat(statePath, Heartbeat{
		Timestamp:       now,
		PID:             2147483647,
		ProcessIdentity: "test:12345",
	}); err != nil {
		t.Fatalf("writeHeartbeat() error = %v", err)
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

func TestCheckGitGateDetectsProcessIdentityMismatch(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	now := time.Now().UTC()

	if err := writeHeartbeat(statePath, Heartbeat{
		Timestamp:       now,
		PID:             currentProcessID(),
		ProcessIdentity: "incorrect-process-identity",
	}); err != nil {
		t.Fatalf("writeHeartbeat() error = %v", err)
	}

	report, err := CheckGitGate(statePath, now, time.Minute)
	if err != nil {
		t.Fatalf("CheckGitGate() error = %v", err)
	}

	if report.State != StateUnhealthy {
		t.Errorf("State = %q, want %q", report.State, StateUnhealthy)
	}

	if !report.ProcessChecked || !report.ProcessExists {
		t.Error("expected recorded PID to exist")
	}

	if !report.ProcessIdentityChecked {
		t.Error("ProcessIdentityChecked = false, want true")
	}

	if report.ProcessIdentityMatches {
		t.Error("ProcessIdentityMatches = true, want false")
	}

	if !strings.Contains(report.Reason, "identity mismatch") {
		t.Errorf("Reason = %q, want identity mismatch explanation", report.Reason)
	}
}

func TestCheckGitGateWithStaleHeartbeatAndExistingPID(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	now := time.Now().UTC()

	if err := WriteProcessHeartbeat(
		statePath,
		now.Add(-2*time.Minute),
		currentProcessID(),
	); err != nil {
		t.Fatalf("WriteProcessHeartbeat() error = %v", err)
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

	if !report.ProcessIdentityChecked || !report.ProcessIdentityMatches {
		t.Error("expected process identity to be verified")
	}

	if !strings.Contains(report.Reason, "heartbeat is stale") {
		t.Errorf("Reason = %q, want stale heartbeat explanation", report.Reason)
	}
}

func TestCheckGitGateWithMissingProcessIdentity(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	now := time.Now().UTC()

	if err := WriteHeartbeat(
		statePath,
		now,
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

	if !strings.Contains(report.Reason, "does not contain a process identity") {
		t.Errorf("Reason = %q, want missing identity explanation", report.Reason)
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
