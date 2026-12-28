package health

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestCheckGitGateAtUsesExactHeartbeatPath(t *testing.T) {
	heartbeatPath := filepath.Join(t.TempDir(), "custom-heartbeat.json")
	now := time.Now().UTC()

	if err := WriteProcessHeartbeatAt(
		heartbeatPath,
		now,
		currentProcessID(),
	); err != nil {
		t.Fatalf("WriteProcessHeartbeatAt() error = %v", err)
	}

	report, err := CheckGitGateAt(heartbeatPath, now, time.Minute)
	if err != nil {
		t.Fatalf("CheckGitGateAt() error = %v", err)
	}

	if report.State != StateHealthy {
		t.Errorf("State = %q, want %q", report.State, StateHealthy)
	}
}

func TestCheckGitGateAtDoesNotAppendHeartbeatSuffix(t *testing.T) {
	heartbeatPath := filepath.Join(t.TempDir(), "custom-heartbeat.json")

	if err := WriteProcessHeartbeatAt(
		heartbeatPath,
		time.Now().UTC(),
		currentProcessID(),
	); err != nil {
		t.Fatalf("WriteProcessHeartbeatAt() error = %v", err)
	}

	if _, err := ReadHeartbeatAt(heartbeatPath + ".heartbeat"); err == nil {
		t.Fatal("unexpected heartbeat file with appended suffix exists")
	}

	report, err := CheckGitGateAt(
		heartbeatPath,
		time.Now().UTC(),
		time.Minute,
	)
	if err != nil {
		t.Fatalf("CheckGitGateAt() error = %v", err)
	}

	if report.State != StateHealthy {
		t.Errorf("State = %q, want %q", report.State, StateHealthy)
	}
}

func TestRunMonitorAtUsesExactHeartbeatPath(t *testing.T) {
	heartbeatPath := filepath.Join(t.TempDir(), "custom-heartbeat.json")

	if err := WriteProcessHeartbeatAt(
		heartbeatPath,
		time.Now().UTC(),
		currentProcessID(),
	); err != nil {
		t.Fatalf("WriteProcessHeartbeatAt() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	var checks int

	err := RunMonitorAt(
		ctx,
		heartbeatPath,
		time.Minute,
		time.Hour,
		func(report Report, checkErr error) {
			checks++

			if checkErr != nil {
				t.Errorf("monitor check error = %v", checkErr)
			}

			if report.State != StateHealthy {
				t.Errorf("State = %q, want %q", report.State, StateHealthy)
			}

			cancel()
		},
	)
	if err != nil {
		t.Fatalf("RunMonitorAt() error = %v", err)
	}

	if checks != 1 {
		t.Errorf("check count = %d, want 1", checks)
	}
}
