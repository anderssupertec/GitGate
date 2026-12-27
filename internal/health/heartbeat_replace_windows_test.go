//go:build windows

package health

import (
	"path/filepath"
	"testing"
	"time"
)

func TestHeartbeatReplacementWithoutReaders(t *testing.T) {
	heartbeatPath := filepath.Join(t.TempDir(), "heartbeat.json")

	firstTime := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	secondTime := firstTime.Add(time.Second)

	if err := WriteHeartbeatAt(heartbeatPath, firstTime, 1001); err != nil {
		t.Fatalf("first WriteHeartbeatAt() error = %v", err)
	}

	if _, err := ReadHeartbeatAt(heartbeatPath); err != nil {
		t.Fatalf("ReadHeartbeatAt() after first write error = %v", err)
	}

	if err := WriteHeartbeatAt(heartbeatPath, secondTime, 1002); err != nil {
		t.Fatalf("second WriteHeartbeatAt() error = %v", err)
	}

	heartbeat, err := ReadHeartbeatAt(heartbeatPath)
	if err != nil {
		t.Fatalf("ReadHeartbeatAt() after second write error = %v", err)
	}

	if heartbeat.PID != 1002 {
		t.Errorf("PID = %d, want 1002", heartbeat.PID)
	}

	if !heartbeat.Timestamp.Equal(secondTime) {
		t.Errorf("Timestamp = %v, want %v", heartbeat.Timestamp, secondTime)
	}
}
