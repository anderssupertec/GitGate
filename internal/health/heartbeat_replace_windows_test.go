//go:build windows

package health

import (
	"os"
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

func TestHeartbeatWriteCreatesNestedDirectories(t *testing.T) {
	root := t.TempDir()
	heartbeatPath := filepath.Join(
		root,
		"one",
		"two",
		"three",
		"heartbeat.json",
	)

	at := time.Date(2026, 12, 28, 11, 0, 0, 0, time.UTC)

	if err := WriteHeartbeatAt(heartbeatPath, at, 2001); err != nil {
		t.Fatalf("WriteHeartbeatAt() error = %v", err)
	}

	heartbeat, err := ReadHeartbeatAt(heartbeatPath)
	if err != nil {
		t.Fatalf("ReadHeartbeatAt() error = %v", err)
	}

	if heartbeat.PID != 2001 {
		t.Errorf("PID = %d, want 2001", heartbeat.PID)
	}
}

func TestHeartbeatWriteRejectsDirectoryTarget(t *testing.T) {
	root := t.TempDir()
	heartbeatPath := filepath.Join(root, "heartbeat.json")

	if err := os.Mkdir(heartbeatPath, 0700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}

	err := WriteHeartbeatAt(
		heartbeatPath,
		time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		3001,
	)
	if err == nil {
		t.Fatal("WriteHeartbeatAt() error = nil, want directory target rejection")
	}
}

func TestHeartbeatWriteRejectsReparsePointDirectory(t *testing.T) {
	root := t.TempDir()

	target := filepath.Join(root, "target")
	if err := os.MkdirAll(filepath.Join(target, "nested"), 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	junction := filepath.Join(root, "junction")

	if err := os.Symlink(target, junction); err != nil {
		t.Skipf("directory symbolic links are unavailable: %v", err)
	}

	heartbeatPath := filepath.Join(junction, "nested", "heartbeat.json")

	err := WriteHeartbeatAt(
		heartbeatPath,
		time.Date(2026, 12, 28, 13, 0, 0, 0, time.UTC),
		4001,
	)
	if err == nil {
		t.Fatal("WriteHeartbeatAt() error = nil, want reparse-point rejection")
	}
}