package health

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestWriteAndReadHeartbeat(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	expectedTime := time.Date(
		2026, 12, 27, 12, 30, 45, 123456789, time.FixedZone("test", 3*60*60),
	)

	if err := WriteHeartbeat(statePath, expectedTime, 1234); err != nil {
		t.Fatalf("WriteHeartbeat() error = %v", err)
	}

	got, err := ReadHeartbeat(statePath)
	if err != nil {
		t.Fatalf("ReadHeartbeat() error = %v", err)
	}

	if !got.Timestamp.Equal(expectedTime) {
		t.Errorf(
			"Timestamp = %v, want %v",
			got.Timestamp,
			expectedTime,
		)
	}

	if got.Timestamp.Location() != time.UTC {
		t.Errorf("Timestamp location = %v, want UTC", got.Timestamp.Location())
	}

	if got.PID != 1234 {
		t.Errorf("PID = %d, want 1234", got.PID)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(HeartbeatPath(statePath))
		if err != nil {
			t.Fatalf("Stat() error = %v", err)
		}

		if info.Mode().Perm() != 0600 {
			t.Errorf(
				"heartbeat permissions = %04o, want 0600",
				info.Mode().Perm(),
			)
		}
	}
}

func TestWriteHeartbeatRejectsInvalidArguments(t *testing.T) {
	now := time.Now()

	tests := []struct {
		name      string
		statePath string
		at        time.Time
		pid       int
	}{
		{
			name:      "empty state path",
			statePath: "",
			at:        now,
			pid:       1234,
		},
		{
			name:      "zero timestamp",
			statePath: filepath.Join(t.TempDir(), "state.jsonl"),
			at:        time.Time{},
			pid:       1234,
		},
		{
			name:      "invalid process ID",
			statePath: filepath.Join(t.TempDir(), "state.jsonl"),
			at:        now,
			pid:       0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := WriteHeartbeat(
				tt.statePath,
				tt.at,
				tt.pid,
			); err == nil {
				t.Fatal("WriteHeartbeat() error = nil, want error")
			}
		})
	}
}

func TestReadHeartbeatRejectsMissingFile(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")

	if _, err := ReadHeartbeat(statePath); err == nil {
		t.Fatal("ReadHeartbeat() error = nil, want error")
	}
}

func TestReadHeartbeatRejectsInvalidJSON(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	path := HeartbeatPath(statePath)

	if err := os.WriteFile(path, []byte("{invalid"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := ReadHeartbeat(statePath); err == nil {
		t.Fatal("ReadHeartbeat() error = nil, want error")
	}
}
