package health

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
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

func TestWriteAndReadHeartbeatAtCustomPath(t *testing.T) {
	heartbeatPath := filepath.Join(
		t.TempDir(),
		"health",
		"heartbeat.json",
	)
	expectedTime := time.Date(
		2026, 12, 27, 12, 30, 45, 123456789, time.FixedZone("test", 3*60*60),
	)

	if err := WriteHeartbeatAt(heartbeatPath, expectedTime, 1234); err != nil {
		t.Fatalf("WriteHeartbeatAt() error = %v", err)
	}

	got, err := ReadHeartbeatAt(heartbeatPath)
	if err != nil {
		t.Fatalf("ReadHeartbeatAt() error = %v", err)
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

	if _, err := os.Stat(heartbeatPath); err != nil {
		t.Fatalf("Stat(custom heartbeat path) error = %v", err)
	}
}

func TestWriteAndReadProcessHeartbeatAt(t *testing.T) {
	heartbeatPath := filepath.Join(
		t.TempDir(),
		"health",
		"heartbeat.json",
	)
	now := time.Now().UTC()
	pid := os.Getpid()

	if err := WriteProcessHeartbeatAt(heartbeatPath, now, pid); err != nil {
		t.Fatalf("WriteProcessHeartbeatAt() error = %v", err)
	}

	got, err := ReadHeartbeatAt(heartbeatPath)
	if err != nil {
		t.Fatalf("ReadHeartbeatAt() error = %v", err)
	}

	if got.PID != pid {
		t.Errorf("PID = %d, want %d", got.PID, pid)
	}

	if got.ProcessIdentity == "" {
		t.Error("ProcessIdentity is empty, want a process identity")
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

func TestWriteHeartbeatAtRejectsInvalidArguments(t *testing.T) {
	now := time.Now()

	tests := []struct {
		name          string
		heartbeatPath string
		at            time.Time
		pid           int
	}{
		{
			name:          "empty heartbeat path",
			heartbeatPath: "",
			at:            now,
			pid:           1234,
		},
		{
			name:          "zero timestamp",
			heartbeatPath: filepath.Join(t.TempDir(), "heartbeat.json"),
			at:            time.Time{},
			pid:           1234,
		},
		{
			name:          "invalid process ID",
			heartbeatPath: filepath.Join(t.TempDir(), "heartbeat.json"),
			at:            now,
			pid:           0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := WriteHeartbeatAt(
				tt.heartbeatPath,
				tt.at,
				tt.pid,
			); err == nil {
				t.Fatal("WriteHeartbeatAt() error = nil, want error")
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

func TestReadHeartbeatAtRejectsInvalidArguments(t *testing.T) {
	if _, err := ReadHeartbeatAt(""); err == nil {
		t.Fatal("ReadHeartbeatAt() error = nil, want error")
	}
}

func TestHeartbeatAtomicReplacementWithConcurrentReaders(t *testing.T) {
	heartbeatPath := filepath.Join(
		t.TempDir(),
		"health",
		"heartbeat.json",
	)

	initialTime := time.Date(
		2026, 12, 28, 10, 0, 0, 0, time.UTC,
	)

	if err := WriteHeartbeatAt(heartbeatPath, initialTime, 1000); err != nil {
		t.Fatalf("initial WriteHeartbeatAt() error = %v", err)
	}

	const (
		readerCount = 4
		writeCount  = 100
	)

	start := make(chan struct{})
	ready := make(chan struct{}, readerCount)
	done := make(chan struct{})
	errors := make(chan error, readerCount)

	var readers sync.WaitGroup

	for reader := 0; reader < readerCount; reader++ {
		readers.Add(1)

		go func() {
			defer readers.Done()

			<-start
			ready <- struct{}{}

			for {
				select {
				case <-done:
					return
				default:
				}

				heartbeat, err := ReadHeartbeatAt(heartbeatPath)
				if err != nil {
					errors <- fmt.Errorf("ReadHeartbeatAt() error = %w", err)
					return
				}

				if heartbeat.Timestamp.IsZero() {
					errors <- fmt.Errorf("reader observed zero timestamp")
					return
				}

				if heartbeat.PID <= 0 {
					errors <- fmt.Errorf(
						"reader observed invalid PID: %d",
						heartbeat.PID,
					)
					return
				}
			}
		}()
	}

	close(start)

	for reader := 0; reader < readerCount; reader++ {
		<-ready
	}

	for i := 0; i < writeCount; i++ {
		at := initialTime.Add(time.Duration(i+1) * time.Second)

		if err := WriteHeartbeatAt(heartbeatPath, at, 1000+i); err != nil {
			close(done)
			readers.Wait()
			t.Fatalf("WriteHeartbeatAt() iteration %d error = %v", i, err)
		}
	}

	close(done)
	readers.Wait()
	close(errors)

	for err := range errors {
		t.Error(err)
	}

	if _, err := ReadHeartbeatAt(heartbeatPath); err != nil {
		t.Fatalf("final ReadHeartbeatAt() error = %v", err)
	}

	tempFiles, err := filepath.Glob(filepath.Join(
		filepath.Dir(heartbeatPath),
		".heartbeat-*",
	))
	if err != nil {
		t.Fatalf("Glob() error = %v", err)
	}

	if len(tempFiles) != 0 {
		t.Errorf("temporary heartbeat files remain: %v", tempFiles)
	}
}
