//go:build linux

package health

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestWriteProcessHeartbeatAtWithReaderGroup(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")
	readerGID := uint32(os.Getgid())

	if err := PrepareHeartbeatDirectoryForReaderGroup(directory, readerGID); err != nil {
		t.Fatalf("PrepareHeartbeatDirectoryForReaderGroup() error = %v", err)
	}

	if err := WriteProcessHeartbeatAtWithReaderGroup(
		heartbeatPath,
		time.Now().UTC(),
		os.Getpid(),
		readerGID,
	); err != nil {
		t.Fatalf("WriteProcessHeartbeatAtWithReaderGroup() error = %v", err)
	}

	info, err := os.Stat(heartbeatPath)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}

	if got, want := info.Mode().Perm(), os.FileMode(0640); got != want {
		t.Errorf("heartbeat file permissions = %04o, want %04o", got, want)
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("heartbeat file ownership information is unavailable")
	}

	if stat.Gid != readerGID {
		t.Errorf("heartbeat file GID = %d, want %d", stat.Gid, readerGID)
	}

	heartbeat, err := ReadHeartbeatAt(heartbeatPath)
	if err != nil {
		t.Fatalf("ReadHeartbeatAt() error = %v", err)
	}

	if heartbeat.PID != os.Getpid() {
		t.Errorf("heartbeat PID = %d, want %d", heartbeat.PID, os.Getpid())
	}

	if heartbeat.ProcessIdentity == "" {
		t.Error("heartbeat process identity is empty")
	}
}

func TestWriteProcessHeartbeatAtWithReaderGroupDoesNotCreateDirectory(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "missing")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	err := WriteProcessHeartbeatAtWithReaderGroup(
		heartbeatPath,
		time.Now().UTC(),
		os.Getpid(),
		uint32(os.Getgid()),
	)
	if err == nil {
		t.Fatal("WriteProcessHeartbeatAtWithReaderGroup() error = nil, want error")
	}

	if _, statErr := os.Lstat(directory); !os.IsNotExist(statErr) {
		t.Errorf("heartbeat directory unexpectedly exists or cannot be inspected: %v", statErr)
	}
}
