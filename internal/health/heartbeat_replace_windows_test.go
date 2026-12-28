//go:build windows

package health

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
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

	if output, err := exec.Command(
		"cmd",
		"/c",
		"mklink",
		"/J",
		junction,
		target,
	).CombinedOutput(); err != nil {
		t.Skipf("cannot create directory junction: %v: %s", err, output)
	}

	t.Cleanup(func() {
		_ = os.Remove(junction)
	})

	heartbeatPath := filepath.Join(junction, "nested", "heartbeat.json")

	err := WriteHeartbeatAt(
		heartbeatPath,
		time.Date(2026, 12, 28, 13, 0, 0, 0, time.UTC),
		4001,
	)
	if err == nil {
		t.Fatal("WriteHeartbeatAt() error = nil, want junction rejection")
	}

	targetHeartbeat := filepath.Join(target, "nested", "heartbeat.json")
	if _, err := os.Lstat(targetHeartbeat); !os.IsNotExist(err) {
		t.Errorf(
			"heartbeat unexpectedly appeared in junction target: Lstat() error = %v",
			err,
		)
	}
}

func TestHeartbeatWriteRejectsFinalFileSymlink(t *testing.T) {
	root := t.TempDir()

	target := filepath.Join(root, "target.json")
	link := filepath.Join(root, "heartbeat.json")

	original := []byte("original target content")

	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatalf("WriteFile() target error = %v", err)
	}

	if err := os.Symlink(target, link); err != nil {
		t.Skipf("file symbolic links are unavailable: %v", err)
	}

	err := WriteHeartbeatAt(
		link,
		time.Date(2026, 12, 28, 14, 0, 0, 0, time.UTC),
		5001,
	)
	if err == nil {
		t.Fatal("WriteHeartbeatAt() error = nil, want file symlink rejection")
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile() target error = %v", err)
	}

	if string(got) != string(original) {
		t.Errorf(
			"symlink target content changed: got %q, want %q",
			got,
			original,
		)
	}
}

func TestHeartbeatAtomicWriteUsesPinnedDirectoryHandle(t *testing.T) {
	root := t.TempDir()

	originalDirectory := filepath.Join(root, "heartbeat")
	movedDirectory := filepath.Join(root, "heartbeat-original")
	attackerDirectory := filepath.Join(root, "attacker")
	junction := originalDirectory

	for _, directory := range []string{
		originalDirectory,
		attackerDirectory,
	} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatalf("Mkdir(%q) error = %v", directory, err)
		}
	}

	directoryHandle, err := openHeartbeatDirectoryPath(originalDirectory)
	if err != nil {
		t.Fatalf("openHeartbeatDirectoryPath() error = %v", err)
	}
	defer windows.CloseHandle(directoryHandle)

	// Move the directory while its handle remains open. The handle must
	// continue to identify the original directory after the path changes.
	if err := os.Rename(originalDirectory, movedDirectory); err != nil {
		t.Fatalf("Rename() original directory error = %v", err)
	}

	// Replace the original path with a junction pointing elsewhere.
	if output, err := exec.Command(
		"cmd",
		"/c",
		"mklink",
		"/J",
		junction,
		attackerDirectory,
	).CombinedOutput(); err != nil {
		t.Skipf("cannot create directory junction: %v: %s", err, output)
	}

	t.Cleanup(func() {
		_ = os.Remove(junction)
	})

	const heartbeatName = "heartbeat.json"
	expectedContent := []byte(`{"pinned":true}`)

	tempName, tempHandle, err := createHeartbeatTemporaryFile(directoryHandle)
	if err != nil {
		t.Fatalf("createHeartbeatTemporaryFile() error = %v", err)
	}

	file := os.NewFile(uintptr(tempHandle), tempName)
	if file == nil {
		_ = deleteHeartbeatFileHandle(tempHandle)
		_ = windows.CloseHandle(tempHandle)
		t.Fatal("os.NewFile() returned nil")
	}

	renamed := false
	defer func() {
		if !renamed {
			_ = deleteHeartbeatFileHandle(tempHandle)
		}
		_ = file.Close()
	}()

	if err := setHeartbeatFilePermissions(file); err != nil {
		t.Fatalf("setHeartbeatFilePermissions() error = %v", err)
	}

	n, err := file.Write(expectedContent)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if n != len(expectedContent) {
		t.Fatalf("Write() wrote %d bytes, want %d", n, len(expectedContent))
	}

	if err := file.Sync(); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}

	if err := renameHeartbeatFileAt(
		tempHandle,
		directoryHandle,
		heartbeatName,
	); err != nil {
		t.Fatalf("renameHeartbeatFileAt() error = %v", err)
	}
	renamed = true

	if err := file.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	movedHeartbeat := filepath.Join(movedDirectory, heartbeatName)

	got, err := os.ReadFile(movedHeartbeat)
	if err != nil {
		t.Fatalf("ReadFile() pinned directory heartbeat error = %v", err)
	}

	if string(got) != string(expectedContent) {
		t.Errorf(
			"pinned directory content = %q, want %q",
			got,
			expectedContent,
		)
	}

	attackerHeartbeat := filepath.Join(attackerDirectory, heartbeatName)

	if _, err := os.Lstat(attackerHeartbeat); !os.IsNotExist(err) {
		t.Errorf(
			"heartbeat unexpectedly appeared in replacement directory: Lstat() error = %v",
			err,
		)
	}
}
