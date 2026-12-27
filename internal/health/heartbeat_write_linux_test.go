//go:build linux

package health

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriteHeartbeatRejectsIntermediateSymlink(t *testing.T) {
	root := t.TempDir()
	realDirectory := filepath.Join(root, "real")
	linkDirectory := filepath.Join(root, "linked")

	if err := os.Mkdir(realDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDirectory, linkDirectory); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	heartbeatPath := filepath.Join(
		linkDirectory,
		"nested",
		"heartbeat.json",
	)

	err := WriteHeartbeatAt(
		heartbeatPath,
		time.Now().UTC(),
		os.Getpid(),
	)
	if err == nil {
		t.Fatal("WriteHeartbeatAt() succeeded through an intermediate symlink")
	}

	if _, err := os.Stat(filepath.Join(realDirectory, "nested")); !os.IsNotExist(err) {
		t.Fatalf("unexpected directory created through symlink: %v", err)
	}
}

func TestWriteHeartbeatRejectsTargetSymlink(t *testing.T) {
	directory := t.TempDir()
	outsidePath := filepath.Join(t.TempDir(), "outside.json")
	targetPath := filepath.Join(directory, "heartbeat.json")

	const original = "do not replace"

	if err := os.WriteFile(outsidePath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePath, targetPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	err := WriteHeartbeatAt(
		targetPath,
		time.Now().UTC(),
		os.Getpid(),
	)
	if err == nil {
		t.Fatal("WriteHeartbeatAt() accepted a symlink target")
	}

	got, err := os.ReadFile(outsidePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != original {
		t.Fatalf("outside file changed: got %q, want %q", got, original)
	}

	info, err := os.Lstat(targetPath)
	if err != nil {
		t.Fatalf("target symlink disappeared: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("target is no longer a symlink")
	}
}

func TestWriteHeartbeatRejectsDirectoryTarget(t *testing.T) {
	directory := t.TempDir()
	targetPath := filepath.Join(directory, "heartbeat.json")

	if err := os.Mkdir(targetPath, 0700); err != nil {
		t.Fatal(err)
	}

	err := WriteHeartbeatAt(
		targetPath,
		time.Now().UTC(),
		os.Getpid(),
	)
	if err == nil {
		t.Fatal("WriteHeartbeatAt() accepted a directory target")
	}

	info, err := os.Stat(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatal("target directory was unexpectedly replaced")
	}
}

func TestWriteHeartbeatWithoutCreateDirectory(t *testing.T) {
	heartbeatPath := filepath.Join(
		t.TempDir(),
		"missing",
		"heartbeat.json",
	)

	err := writeHeartbeatAtWithPermissions(
		heartbeatPath,
		Heartbeat{
			Timestamp: time.Now().UTC(),
			PID:       os.Getpid(),
		},
		setHeartbeatFilePermissions,
		false,
	)
	if err == nil {
		t.Fatal("write succeeded without a prepared directory")
	}

	if _, err := os.Stat(filepath.Dir(heartbeatPath)); !os.IsNotExist(err) {
		t.Fatalf("missing directory was unexpectedly created: %v", err)
	}
}
