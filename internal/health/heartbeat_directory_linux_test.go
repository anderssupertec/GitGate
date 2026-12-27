//go:build linux

package health

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrepareHeartbeatDirectoryForReaderGroup(t *testing.T) {
	parent := t.TempDir()
	path := filepath.Join(parent, "health")

	if err := PrepareHeartbeatDirectoryForReaderGroup(
		path,
		uint32(os.Getgid()),
	); err != nil {
		t.Fatalf("PrepareHeartbeatDirectoryForReaderGroup() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}

	if !info.IsDir() {
		t.Fatal("heartbeat path is not a directory")
	}

	if got, want := info.Mode().Perm(), os.FileMode(0750); got != want {
		t.Errorf("directory permissions = %04o, want %04o", got, want)
	}

	stat, ok := info.Sys().(*unix.Stat_t)
	if !ok {
		t.Fatal("directory ownership information is unavailable")
	}

	if got, want := stat.Gid, uint32(os.Getgid()); got != want {
		t.Errorf("directory GID = %d, want %d", got, want)
	}

	if info.Mode()&os.ModeSetgid == 0 {
		t.Error("directory setgid bit is not set")
	}
}

func TestPrepareHeartbeatDirectoryForReaderGroupRejectsSymlink(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	link := filepath.Join(parent, "health-link")

	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if err := PrepareHeartbeatDirectoryForReaderGroup(
		link,
		uint32(os.Getgid()),
	); err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderGroup() error = nil, want symlink rejection")
	}
}

func TestPrepareHeartbeatDirectoryForReaderGroupDoesNotModifyParent(t *testing.T) {
	parent := t.TempDir()

	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}

	before, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(parent, "health")

	if err := PrepareHeartbeatDirectoryForReaderGroup(
		path,
		uint32(os.Getgid()),
	); err != nil {
		t.Fatalf("PrepareHeartbeatDirectoryForReaderGroup() error = %v", err)
	}

	after, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}

	if before.Mode().Perm() != after.Mode().Perm() {
		t.Errorf(
			"parent permissions changed: before %04o, after %04o",
			before.Mode().Perm(),
			after.Mode().Perm(),
		)
	}
}
