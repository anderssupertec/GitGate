
 //go:build linux

package health

import (
	"os"
	"path/filepath"
	"testing"

        "golang.org/x/sys/unix"
)

func TestOpenHeartbeatDirectoryPath(t *testing.T) {
	root := t.TempDir()

	nested := filepath.Join(root, "one", "two")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}

	fd, err := openHeartbeatDirectoryPath(nested)
	if err != nil {
		t.Fatalf("openHeartbeatDirectoryPath() error = %v", err)
	}
	defer closeHeartbeatTestFD(t, fd)
}

func TestOpenHeartbeatDirectoryPathRejectsIntermediateSymlink(t *testing.T) {
	root := t.TempDir()

	target := filepath.Join(root, "target")
	if err := os.MkdirAll(filepath.Join(target, "nested"), 0700); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(root, "linked")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(link, "nested")

	fd, err := openHeartbeatDirectoryPath(path)
	if err == nil {
		closeHeartbeatTestFD(t, fd)
		t.Fatal("openHeartbeatDirectoryPath() error = nil, want symlink rejection")
	}
}

func TestPrepareHeartbeatDirectoryForReaderGroupRejectsIntermediateSymlink(
	t *testing.T,
) {
	root := t.TempDir()

	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(root, "linked")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	directory := filepath.Join(link, "health")

	err := PrepareHeartbeatDirectoryForReaderGroup(
		directory,
		uint32(os.Getgid()),
	)
	if err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderGroup() error = nil, want symlink rejection")
	}

	if _, statErr := os.Lstat(filepath.Join(target, "health")); !os.IsNotExist(statErr) {
		t.Errorf("directory was unexpectedly created through symlink: %v", statErr)
	}
}

func closeHeartbeatTestFD(t *testing.T, fd int) {
	t.Helper()

	if err := unixCloseHeartbeatTestFD(fd); err != nil {
		t.Errorf("close directory descriptor: %v", err)
	}
}

func unixCloseHeartbeatTestFD(fd int) error {
	return unix.Close(fd)
}
