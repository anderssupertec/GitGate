//go:build windows

package health

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestVerifyHeartbeatPathNoReparsePoints(t *testing.T) {
	root := t.TempDir()

	directory := filepath.Join(root, "heartbeat", "nested")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	file := filepath.Join(directory, "heartbeat.json")
	if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if err := verifyHeartbeatPathNoReparsePoints(directory, true); err != nil {
		t.Fatalf("verify directory path error = %v", err)
	}

	if err := verifyHeartbeatPathNoReparsePoints(file, false); err != nil {
		t.Fatalf("verify file path error = %v", err)
	}
}

func TestVerifyHeartbeatPathNoReparsePointsRejectsIntermediateSymlink(
	t *testing.T,
) {
	root := t.TempDir()

	target := filepath.Join(root, "target")
	if err := os.MkdirAll(filepath.Join(target, "nested"), 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	link := filepath.Join(root, "linked")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("directory symbolic links are unavailable: %v", err)
	}

	pathThroughLink := filepath.Join(link, "nested")

	err := verifyHeartbeatPathNoReparsePoints(pathThroughLink, true)
	if err == nil {
		t.Fatal("verifyHeartbeatPathNoReparsePoints() error = nil, want reparse-point rejection")
	}
}

func TestVerifyHeartbeatPathNoReparsePointsRejectsFinalSymlink(
	t *testing.T,
) {
	root := t.TempDir()

	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}

	link := filepath.Join(root, "linked")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("directory symbolic links are unavailable: %v", err)
	}

	err := verifyHeartbeatPathNoReparsePoints(link, true)
	if err == nil {
		t.Fatal("verifyHeartbeatPathNoReparsePoints() error = nil, want reparse-point rejection")
	}
}

func TestVerifyHeartbeatPathNoReparsePointsRejectsIntermediateJunction(
	t *testing.T,
) {
	root := t.TempDir()

	target := filepath.Join(root, "target")
	if err := os.MkdirAll(filepath.Join(target, "nested"), 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	junction := filepath.Join(root, "junction")

	command := exec.Command(
		"cmd",
		"/c",
		"mklink",
		"/J",
		junction,
		target,
	)

	if output, err := command.CombinedOutput(); err != nil {
		t.Skipf(
			"cannot create directory junction: %v: %s",
			err,
			output,
		)
	}

	t.Cleanup(func() {
		_ = os.Remove(junction)
	})

	pathThroughJunction := filepath.Join(junction, "nested")

	err := verifyHeartbeatPathNoReparsePoints(
		pathThroughJunction,
		true,
	)
	if err == nil {
		t.Fatal("verifyHeartbeatPathNoReparsePoints() error = nil, want junction rejection")
	}
}
