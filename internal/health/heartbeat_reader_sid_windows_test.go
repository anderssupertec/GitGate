//go:build windows

package health

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

const testHeartbeatReaderSID = "S-1-5-21-111111111-222222222-333333333-4444"

func readHeartbeatDACL(t *testing.T, path string) string {
	t.Helper()

	descriptor, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q) error = %v", path, err)
	}

	return descriptor.String()
}

func assertHeartbeatDACLContains(t *testing.T, description string, dacl string) {
	t.Helper()

	for _, expected := range []string{
		testHeartbeatReaderSID,
		"SY",
		"BA",
		"D:P",
	} {
		if !strings.Contains(dacl, expected) {
			t.Errorf(
				"%s DACL does not contain %q: %s",
				description,
				expected,
				dacl,
			)
		}
	}
}

func TestPrepareHeartbeatDirectoryForReaderSID(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}

	if err := os.WriteFile(
		heartbeatPath,
		[]byte(`{"existing":true}`),
		0600,
	); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	); err != nil {
		t.Fatalf("PrepareHeartbeatDirectoryForReaderSID() error = %v", err)
	}

	directoryDACL := readHeartbeatDACL(t, directory)
	assertHeartbeatDACLContains(t, "directory", directoryDACL)

	fileDACL := readHeartbeatDACL(t, heartbeatPath)
	assertHeartbeatDACLContains(t, "heartbeat file", fileDACL)
}

func TestPrepareHeartbeatDirectoryForReaderSIDDoesNotCreateParents(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "missing-parent")
	directory := filepath.Join(parent, "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	)
	if err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderSID() error = nil, want error")
	}

	if _, err := os.Lstat(parent); !os.IsNotExist(err) {
		t.Errorf("parent directory unexpectedly exists or cannot be inspected: %v", err)
	}
}

func TestPrepareHeartbeatDirectoryForReaderSIDRejectsReaderWriterSID(t *testing.T) {
	writerSID, err := currentHeartbeatWriterSID()
	if err != nil {
		t.Fatalf("currentHeartbeatWriterSID() error = %v", err)
	}

	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	err = PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		writerSID.String(),
	)
	if err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderSID() error = nil, want error")
	}
}

func TestSetHeartbeatFilePermissionsForReaderSID(t *testing.T) {
	directory := t.TempDir()

	file, err := os.CreateTemp(directory, ".heartbeat-*")
	if err != nil {
		t.Fatalf("CreateTemp() error = %v", err)
	}
	defer file.Close()

	if err := setHeartbeatFilePermissionsForReaderSID(
		file,
		testHeartbeatReaderSID,
	); err != nil {
		t.Fatalf("setHeartbeatFilePermissionsForReaderSID() error = %v", err)
	}

	dacl := readHeartbeatDACL(t, file.Name())
	assertHeartbeatDACLContains(t, "temporary heartbeat", dacl)
}

func TestPrepareHeartbeatDirectoryForReaderSIDRejectsNonDirectChild(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "nested", "heartbeat.json")

	err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	)
	if err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderSID() error = nil, want error")
	}
}
