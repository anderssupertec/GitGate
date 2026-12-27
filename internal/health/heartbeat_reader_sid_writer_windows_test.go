//go:build windows

package health

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteProcessHeartbeatAtWithReaderSIDPreservesACLAfterAtomicReplace(
	t *testing.T,
) {
	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	if err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	); err != nil {
		t.Fatalf("PrepareHeartbeatDirectoryForReaderSID() error = %v", err)
	}

	completedAt := time.Now().UTC().Truncate(time.Second)

	if err := WriteProcessHeartbeatAtWithReaderSID(
		heartbeatPath,
		completedAt,
		os.Getpid(),
		testHeartbeatReaderSID,
	); err != nil {
		t.Fatalf("WriteProcessHeartbeatAtWithReaderSID() error = %v", err)
	}

	heartbeat, err := ReadHeartbeatAt(heartbeatPath)
	if err != nil {
		t.Fatalf("ReadHeartbeatAt() error = %v", err)
	}

	if heartbeat.PID != os.Getpid() {
		t.Errorf(
			"heartbeat PID = %d, want %d",
			heartbeat.PID,
			os.Getpid(),
		)
	}

	if !heartbeat.Timestamp.Equal(completedAt) {
		t.Errorf(
			"heartbeat timestamp = %s, want %s",
			heartbeat.Timestamp,
			completedAt,
		)
	}

	if heartbeat.ProcessIdentity == "" {
		t.Error("heartbeat process identity is empty")
	}

	fileDACL := readHeartbeatDACL(t, heartbeatPath)

	expectedReaderACE := "(A;;FR;;;" + testHeartbeatReaderSID + ")"

	if !strings.Contains(fileDACL, expectedReaderACE) {
		t.Errorf(
			"replaced heartbeat does not have the expected read-only reader ACE %q: %s",
			expectedReaderACE,
			fileDACL,
		)
	}

	if strings.Contains(
		fileDACL,
		"(A;;FA;;;"+testHeartbeatReaderSID+")",
	) {
		t.Errorf(
			"reader unexpectedly has full access to the replaced heartbeat: %s",
			fileDACL,
		)
	}

	if !strings.Contains(fileDACL, "D:P") {
		t.Errorf(
			"replaced heartbeat does not have a protected DACL: %s",
			fileDACL,
		)
	}

	directoryDACL := readHeartbeatDACL(t, directory)

	expectedDirectoryACE := "(A;OI;FR;;;" + testHeartbeatReaderSID + ")"

	if !strings.Contains(directoryDACL, expectedDirectoryACE) {
		t.Errorf(
			"heartbeat directory reader ACE changed unexpectedly: %s",
			directoryDACL,
		)
	}
}
