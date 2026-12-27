package health

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Heartbeat describes the last successfully completed GitGate polling cycle.
type Heartbeat struct {
	Timestamp       time.Time `json:"timestamp"`
	PID             int       `json:"pid"`
	ProcessIdentity string    `json:"process_identity,omitempty"`
}

// HeartbeatPath returns the heartbeat path associated with a state ledger.
// It is retained for backward compatibility.
func HeartbeatPath(statePath string) string {
	return statePath + ".heartbeat"
}

// WriteHeartbeat persists the completion time of a successful polling cycle.
// It does not verify process identity and is retained for compatibility.
func WriteHeartbeat(statePath string, at time.Time, pid int) error {
	if strings.TrimSpace(statePath) == "" {
		return errors.New("state path is required")
	}

	return WriteHeartbeatAt(HeartbeatPath(statePath), at, pid)
}

// WriteHeartbeatAt persists a heartbeat at the explicitly supplied path.
// It does not verify process identity.
func WriteHeartbeatAt(heartbeatPath string, at time.Time, pid int) error {
	return writeHeartbeatAt(heartbeatPath, Heartbeat{
		Timestamp: at,
		PID:       pid,
	})
}

// WriteProcessHeartbeat persists a heartbeat with the current process identity.
// It is retained for backward compatibility.
func WriteProcessHeartbeat(statePath string, at time.Time, pid int) error {
	if strings.TrimSpace(statePath) == "" {
		return errors.New("state path is required")
	}

	return WriteProcessHeartbeatAt(HeartbeatPath(statePath), at, pid)
}

// WriteProcessHeartbeatAt persists a heartbeat with the current process identity
// at the explicitly supplied path.
func WriteProcessHeartbeatAt(heartbeatPath string, at time.Time, pid int) error {
	identity, err := ProcessIdentity(pid)
	if err != nil {
		return fmt.Errorf("get process identity: %w", err)
	}

	return writeHeartbeatAt(heartbeatPath, Heartbeat{
		Timestamp:       at,
		PID:             pid,
		ProcessIdentity: identity,
	})
}

// WriteProcessHeartbeatAtWithReaderGroup persists a heartbeat with the current
// process identity and grants read access to the configured Linux reader group.
//
// The heartbeat directory must already have been prepared with
// PrepareHeartbeatDirectoryForReaderGroup.
func WriteProcessHeartbeatAtWithReaderGroup(
	heartbeatPath string,
	at time.Time,
	pid int,
	readerGID uint32,
) error {
	identity, err := ProcessIdentity(pid)
	if err != nil {
		return fmt.Errorf("get process identity: %w", err)
	}

	return writeHeartbeatAtWithPermissions(
		heartbeatPath,
		Heartbeat{
			Timestamp:       at,
			PID:             pid,
			ProcessIdentity: identity,
		},
		func(file *os.File) error {
			return setHeartbeatFilePermissionsForReaderGroup(file, readerGID)
		},
		false,
	)
}

// writeHeartbeat is retained for compatibility with existing package tests.
func writeHeartbeat(statePath string, heartbeat Heartbeat) error {
	if strings.TrimSpace(statePath) == "" {
		return errors.New("state path is required")
	}

	return writeHeartbeatAt(HeartbeatPath(statePath), heartbeat)
}

func writeHeartbeatAt(heartbeatPath string, heartbeat Heartbeat) error {
	return writeHeartbeatAtWithPermissions(
		heartbeatPath,
		heartbeat,
		setHeartbeatFilePermissions,
		true,
	)
}

func writeHeartbeatAtWithPermissions(
	heartbeatPath string,
	heartbeat Heartbeat,
	setPermissions func(*os.File) error,
	createDirectory bool,
) error {
	if strings.TrimSpace(heartbeatPath) == "" {
		return errors.New("heartbeat path is required")
	}
	if heartbeat.Timestamp.IsZero() {
		return errors.New("heartbeat timestamp is required")
	}
	if heartbeat.PID <= 0 {
		return errors.New("process ID must be greater than zero")
	}
	if setPermissions == nil {
		return errors.New("heartbeat file permissions function is required")
	}

	heartbeat.Timestamp = heartbeat.Timestamp.UTC()

	data, err := json.Marshal(heartbeat)
	if err != nil {
		return fmt.Errorf("encode heartbeat: %w", err)
	}

	dir := filepath.Dir(heartbeatPath)

	if createDirectory {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create heartbeat directory: %w", err)
		}
	} else {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("inspect prepared heartbeat directory: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("prepared heartbeat directory must not be a symbolic link")
		}
		if !info.IsDir() {
			return errors.New("prepared heartbeat path is not a directory")
		}
	}

	file, err := os.CreateTemp(dir, ".heartbeat-*")
	if err != nil {
		return fmt.Errorf("create temporary heartbeat file: %w", err)
	}

	tempPath := file.Name()
	defer func() {
		_ = os.Remove(tempPath)
	}()

	if err := setPermissions(file); err != nil {
		_ = file.Close()
		return fmt.Errorf("set temporary heartbeat permissions: %w", err)
	}

	n, err := file.Write(data)
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("write temporary heartbeat: %w", err)
	}
	if n != len(data) {
		_ = file.Close()
		return fmt.Errorf("write temporary heartbeat: %w", io.ErrShortWrite)
	}

	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync temporary heartbeat: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary heartbeat: %w", err)
	}

	if err := replaceHeartbeatFile(tempPath, heartbeatPath); err != nil {
		return fmt.Errorf("replace heartbeat file: %w", err)
	}

	return nil
}

// ReadHeartbeat loads and validates the last heartbeat.
// It is retained for backward compatibility.
func ReadHeartbeat(statePath string) (Heartbeat, error) {
	if strings.TrimSpace(statePath) == "" {
		return Heartbeat{}, errors.New("state path is required")
	}

	return ReadHeartbeatAt(HeartbeatPath(statePath))
}

// ReadHeartbeatAt loads and validates a heartbeat from the explicitly supplied path.
// Temporary Windows sharing conflicts are retried for a bounded period.
func ReadHeartbeatAt(heartbeatPath string) (Heartbeat, error) {
	if strings.TrimSpace(heartbeatPath) == "" {
		return Heartbeat{}, errors.New("heartbeat path is required")
	}

	var data []byte
	var err error

	for attempt := 0; ; attempt++ {
		data, err = os.ReadFile(heartbeatPath)
		if err == nil {
			break
		}

		if attempt >= heartbeatReadRetryCount ||
			!isRetryableHeartbeatReadError(err) {
			return Heartbeat{}, fmt.Errorf("read heartbeat: %w", err)
		}

		time.Sleep(heartbeatReadRetryDelay())
	}

	var heartbeat Heartbeat

	if err := json.Unmarshal(data, &heartbeat); err != nil {
		return Heartbeat{}, fmt.Errorf("decode heartbeat: %w", err)
	}

	if heartbeat.Timestamp.IsZero() {
		return Heartbeat{}, errors.New("heartbeat timestamp is missing")
	}

	if heartbeat.PID <= 0 {
		return Heartbeat{}, errors.New("heartbeat process ID is invalid")
	}

	return heartbeat, nil
}
