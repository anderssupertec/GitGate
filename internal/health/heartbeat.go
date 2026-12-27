package health

import (
	"encoding/json"
	"errors"
	"fmt"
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

// writeHeartbeat is retained for compatibility with existing package tests.
func writeHeartbeat(statePath string, heartbeat Heartbeat) error {
	if strings.TrimSpace(statePath) == "" {
		return errors.New("state path is required")
	}

	return writeHeartbeatAt(HeartbeatPath(statePath), heartbeat)
}

func writeHeartbeatAt(heartbeatPath string, heartbeat Heartbeat) error {
	if strings.TrimSpace(heartbeatPath) == "" {
		return errors.New("heartbeat path is required")
	}
	if heartbeat.Timestamp.IsZero() {
		return errors.New("heartbeat timestamp is required")
	}
	if heartbeat.PID <= 0 {
		return errors.New("process ID must be greater than zero")
	}

	heartbeat.Timestamp = heartbeat.Timestamp.UTC()

	data, err := json.Marshal(heartbeat)
	if err != nil {
		return fmt.Errorf("encode heartbeat: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(heartbeatPath), 0700); err != nil {
		return fmt.Errorf("create heartbeat directory: %w", err)
	}

	file, err := os.OpenFile(
		heartbeatPath,
		os.O_CREATE|os.O_WRONLY|os.O_TRUNC,
		0600,
	)
	if err != nil {
		return fmt.Errorf("open heartbeat file: %w", err)
	}

	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("set heartbeat permissions: %w", err)
	}

	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("write heartbeat: %w", err)
	}

	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync heartbeat: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("close heartbeat: %w", err)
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
func ReadHeartbeatAt(heartbeatPath string) (Heartbeat, error) {
	if strings.TrimSpace(heartbeatPath) == "" {
		return Heartbeat{}, errors.New("heartbeat path is required")
	}

	data, err := os.ReadFile(heartbeatPath)
	if err != nil {
		return Heartbeat{}, fmt.Errorf("read heartbeat: %w", err)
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
