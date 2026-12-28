package firewall

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	PolicyBackupVersion = 1
	maxPolicyBackupSize = 32 << 20
)

// PolicyBackup contains the original firewall policy and the information
// required to identify and safely reverse GitGate installation changes.
type PolicyBackup struct {
	Version       int              `json:"version"`
	CreatedAt     time.Time        `json:"created_at"`
	Platform      string           `json:"platform"`
	Backend       string           `json:"backend"`
	Snapshot      PolicySnapshot   `json:"snapshot"`
	Plan          SecurePolicyPlan `json:"plan"`
	OriginalState json.RawMessage  `json:"original_state"`
	Checksum      string           `json:"checksum"`
}

type policyBackupPayload struct {
	Version       int              `json:"version"`
	CreatedAt     time.Time        `json:"created_at"`
	Platform      string           `json:"platform"`
	Backend       string           `json:"backend"`
	Snapshot      PolicySnapshot   `json:"snapshot"`
	Plan          SecurePolicyPlan `json:"plan"`
	OriginalState json.RawMessage  `json:"original_state"`
}

// SealPolicyBackup validates a backup and calculates its integrity checksum.
func SealPolicyBackup(backup PolicyBackup) (PolicyBackup, error) {
	if backup.Version == 0 {
		backup.Version = PolicyBackupVersion
	}
	if backup.Version != PolicyBackupVersion {
		return PolicyBackup{}, fmt.Errorf(
			"unsupported firewall backup version %d",
			backup.Version,
		)
	}

	if backup.CreatedAt.IsZero() {
		return PolicyBackup{}, errors.New("backup creation time is required")
	}
	backup.CreatedAt = backup.CreatedAt.UTC()

	if len(backup.OriginalState) == 0 ||
		!json.Valid(backup.OriginalState) {
		return PolicyBackup{}, errors.New(
			"original firewall state must contain valid JSON",
		)
	}

	backup.Checksum = ""

	payload, err := backup.payload()
	if err != nil {
		return PolicyBackup{}, err
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return PolicyBackup{}, fmt.Errorf(
			"encode firewall backup payload: %w",
			err,
		)
	}

	sum := sha256.Sum256(data)
	backup.Checksum = hex.EncodeToString(sum[:])

	if err := backup.Validate(); err != nil {
		return PolicyBackup{}, err
	}

	return backup, nil
}

// Validate verifies backup metadata, the original policy, the plan and
// the integrity checksum before the backup can be used.
func (b PolicyBackup) Validate() error {
	if b.Version != PolicyBackupVersion {
		return fmt.Errorf(
			"unsupported firewall backup version %d",
			b.Version,
		)
	}
	if b.CreatedAt.IsZero() {
		return errors.New("backup creation time is missing")
	}
	if b.Platform == "" {
		return errors.New("backup platform is missing")
	}
	if b.Backend == "" {
		return errors.New("backup backend is missing")
	}
	if b.Snapshot.Backend != b.Backend {
		return errors.New("backup backend does not match policy snapshot")
	}
	if len(b.OriginalState) == 0 ||
		!json.Valid(b.OriginalState) {
		return errors.New("original firewall state is missing or invalid")
	}

	if err := b.Snapshot.Validate(); err != nil {
		return fmt.Errorf("validate original policy snapshot: %w", err)
	}

	if err := b.validatePlan(); err != nil {
		return fmt.Errorf("validate secure policy plan: %w", err)
	}

	if len(b.Checksum) != sha256.Size*2 {
		return errors.New("firewall backup checksum is missing or invalid")
	}

	expected, err := b.calculateChecksum()
	if err != nil {
		return err
	}

	actualBytes, err := hex.DecodeString(b.Checksum)
	if err != nil {
		return errors.New("firewall backup checksum is not valid hexadecimal")
	}
	expectedBytes, err := hex.DecodeString(expected)
	if err != nil {
		return fmt.Errorf("calculate firewall backup checksum: %w", err)
	}

	if subtle.ConstantTimeCompare(actualBytes, expectedBytes) != 1 {
		return errors.New("firewall backup integrity check failed")
	}

	return nil
}

func (b PolicyBackup) validatePlan() error {
	if b.Plan.Backend != b.Backend {
		return errors.New("plan backend does not match backup backend")
	}
	if !b.Plan.SnapshotCapturedAt.Equal(b.Snapshot.CapturedAt) {
		return errors.New("plan capture time does not match original snapshot")
	}

	expected, err := PlanSecurePolicy(b.Snapshot, b.Plan.PermanentPorts)
	if err != nil {
		return err
	}

	expectedData, err := json.Marshal(expected)
	if err != nil {
		return fmt.Errorf("encode expected policy plan: %w", err)
	}

	actualData, err := json.Marshal(b.Plan)
	if err != nil {
		return fmt.Errorf("encode stored policy plan: %w", err)
	}

	if string(expectedData) != string(actualData) {
		return errors.New(
			"stored policy plan does not match the original policy snapshot",
		)
	}

	return nil
}

func (b PolicyBackup) payload() (policyBackupPayload, error) {
	return policyBackupPayload{
		Version:       b.Version,
		CreatedAt:     b.CreatedAt,
		Platform:      b.Platform,
		Backend:       b.Backend,
		Snapshot:      b.Snapshot,
		Plan:          b.Plan,
		OriginalState: b.OriginalState,
	}, nil
}

func (b PolicyBackup) calculateChecksum() (string, error) {
	payload, err := b.payload()
	if err != nil {
		return "", err
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode firewall backup: %w", err)
	}

	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// WritePolicyBackup atomically creates a new backup file.
//
// Existing files are never overwritten. The temporary file is created in
// the destination directory so the final hard-link operation stays on the
// same filesystem.
func WritePolicyBackup(path string, backup PolicyBackup) error {
	if path == "" {
		return errors.New("firewall backup path is required")
	}

	if err := backup.Validate(); err != nil {
		return fmt.Errorf("refuse to write invalid firewall backup: %w", err)
	}

	data, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		return fmt.Errorf("encode firewall backup: %w", err)
	}
	if len(data) > maxPolicyBackupSize {
		return errors.New("firewall backup exceeds maximum supported size")
	}

	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create firewall backup directory: %w", err)
	}

	temp, err := os.CreateTemp(directory, ".gitgate-firewall-backup-*")
	if err != nil {
		return fmt.Errorf("create temporary firewall backup: %w", err)
	}

	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return fmt.Errorf("protect temporary firewall backup: %w", err)
	}

	if err := writeBackupFile(temp, data); err != nil {
		temp.Close()
		return err
	}

	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("sync temporary firewall backup: %w", err)
	}

	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary firewall backup: %w", err)
	}

	if err := os.Link(tempPath, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf(
				"firewall backup already exists at %q; refusing to overwrite it",
				path,
			)
		}
		return fmt.Errorf("publish firewall backup atomically: %w", err)
	}

	return nil
}

func writeBackupFile(file *os.File, data []byte) error {
	for len(data) > 0 {
		n, err := file.Write(data)
		if err != nil {
			return fmt.Errorf("write firewall backup: %w", err)
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// ReadPolicyBackup loads and validates a backup before returning it.
// Invalid, corrupted or unsupported backups are never returned as usable.
func ReadPolicyBackup(path string) (PolicyBackup, error) {
	if path == "" {
		return PolicyBackup{}, errors.New("firewall backup path is required")
	}

	file, err := os.Open(path)
	if err != nil {
		return PolicyBackup{}, fmt.Errorf("open firewall backup: %w", err)
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxPolicyBackupSize+1))
	if err != nil {
		return PolicyBackup{}, fmt.Errorf("read firewall backup: %w", err)
	}
	if len(data) > maxPolicyBackupSize {
		return PolicyBackup{}, errors.New(
			"firewall backup exceeds maximum supported size",
		)
	}

	var backup PolicyBackup
	if err := json.Unmarshal(data, &backup); err != nil {
		return PolicyBackup{}, fmt.Errorf(
			"decode firewall backup: %w",
			err,
		)
	}

	if err := backup.Validate(); err != nil {
		return PolicyBackup{}, fmt.Errorf(
			"firewall backup validation failed: %w",
			err,
		)
	}

	return backup, nil
}
