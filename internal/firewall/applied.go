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
	"reflect"
	"sort"
	"time"
)

const PolicyAppliedStateVersion = 1

// PolicyAppliedState records the firewall policy observed after GitGate
// successfully applies a Secure Mode plan.
type PolicyAppliedState struct {
	Version        int            `json:"version"`
	BackupChecksum string         `json:"backup_checksum"`
	AppliedAt      time.Time      `json:"applied_at"`
	Snapshot       PolicySnapshot `json:"snapshot"`
	Checksum       string         `json:"checksum"`
}

type policyAppliedStatePayload struct {
	Version        int            `json:"version"`
	BackupChecksum string         `json:"backup_checksum"`
	AppliedAt      time.Time      `json:"applied_at"`
	Snapshot       PolicySnapshot `json:"snapshot"`
}

// SealPolicyAppliedState validates the observed policy against the original
// backup and the Secure Mode plan, then calculates its integrity checksum.
func SealPolicyAppliedState(
	backup PolicyBackup,
	applied PolicySnapshot,
) (PolicyAppliedState, error) {
	if err := backup.Validate(); err != nil {
		return PolicyAppliedState{}, fmt.Errorf(
			"validate original firewall backup: %w",
			err,
		)
	}
	if err := validateAppliedPolicySnapshot(backup, applied); err != nil {
		return PolicyAppliedState{}, err
	}

	state := PolicyAppliedState{
		Version:        PolicyAppliedStateVersion,
		BackupChecksum: backup.Checksum,
		AppliedAt:      applied.CapturedAt,
		Snapshot:       applied,
	}

	checksum, err := state.calculateChecksum()
	if err != nil {
		return PolicyAppliedState{}, err
	}
	state.Checksum = checksum

	if err := state.Validate(backup); err != nil {
		return PolicyAppliedState{}, err
	}

	return state, nil
}

// Validate verifies the backup association, observed policy and checksum.
func (s PolicyAppliedState) Validate(backup PolicyBackup) error {
	if s.Version != PolicyAppliedStateVersion {
		return fmt.Errorf(
			"unsupported applied firewall state version %d",
			s.Version,
		)
	}
	if err := backup.Validate(); err != nil {
		return fmt.Errorf("validate original firewall backup: %w", err)
	}
	if s.BackupChecksum == "" ||
		s.BackupChecksum != backup.Checksum {
		return errors.New(
			"applied firewall state does not match the original backup",
		)
	}
	if s.AppliedAt.IsZero() {
		return errors.New("applied firewall state timestamp is missing")
	}
	if !s.AppliedAt.Equal(s.Snapshot.CapturedAt) {
		return errors.New(
			"applied firewall state timestamp does not match its snapshot",
		)
	}
	if err := validateAppliedPolicySnapshot(backup, s.Snapshot); err != nil {
		return err
	}
	if len(s.Checksum) != sha256.Size*2 {
		return errors.New("applied firewall state checksum is missing or invalid")
	}

	expected, err := s.calculateChecksum()
	if err != nil {
		return err
	}

	actualBytes, err := hex.DecodeString(s.Checksum)
	if err != nil {
		return errors.New(
			"applied firewall state checksum is not valid hexadecimal",
		)
	}
	expectedBytes, err := hex.DecodeString(expected)
	if err != nil {
		return fmt.Errorf("decode expected applied state checksum: %w", err)
	}
	if subtle.ConstantTimeCompare(actualBytes, expectedBytes) != 1 {
		return errors.New("applied firewall state integrity check failed")
	}

	return nil
}

func validateAppliedPolicySnapshot(
	backup PolicyBackup,
	applied PolicySnapshot,
) error {
	if err := applied.Validate(); err != nil {
		return fmt.Errorf("validate applied firewall snapshot: %w", err)
	}
	if applied.Backend != backup.Backend {
		return errors.New(
			"applied firewall snapshot backend does not match backup",
		)
	}
	if !applied.CapturedAt.After(backup.Snapshot.CapturedAt) {
		return errors.New(
			"applied firewall snapshot must be captured after the original snapshot",
		)
	}

	originalProfiles := indexPolicyProfiles(backup.Snapshot)
	appliedProfiles := indexPolicyProfiles(applied)

	if len(originalProfiles) != len(appliedProfiles) {
		return errors.New(
			"applied firewall snapshot has a different profile set",
		)
	}

	blockProfiles := make(map[string]struct{},
		len(backup.Plan.SetInboundDefaultBlockFor))
	for _, name := range backup.Plan.SetInboundDefaultBlockFor {
		blockProfiles[name] = struct{}{}
	}

	disabledRules := make(map[PolicyRuleRef]struct{},
		len(backup.Plan.DisableRules))
	for _, ref := range backup.Plan.DisableRules {
		disabledRules[ref] = struct{}{}
	}

	profileNames := make([]string, 0, len(originalProfiles))
	for name := range originalProfiles {
		profileNames = append(profileNames, name)
	}
	sort.Strings(profileNames)

	for _, name := range profileNames {
		originalProfile := originalProfiles[name]
		appliedProfile, exists := appliedProfiles[name]
		if !exists {
			return fmt.Errorf(
				"applied firewall snapshot is missing profile %q",
				name,
			)
		}

		if originalProfile.Enabled != appliedProfile.Enabled ||
			originalProfile.DefaultOrigin != appliedProfile.DefaultOrigin ||
			originalProfile.CanChangeInboundDefault != appliedProfile.CanChangeInboundDefault {
			return fmt.Errorf(
				"firewall profile %q metadata changed during Secure Mode application",
				name,
			)
		}

		expectedDefault := originalProfile.InboundDefault
		if _, shouldBlock := blockProfiles[name]; shouldBlock {
			expectedDefault = PolicyActionBlock
		}
		if appliedProfile.InboundDefault != expectedDefault {
			return fmt.Errorf(
				"firewall profile %q has inbound default %q; expected %q",
				name,
				appliedProfile.InboundDefault,
				expectedDefault,
			)
		}

		originalRules := indexPolicyRules(originalProfile)
		appliedRules := indexPolicyRules(appliedProfile)

		for ruleID, originalRule := range originalRules {
			ref := PolicyRuleRef{
				ProfileName: name,
				RuleID:      ruleID,
			}
			appliedRule, ruleExists := appliedRules[ruleID]

			if _, shouldDisable := disabledRules[ref]; shouldDisable {
				if ruleExists && appliedRule.Enabled {
					return fmt.Errorf(
						"planned firewall rule %q in profile %q is still enabled",
						ruleID,
						name,
					)
				}
				continue
			}

			if !ruleExists {
				return fmt.Errorf(
					"unmodified firewall rule %q is missing from applied profile %q",
					ruleID,
					name,
				)
			}
			if !reflect.DeepEqual(originalRule, appliedRule) {
				return fmt.Errorf(
					"unmodified firewall rule %q changed in profile %q",
					ruleID,
					name,
				)
			}
		}

		for ruleID := range appliedRules {
			if _, existed := originalRules[ruleID]; !existed {
				return fmt.Errorf(
					"unexpected firewall rule %q appeared in profile %q during Secure Mode application",
					ruleID,
					name,
				)
			}
		}
	}

	return nil
}

func (s PolicyAppliedState) calculateChecksum() (string, error) {
	payload := policyAppliedStatePayload{
		Version:        s.Version,
		BackupChecksum: s.BackupChecksum,
		AppliedAt:      s.AppliedAt,
		Snapshot:       s.Snapshot,
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf(
			"encode applied firewall state: %w",
			err,
		)
	}

	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// WritePolicyAppliedState atomically creates the post-application state file.
// Existing files are never overwritten.
func WritePolicyAppliedState(
	path string,
	backup PolicyBackup,
	state PolicyAppliedState,
) error {
	if path == "" {
		return errors.New("applied firewall state path is required")
	}
	if err := state.Validate(backup); err != nil {
		return fmt.Errorf(
			"refuse to write invalid applied firewall state: %w",
			err,
		)
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode applied firewall state: %w", err)
	}
	if len(data) > maxPolicyBackupSize {
		return errors.New(
			"applied firewall state exceeds maximum supported size",
		)
	}

	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf(
			"create applied firewall state directory: %w",
			err,
		)
	}

	temp, err := os.CreateTemp(directory, ".gitgate-firewall-applied-*")
	if err != nil {
		return fmt.Errorf(
			"create temporary applied firewall state: %w",
			err,
		)
	}

	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return fmt.Errorf(
			"protect temporary applied firewall state: %w",
			err,
		)
	}
	if err := writeBackupFile(temp, data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf(
			"sync temporary applied firewall state: %w",
			err,
		)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf(
			"close temporary applied firewall state: %w",
			err,
		)
	}

	if err := os.Link(tempPath, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf(
				"applied firewall state already exists at %q; refusing to overwrite it",
				path,
			)
		}
		return fmt.Errorf(
			"publish applied firewall state atomically: %w",
			err,
		)
	}

	return nil
}

// ReadPolicyAppliedState loads and validates the state against its original
// backup. A state belonging to another backup is never accepted.
func ReadPolicyAppliedState(
	path string,
	backup PolicyBackup,
) (PolicyAppliedState, error) {
	if path == "" {
		return PolicyAppliedState{}, errors.New(
			"applied firewall state path is required",
		)
	}

	file, err := os.Open(path)
	if err != nil {
		return PolicyAppliedState{}, fmt.Errorf(
			"open applied firewall state: %w",
			err,
		)
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxPolicyBackupSize+1))
	if err != nil {
		return PolicyAppliedState{}, fmt.Errorf(
			"read applied firewall state: %w",
			err,
		)
	}
	if len(data) > maxPolicyBackupSize {
		return PolicyAppliedState{}, errors.New(
			"applied firewall state exceeds maximum supported size",
		)
	}

	var state PolicyAppliedState
	if err := json.Unmarshal(data, &state); err != nil {
		return PolicyAppliedState{}, fmt.Errorf(
			"decode applied firewall state: %w",
			err,
		)
	}
	if err := state.Validate(backup); err != nil {
		return PolicyAppliedState{}, fmt.Errorf(
			"applied firewall state validation failed: %w",
			err,
		)
	}

	return state, nil
}
