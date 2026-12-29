//go:build windows

package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	WindowsFirewallConflictBackupVersion = 1
	WindowsFirewallConflictBackupPath    = `C:\ProgramData\GitGate\data\firewall-conflicts.json`
	maxWindowsFirewallConflictBackupSize = 4 << 20
)

type WindowsFirewallConflict struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"display_name"`
	Profiles    []string `json:"profiles"`
}

type WindowsFirewallConflictBackup struct {
	Version   int                           `json:"version"`
	CreatedAt time.Time                     `json:"created_at"`
	Rules     []WindowsFirewallConflictRule `json:"rules"`
	Checksum  string                        `json:"checksum"`
}

type WindowsFirewallConflictRule struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"display_name"`
	Profiles    []string `json:"profiles"`
}

type windowsFirewallInstallationRunner interface {
	Audit(ctx context.Context) ([]byte, error)
	Disable(ctx context.Context, names []string) error
	Restore(ctx context.Context, rules []WindowsFirewallConflictRule) error
}

type windowsFirewallInstallationPowerShellRunner struct{}

func AuditWindowsFirewallConflicts(
	ctx context.Context,
) ([]WindowsFirewallConflict, error) {
	if runtime.GOOS != "windows" {
		return nil, ErrUnsupportedPlatform
	}
	if ctx == nil {
		return nil, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return auditWindowsFirewallConflicts(
		ctx,
		windowsFirewallInstallationPowerShellRunner{},
	)
}

func auditWindowsFirewallConflicts(
	ctx context.Context,
	runner windowsFirewallInstallationRunner,
) ([]WindowsFirewallConflict, error) {
	if ctx == nil {
		return nil, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if runner == nil {
		return nil, errors.New("Windows Firewall installation runner is required")
	}

	output, err := runner.Audit(ctx)
	if err != nil {
		return nil, fmt.Errorf("audit Windows Firewall conflicts: %w", err)
	}

	var conflicts []WindowsFirewallConflict
	if err := json.Unmarshal(output, &conflicts); err != nil {
		return nil, fmt.Errorf("decode Windows Firewall conflicts: %w", err)
	}

	seen := make(map[string]struct{}, len(conflicts))
	for i := range conflicts {
		conflict := &conflicts[i]
		conflict.Name = strings.TrimSpace(conflict.Name)
		conflict.DisplayName = strings.TrimSpace(conflict.DisplayName)

		if conflict.Name == "" || conflict.DisplayName == "" {
			return nil, errors.New(
				"Windows Firewall audit returned a conflict without a rule identity",
			)
		}

		key := strings.ToLower(conflict.Name)
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf(
				"Windows Firewall audit returned duplicate rule %q",
				conflict.Name,
			)
		}
		seen[key] = struct{}{}

		if len(conflict.Profiles) == 0 {
			return nil, fmt.Errorf(
				"Windows Firewall audit returned no profiles for rule %q",
				conflict.DisplayName,
			)
		}

		for j := range conflict.Profiles {
			conflict.Profiles[j] = strings.TrimSpace(conflict.Profiles[j])
			if conflict.Profiles[j] == "" {
				return nil, fmt.Errorf(
					"Windows Firewall audit returned an empty profile for rule %q",
					conflict.DisplayName,
				)
			}
		}
	}

	return conflicts, nil
}

// DisableWindowsFirewallConflicts saves the original state before disabling
// any rule. The caller must obtain explicit administrator approval first.
func DisableWindowsFirewallConflicts(
	ctx context.Context,
	conflicts []WindowsFirewallConflict,
	backupPath string,
) error {
	if runtime.GOOS != "windows" {
		return ErrUnsupportedPlatform
	}
	if ctx == nil {
		return errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	return disableWindowsFirewallConflicts(
		ctx,
		conflicts,
		backupPath,
		windowsFirewallInstallationPowerShellRunner{},
	)
}

func disableWindowsFirewallConflicts(
	ctx context.Context,
	conflicts []WindowsFirewallConflict,
	backupPath string,
	runner windowsFirewallInstallationRunner,
) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if runner == nil {
		return errors.New("Windows Firewall installation runner is required")
	}
	if strings.TrimSpace(backupPath) == "" {
		return errors.New("Windows Firewall conflict backup path is required")
	}

	rules, names, err := validateWindowsFirewallConflictSelection(conflicts)
	if err != nil {
		return err
	}

	backup, err := sealWindowsFirewallConflictBackup(rules)
	if err != nil {
		return err
	}

	if err := writeWindowsFirewallConflictBackup(backupPath, backup); err != nil {
		return fmt.Errorf("save Windows Firewall conflict backup: %w", err)
	}

	// Do not begin a firewall mutation if cancellation happened while the
	// backup was being written.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf(
			"disable conflicting Windows Firewall rules: %w; backup retained at %s",
			err,
			backupPath,
		)
	}

	if err := runner.Disable(ctx, names); err != nil {
		restoreErr := runner.Restore(ctx, rules)
		if restoreErr != nil {
			return fmt.Errorf(
				"disable conflicting Windows Firewall rules: %w; rollback also failed: %v; backup retained at %s",
				err,
				restoreErr,
				backupPath,
			)
		}

		return fmt.Errorf(
			"disable conflicting Windows Firewall rules: %w; original rule states were restored; backup retained at %s",
			err,
			backupPath,
		)
	}

	return nil
}

func validateWindowsFirewallConflictSelection(
	conflicts []WindowsFirewallConflict,
) ([]WindowsFirewallConflictRule, []string, error) {
	if len(conflicts) == 0 {
		return nil, nil, errors.New(
			"Windows Firewall conflict selection is empty",
		)
	}

	rules := make([]WindowsFirewallConflictRule, 0, len(conflicts))
	names := make([]string, 0, len(conflicts))
	seen := make(map[string]struct{}, len(conflicts))

	for _, conflict := range conflicts {
		name := strings.TrimSpace(conflict.Name)
		displayName := strings.TrimSpace(conflict.DisplayName)

		if name == "" || displayName == "" {
			return nil, nil, errors.New(
				"Windows Firewall conflict selection contains an empty rule identity",
			)
		}

		key := strings.ToLower(name)
		if _, exists := seen[key]; exists {
			return nil, nil, fmt.Errorf(
				"duplicate Windows Firewall conflict selection %q",
				name,
			)
		}
		seen[key] = struct{}{}

		if len(conflict.Profiles) == 0 {
			return nil, nil, fmt.Errorf(
				"Windows Firewall conflict %q has no profiles",
				displayName,
			)
		}

		profiles := make([]string, 0, len(conflict.Profiles))
		for _, profile := range conflict.Profiles {
			profile = strings.TrimSpace(profile)
			if profile == "" {
				return nil, nil, fmt.Errorf(
					"Windows Firewall conflict %q has an empty profile",
					displayName,
				)
			}
			profiles = append(profiles, profile)
		}

		rules = append(rules, WindowsFirewallConflictRule{
			Name:        name,
			DisplayName: displayName,
			Profiles:    profiles,
		})
		names = append(names, name)
	}

	return rules, names, nil
}

func sealWindowsFirewallConflictBackup(
	rules []WindowsFirewallConflictRule,
) (WindowsFirewallConflictBackup, error) {
	if len(rules) == 0 {
		return WindowsFirewallConflictBackup{}, errors.New(
			"cannot create an empty Windows Firewall conflict backup",
		)
	}

	backup := WindowsFirewallConflictBackup{
		Version:   WindowsFirewallConflictBackupVersion,
		CreatedAt: time.Now().UTC(),
		Rules:     rules,
	}

	payload, err := json.Marshal(struct {
		Version   int                           `json:"version"`
		CreatedAt time.Time                     `json:"created_at"`
		Rules     []WindowsFirewallConflictRule `json:"rules"`
	}{
		Version:   backup.Version,
		CreatedAt: backup.CreatedAt,
		Rules:     backup.Rules,
	})
	if err != nil {
		return WindowsFirewallConflictBackup{}, fmt.Errorf(
			"encode Windows Firewall conflict backup: %w",
			err,
		)
	}

	sum := sha256.Sum256(payload)
	backup.Checksum = hex.EncodeToString(sum[:])

	return backup, nil
}

func validateWindowsFirewallConflictBackup(
	backup WindowsFirewallConflictBackup,
) error {
	if backup.Version != WindowsFirewallConflictBackupVersion {
		return fmt.Errorf(
			"unsupported Windows Firewall conflict backup version %d",
			backup.Version,
		)
	}
	if backup.CreatedAt.IsZero() {
		return errors.New("Windows Firewall conflict backup has no creation time")
	}
	if len(backup.Rules) == 0 {
		return errors.New("Windows Firewall conflict backup contains no rules")
	}

	rules, _, err := validateWindowsFirewallConflictSelection(
		conflictsFromBackup(backup.Rules),
	)
	if err != nil {
		return err
	}

	payload, err := json.Marshal(struct {
		Version   int                           `json:"version"`
		CreatedAt time.Time                     `json:"created_at"`
		Rules     []WindowsFirewallConflictRule `json:"rules"`
	}{
		Version:   backup.Version,
		CreatedAt: backup.CreatedAt.UTC(),
		Rules:     rules,
	})
	if err != nil {
		return err
	}

	sum := sha256.Sum256(payload)
	actual, err := hex.DecodeString(backup.Checksum)
	if err != nil {
		return errors.New("Windows Firewall conflict backup checksum is invalid")
	}
	if len(actual) != len(sum) {
		return errors.New("Windows Firewall conflict backup checksum is invalid")
	}
	if !equalWindowsBackupChecksum(actual, sum[:]) {
		return errors.New("Windows Firewall conflict backup integrity check failed")
	}

	return nil
}

func equalWindowsBackupChecksum(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var difference byte
	for i := range a {
		difference |= a[i] ^ b[i]
	}
	return difference == 0
}

func conflictsFromBackup(
	rules []WindowsFirewallConflictRule,
) []WindowsFirewallConflict {
	result := make([]WindowsFirewallConflict, 0, len(rules))
	for _, rule := range rules {
		result = append(result, WindowsFirewallConflict{
			Name:        rule.Name,
			DisplayName: rule.DisplayName,
			Profiles:    rule.Profiles,
		})
	}
	return result
}

func writeWindowsFirewallConflictBackup(
	path string,
	backup WindowsFirewallConflictBackup,
) error {
	if err := validateWindowsFirewallConflictBackup(backup); err != nil {
		return fmt.Errorf("refuse to write invalid Windows Firewall backup: %w", err)
	}

	data, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		return fmt.Errorf("encode Windows Firewall backup: %w", err)
	}
	if len(data) > maxWindowsFirewallConflictBackupSize {
		return errors.New("Windows Firewall conflict backup exceeds size limit")
	}

	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0755); err != nil {
		return fmt.Errorf("create Windows Firewall backup directory: %w", err)
	}

	temp, err := os.CreateTemp(directory, ".gitgate-firewall-conflicts-*")
	if err != nil {
		return fmt.Errorf("create temporary Windows Firewall backup: %w", err)
	}

	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write Windows Firewall backup: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync Windows Firewall backup: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close Windows Firewall backup: %w", err)
	}
	if err := os.Link(tempPath, path); err != nil {
		return fmt.Errorf(
			"publish Windows Firewall backup without overwriting an existing backup: %w",
			err,
		)
	}

	return nil
}

func ReadWindowsFirewallConflictBackup(
	path string,
) (WindowsFirewallConflictBackup, error) {
	file, err := os.Open(path)
	if err != nil {
		return WindowsFirewallConflictBackup{}, fmt.Errorf(
			"open Windows Firewall conflict backup: %w",
			err,
		)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return WindowsFirewallConflictBackup{}, err
	}
	if info.Size() > maxWindowsFirewallConflictBackupSize {
		return WindowsFirewallConflictBackup{}, errors.New(
			"Windows Firewall conflict backup exceeds size limit",
		)
	}

	var backup WindowsFirewallConflictBackup
	if err := json.NewDecoder(file).Decode(&backup); err != nil {
		return WindowsFirewallConflictBackup{}, fmt.Errorf(
			"decode Windows Firewall conflict backup: %w",
			err,
		)
	}
	if err := validateWindowsFirewallConflictBackup(backup); err != nil {
		return WindowsFirewallConflictBackup{}, err
	}

	return backup, nil
}

// RestoreWindowsFirewallConflicts restores only rules recorded in a valid
// GitGate backup. It does not modify unrelated firewall rules.
func RestoreWindowsFirewallConflicts(
	ctx context.Context,
	backupPath string,
) error {
	if runtime.GOOS != "windows" {
		return ErrUnsupportedPlatform
	}
	if ctx == nil {
		return errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	backup, err := ReadWindowsFirewallConflictBackup(backupPath)
	if err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	return windowsFirewallInstallationPowerShellRunner{}.Restore(
		ctx,
		backup.Rules,
	)
}

func (windowsFirewallInstallationPowerShellRunner) Audit(
	ctx context.Context,
) ([]byte, error) {
	return runWindowsFirewallInstallationPowerShell(
		ctx,
		windowsFirewallConflictAuditScript,
		nil,
	)
}

func (windowsFirewallInstallationPowerShellRunner) Disable(
	ctx context.Context,
	names []string,
) error {
	payload, err := json.Marshal(names)
	if err != nil {
		return err
	}

	_, err = runWindowsFirewallInstallationPowerShell(
		ctx,
		windowsFirewallConflictDisableScript,
		payload,
	)
	return err
}

func (windowsFirewallInstallationPowerShellRunner) Restore(
	ctx context.Context,
	rules []WindowsFirewallConflictRule,
) error {
	payload, err := json.Marshal(rules)
	if err != nil {
		return err
	}

	_, err = runWindowsFirewallInstallationPowerShell(
		ctx,
		windowsFirewallConflictRestoreScript,
		payload,
	)
	return err
}

func runWindowsFirewallInstallationPowerShell(
	ctx context.Context,
	script string,
	payload []byte,
) ([]byte, error) {
	encoded := base64.StdEncoding.EncodeToString(
		encodePowerShellUTF16LE(script),
	)

	cmd := exec.CommandContext(
		ctx,
		"powershell.exe",
		"-NoLogo",
		"-NoProfile",
		"-NonInteractive",
		"-EncodedCommand",
		encoded,
	)

	cmd.Env = os.Environ()
	if payload != nil {
		cmd.Env = append(cmd.Env, "GITGATE_FIREWALL_CONFLICTS="+string(payload))
	}

	output, err := cmd.CombinedOutput()
	if err != nil {
		details := strings.TrimSpace(string(output))
		if details == "" {
			return nil, fmt.Errorf("PowerShell execution failed: %w", err)
		}
		return nil, fmt.Errorf("PowerShell execution failed: %w: %s", err, details)
	}

	return output, nil
}

const windowsFirewallConflictAuditScript = `
$ErrorActionPreference = 'Stop'
try {
    Import-Module NetSecurity -ErrorAction Stop

    $rules = @(
        Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow |
            Where-Object {
                $_.PolicyStoreSourceType -eq 'Local' -and
                ($_.PolicyStoreSource -eq 'PersistentStore' -or
                 [string]::IsNullOrWhiteSpace([string]$_.PolicyStoreSource)) -and
                -not (
                    $_.Name -like 'GitGate-*' -and
                    (
                        $_.Description -like 'Managed by GitGate*' -or
                        $_.Description -eq 'Managed by GitGate Secure Mode'
                    )
                )
            } |
            ForEach-Object {
                [PSCustomObject]@{
                    name = [string]$_.Name
                    display_name = [string]$_.DisplayName
                    profiles = @(
                        ([string]$_.Profile -split ',') |
                            ForEach-Object { $_.Trim() } |
                            Where-Object { $_ }
                    )
                }
            }
    )

    @($rules) | ConvertTo-Json -Depth 5 -Compress
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
`

const windowsFirewallConflictDisableScript = `
$ErrorActionPreference = 'Stop'
$changed = @()

try {
    Import-Module NetSecurity -ErrorAction Stop
    $names = @($env:GITGATE_FIREWALL_CONFLICTS | ConvertFrom-Json -ErrorAction Stop)

    foreach ($name in $names) {
        if ([string]::IsNullOrWhiteSpace([string]$name)) {
            throw 'A selected firewall rule has an empty identity.'
        }

        $rules = @(
            Get-NetFirewallRule -PolicyStore PersistentStore -Name ([string]$name) -ErrorAction Stop
        )

        if ($rules.Count -ne 1) {
            throw "Selected firewall rule '$name' is missing or ambiguous."
        }

        $rule = $rules[0]
        if ($rule.Enabled -ne $true -or
            $rule.Direction -ne 'Inbound' -or
            $rule.Action -ne 'Allow') {
            throw "Selected firewall rule '$name' changed after the audit."
        }

        if ($rule.PolicyStoreSourceType -ne 'Local') {
            throw "Selected firewall rule '$name' is no longer a local rule."
        }

        Set-NetFirewallRule -PolicyStore PersistentStore -Name ([string]$name) -Enabled False -ErrorAction Stop
        $changed += [string]$name
    }
}
catch {
    $failure = $_
    foreach ($name in $changed) {
        try {
            Set-NetFirewallRule -PolicyStore PersistentStore -Name $name -Enabled True -ErrorAction Stop
        }
        catch {
            [Console]::Error.WriteLine("Rollback failed for '$name': $($_.Exception.Message)")
        }
    }
    [Console]::Error.WriteLine($failure.Exception.Message)
    exit 1
}
`

const windowsFirewallConflictRestoreScript = `
$ErrorActionPreference = 'Stop'
try {
    Import-Module NetSecurity -ErrorAction Stop
    $rules = @($env:GITGATE_FIREWALL_CONFLICTS | ConvertFrom-Json -ErrorAction Stop)

    foreach ($entry in $rules) {
        $name = [string]$entry.Name
        if ([string]::IsNullOrWhiteSpace($name)) {
            throw 'Backup contains an empty firewall rule identity.'
        }

        $matches = @(
            Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction Stop
        )

        if ($matches.Count -ne 1) {
            throw "Cannot safely restore '$name': rule is missing or ambiguous."
        }

        $rule = $matches[0]
        if ($rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Allow') {
            throw "Cannot safely restore '$name': rule identity or action changed."
        }

        Set-NetFirewallRule -PolicyStore PersistentStore -Name $name -Enabled True -ErrorAction Stop
    }
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
`
