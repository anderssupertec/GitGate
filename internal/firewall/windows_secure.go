package firewall

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const windowsSecureRulePrefix = "GitGate-Secure-"
const windowsSecureRuleMarker = "Managed by GitGate Secure Mode"

type WindowsPermanentAllowedPort struct {
	Protocol domain.Protocol
	Port     uint16
}

type windowsSecureCommandRunner interface {
	Run(ctx context.Context, ports []WindowsPermanentAllowedPort) error
}

type windowsSecurePowerShellRunner struct{}

// ApplyWindowsSecureFirewall applies a default-deny inbound policy.
//
// Existing local inbound Allow rules not owned by GitGate are disabled.
// Group Policy Allow rules and policies preventing local rule merging
// cause the operation to fail before any changes are made.
func ApplyWindowsSecureFirewall(
	ctx context.Context,
	ports []WindowsPermanentAllowedPort,
) error {
	if runtime.GOOS != "windows" {
		return ErrUnsupportedPlatform
	}

	return applyWindowsSecureFirewall(
		ctx,
		ports,
		windowsSecurePowerShellRunner{},
		windowsFirewallAuditPowerShellRunner{},
	)
}

func applyWindowsSecureFirewall(
	ctx context.Context,
	ports []WindowsPermanentAllowedPort,
	runner windowsSecureCommandRunner,
	auditRunner windowsFirewallAuditCommandRunner,
) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if runner == nil {
		return errors.New("Windows Secure Mode command runner is required")
	}
	if auditRunner == nil {
		return errors.New("Windows Firewall audit runner is required")
	}

	if _, err := makeWindowsSecureRules(ports); err != nil {
		return err
	}

	auditor := &WindowsFirewallPolicyAuditor{runner: auditRunner}

	before, err := auditor.Audit(ctx)
	if err != nil {
		return fmt.Errorf("audit Windows Firewall before Secure Mode: %w", err)
	}

	if err := validateWindowsSecurePreconditions(before); err != nil {
		return err
	}

	if err := runner.Run(ctx, ports); err != nil {
		return fmt.Errorf("apply Windows Secure Mode policy: %w", err)
	}

	after, err := auditor.Audit(ctx)
	if err != nil {
		return fmt.Errorf("verify Windows Secure Mode policy: %w", err)
	}

	if err := validateWindowsSecureResult(after); err != nil {
		return fmt.Errorf("Windows Secure Mode verification failed: %w", err)
	}

	return nil
}

func makeWindowsSecureRules(
	ports []WindowsPermanentAllowedPort,
) ([]windowsFirewallRule, error) {
	rules := make([]windowsFirewallRule, 0, len(ports))
	seen := make(map[WindowsPermanentAllowedPort]struct{}, len(ports))

	for _, entry := range ports {
		switch entry.Protocol {
		case domain.ProtocolTCP, domain.ProtocolUDP:
		default:
			return nil, fmt.Errorf(
				"unsupported permanent Windows firewall protocol %q",
				entry.Protocol,
			)
		}

		if entry.Port == 0 {
			return nil, errors.New(
				"permanent Windows firewall port must be between 1 and 65535",
			)
		}

		if _, exists := seen[entry]; exists {
			return nil, fmt.Errorf(
				"duplicate permanent Windows firewall port %s/%d",
				entry.Protocol,
				entry.Port,
			)
		}
		seen[entry] = struct{}{}

		protocol := uint8(6)
		if entry.Protocol == domain.ProtocolUDP {
			protocol = 17
		}

		name := fmt.Sprintf(
			"%sPermanent-%s-%d",
			windowsSecureRulePrefix,
			strings.ToUpper(string(entry.Protocol)),
			entry.Port,
		)

		rules = append(rules, windowsFirewallRule{
			Name:        name,
			Description: windowsSecureRuleMarker,
			Protocol:    protocol,
			LocalPort:   entry.Port,
		})
	}

	return rules, nil
}

func validateWindowsSecurePreconditions(
	audit WindowsFirewallPolicyAudit,
) error {
	if err := audit.Validate(); err != nil {
		return err
	}

	if rules := audit.GroupPolicyAllowRules(); len(rules) != 0 {
		names := make([]string, 0, len(rules))
		for _, rule := range rules {
			names = append(names, rule.DisplayName)
		}

		return fmt.Errorf(
			"cannot enable Windows Secure Mode while Group Policy inbound Allow rules are active: %s",
			strings.Join(names, ", "),
		)
	}

	if profiles := audit.ProfilesRejectLocalRules(); len(profiles) != 0 {
		return fmt.Errorf(
			"cannot enable Windows Secure Mode because Group Policy disables local firewall rule merging for profiles: %s",
			strings.Join(profiles, ", "),
		)
	}

	if profiles := audit.ProfilesRejectInboundRules(); len(profiles) != 0 {
		return fmt.Errorf(
			"cannot enable Windows Secure Mode because inbound firewall rules are disabled for profiles: %s",
			strings.Join(profiles, ", "),
		)
	}

	for _, rule := range audit.AllowRules {
		sourceType := strings.ToLower(strings.TrimSpace(rule.PolicyStoreSourceType))
		source := strings.ToLower(strings.TrimSpace(rule.PolicyStoreSource))

		if sourceType != "local" {
			return fmt.Errorf(
				"cannot safely manage inbound Allow rule %q from policy source type %q",
				rule.DisplayName,
				rule.PolicyStoreSourceType,
			)
		}

		if source != "" && source != "persistentstore" {
			return fmt.Errorf(
				"cannot safely manage inbound Allow rule %q from policy store %q",
				rule.DisplayName,
				rule.PolicyStoreSource,
			)
		}
	}

	return nil
}

func validateWindowsSecureResult(
	audit WindowsFirewallPolicyAudit,
) error {
	if err := audit.Validate(); err != nil {
		return err
	}

	for _, profile := range audit.Profiles {
		if !profile.Enabled {
			return fmt.Errorf(
				"Windows Firewall profile %q is disabled",
				profile.Name,
			)
		}

		if !strings.EqualFold(
			strings.TrimSpace(profile.DefaultInboundAction),
			"Block",
		) {
			return fmt.Errorf(
				"Windows Firewall profile %q has inbound default action %q instead of Block",
				profile.Name,
				profile.DefaultInboundAction,
			)
		}

		if strings.EqualFold(
			strings.TrimSpace(profile.AllowInboundRules),
			"False",
		) {
			return fmt.Errorf(
				"Windows Firewall profile %q does not allow inbound rules",
				profile.Name,
			)
		}

		if strings.EqualFold(
			strings.TrimSpace(profile.AllowLocalFirewallRules),
			"False",
		) {
			return fmt.Errorf(
				"Windows Firewall profile %q does not allow local firewall rules",
				profile.Name,
			)
		}
	}

	for _, rule := range audit.AllowRules {
		if !strings.HasPrefix(rule.Name, windowsFirewallRulePrefix) &&
			!strings.HasPrefix(rule.Name, windowsSecureRulePrefix) {
			return fmt.Errorf(
				"non-GitGate inbound Allow rule %q remains active",
				rule.DisplayName,
			)
		}
	}

	if rules := audit.GroupPolicyAllowRules(); len(rules) != 0 {
		return errors.New(
			"Group Policy inbound Allow rules remain active after applying Secure Mode",
		)
	}

	return nil
}

func (windowsSecurePowerShellRunner) Run(
	ctx context.Context,
	ports []WindowsPermanentAllowedPort,
) error {
	payload, err := json.Marshal(ports)
	if err != nil {
		return fmt.Errorf("encode permanent Windows firewall ports: %w", err)
	}

	script := base64.StdEncoding.EncodeToString(
		encodePowerShellUTF16LE(windowsSecureApplyScript),
	)

	cmd := exec.CommandContext(
		ctx,
		"powershell.exe",
		"-NoLogo",
		"-NoProfile",
		"-NonInteractive",
		"-EncodedCommand",
		script,
	)

	cmd.Env = append(
		os.Environ(),
		"GITGATE_PERMANENT_PORTS="+string(payload),
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		details := strings.TrimSpace(string(output))
		if details == "" {
			return fmt.Errorf("PowerShell execution failed: %w", err)
		}

		return fmt.Errorf(
			"PowerShell execution failed: %w: %s",
			err,
			details,
		)
	}

	return nil
}

const windowsSecureApplyScript = `
$ErrorActionPreference = 'Stop'

try {
    Import-Module NetSecurity -ErrorAction Stop

    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)

    if ($profiles.Count -ne 3) {
        throw 'Expected exactly three effective Windows Firewall profiles.'
    }

    foreach ($profile in $profiles) {
        if ($profile.AllowLocalFirewallRules -eq $false) {
            throw "Local firewall rule merging is disabled for profile $($profile.Name)."
        }

        if ($profile.AllowInboundRules -eq $false) {
            throw "Inbound firewall rules are disabled for profile $($profile.Name)."
        }
    }

    $activeAllowRules = @(
        Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow
    )

    foreach ($rule in $activeAllowRules) {
        $sourceType = [string]$rule.PolicyStoreSourceType
        $source = [string]$rule.PolicyStoreSource

        if ($sourceType -match '^(GroupPolicy|Group Policy)$') {
            throw "Active Group Policy inbound Allow rule prevents Secure Mode: $($rule.DisplayName)"
        }

        if ($sourceType -ne 'Local') {
            throw "Unsupported inbound Allow rule source type '$sourceType': $($rule.DisplayName)"
        }

        if (-not [string]::IsNullOrWhiteSpace($source) -and $source -ne 'PersistentStore') {
            throw "Unsupported inbound Allow rule policy store '$source': $($rule.DisplayName)"
        }
    }

    foreach ($rule in $activeAllowRules) {
        if ($rule.Name -like 'GitGate-*') {
            continue
        }

        Set-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -Enabled False -ErrorAction Stop
    }

    Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -AllowInboundRules True -ErrorAction Stop

    $ports = @()
    if (-not [string]::IsNullOrWhiteSpace($env:GITGATE_PERMANENT_PORTS)) {
        $ports = @($env:GITGATE_PERMANENT_PORTS | ConvertFrom-Json -ErrorAction Stop)
    }

    foreach ($entry in $ports) {
        $protocol = [string]$entry.Protocol
        $port = [int]$entry.Port

        if ($protocol -notin @('tcp', 'udp') -or $port -lt 1 -or $port -gt 65535) {
            throw "Invalid permanent firewall port: $protocol/$port"
        }

        $name = "GitGate-Secure-Permanent-$($protocol.ToUpperInvariant())-$port"
        $description = 'Managed by GitGate Secure Mode'

        $existing = @(
            Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue
        )

        foreach ($rule in $existing) {
            if ($rule.Description -ne $description) {
                throw "Firewall rule '$name' exists but is not owned by GitGate Secure Mode."
            }

            Remove-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction Stop
        }

        New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName $name -Description $description -Direction Inbound -Action Allow -Protocol $protocol -LocalPort $port -Profile Any -Enabled True -ErrorAction Stop | Out-Null
    }

    $effectiveProfiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)

    foreach ($profile in $effectiveProfiles) {
        if (-not $profile.Enabled -or
            [string]$profile.DefaultInboundAction -ne 'Block' -or
            $profile.AllowInboundRules -eq $false -or
            $profile.AllowLocalFirewallRules -eq $false) {
            throw "Effective firewall profile '$($profile.Name)' does not satisfy Secure Mode."
        }
    }

    $remaining = @(
        Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow |
            Where-Object {
                $_.Name -notlike 'GitGate-*'
            }
    )

    if ($remaining.Count -gt 0) {
        $names = ($remaining | ForEach-Object { $_.DisplayName }) -join ', '
        throw "Non-GitGate inbound Allow rules remain active: $names"
    }
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
`

var _ = strconv.Itoa
