package firewall

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// WindowsFirewallPolicyAuditor reads the effective Windows Firewall policy.
type WindowsFirewallPolicyAuditor struct {
	runner windowsFirewallAuditCommandRunner
}

type windowsFirewallAuditCommandRunner interface {
	Run(ctx context.Context) ([]byte, error)
}

type windowsFirewallAuditPowerShellRunner struct{}

// WindowsFirewallPolicyAudit describes the effective firewall policy and
// network topology.
type WindowsFirewallPolicyAudit struct {
	Profiles        []WindowsFirewallProfileAudit        `json:"profiles"`
	AllowRules      []WindowsFirewallAllowRuleAudit      `json:"allow_rules"`
	Routes          []WindowsFirewallRouteAudit          `json:"routes"`
	Interfaces      []WindowsFirewallInterfaceAudit      `json:"interfaces"`
	NetworkProfiles []WindowsFirewallNetworkProfileAudit `json:"network_profiles"`
}

// WindowsFirewallProfileAudit describes one effective firewall profile.
type WindowsFirewallProfileAudit struct {
	Name                    string `json:"name"`
	Enabled                 bool   `json:"enabled"`
	DefaultInboundAction    string `json:"default_inbound_action"`
	AllowInboundRules       string `json:"allow_inbound_rules"`
	AllowLocalFirewallRules string `json:"allow_local_firewall_rules"`
	PolicyStoreSourceType   string `json:"policy_store_source_type"`
}

// WindowsFirewallAllowRuleAudit describes an enabled inbound Allow rule,
// including its effective protocol and port filters.
type WindowsFirewallAllowRuleAudit struct {
	Name                  string   `json:"name"`
	DisplayName           string   `json:"display_name"`
	Description           string   `json:"description"`
	PolicyStoreSourceType string   `json:"policy_store_source_type"`
	PolicyStoreSource     string   `json:"policy_store_source"`
	Protocols             []string `json:"protocols"`
	LocalPorts            []string `json:"local_ports"`
	RemotePorts           []string `json:"remote_ports"`
}

// NewWindowsFirewallPolicyAuditor creates an auditor for Windows.
func NewWindowsFirewallPolicyAuditor() (*WindowsFirewallPolicyAuditor, error) {
	if runtime.GOOS != "windows" {
		return nil, ErrUnsupportedPlatform
	}

	return &WindowsFirewallPolicyAuditor{
		runner: windowsFirewallAuditPowerShellRunner{},
	}, nil
}

// Audit reads the effective policy from the ActiveStore policy store.
// It does not modify Windows Firewall settings or rules.
func (a *WindowsFirewallPolicyAuditor) Audit(
	ctx context.Context,
) (WindowsFirewallPolicyAudit, error) {
	if a == nil || a.runner == nil {
		return WindowsFirewallPolicyAudit{}, errors.New(
			"Windows Firewall policy auditor is not initialized",
		)
	}

	output, err := a.runner.Run(ctx)
	if err != nil {
		return WindowsFirewallPolicyAudit{}, fmt.Errorf(
			"read effective Windows Firewall policy: %w",
			err,
		)
	}

	var audit WindowsFirewallPolicyAudit
	if err := json.Unmarshal(output, &audit); err != nil {
		return WindowsFirewallPolicyAudit{}, fmt.Errorf(
			"decode effective Windows Firewall policy: %w",
			err,
		)
	}

	if err := audit.Validate(); err != nil {
		return WindowsFirewallPolicyAudit{}, err
	}

	return audit, nil
}

// Validate checks that the audit contains all three Windows Firewall profiles
// and complete identity information about every active inbound Allow rule.
func (a WindowsFirewallPolicyAudit) Validate() error {
	if len(a.Profiles) != 3 {
		return fmt.Errorf(
			"Windows Firewall policy audit returned %d profiles; expected 3",
			len(a.Profiles),
		)
	}

	seenProfiles := make(map[string]struct{}, len(a.Profiles))

	for _, profile := range a.Profiles {
		name := strings.ToLower(strings.TrimSpace(profile.Name))
		if name == "" {
			return errors.New(
				"Windows Firewall policy audit returned a profile with an empty name",
			)
		}

		if _, exists := seenProfiles[name]; exists {
			return fmt.Errorf(
				"Windows Firewall policy audit returned duplicate profile %q",
				profile.Name,
			)
		}
		seenProfiles[name] = struct{}{}

		switch name {
		case "domain", "private", "public":
		default:
			return fmt.Errorf(
				"Windows Firewall policy audit returned unexpected profile %q",
				profile.Name,
			)
		}

		if strings.TrimSpace(profile.DefaultInboundAction) == "" {
			return fmt.Errorf(
				"Windows Firewall profile %q has no inbound default action",
				profile.Name,
			)
		}

		if strings.TrimSpace(profile.AllowInboundRules) == "" {
			return fmt.Errorf(
				"Windows Firewall profile %q has no inbound rules setting",
				profile.Name,
			)
		}

		if strings.TrimSpace(profile.AllowLocalFirewallRules) == "" {
			return fmt.Errorf(
				"Windows Firewall profile %q has no local rule merge setting",
				profile.Name,
			)
		}
	}

	for _, rule := range a.AllowRules {
		if strings.TrimSpace(rule.Name) == "" {
			return errors.New(
				"Windows Firewall audit returned an inbound Allow rule with an empty name",
			)
		}

		if strings.TrimSpace(rule.PolicyStoreSourceType) == "" {
			return fmt.Errorf(
				"Windows Firewall Allow rule %q has no policy source type",
				rule.Name,
			)
		}
	}

	return nil
}

// GroupPolicyAllowRules returns active inbound Allow rules originating
// from Group Policy.
func (a WindowsFirewallPolicyAudit) GroupPolicyAllowRules() []WindowsFirewallAllowRuleAudit {
	var rules []WindowsFirewallAllowRuleAudit

	for _, rule := range a.AllowRules {
		sourceType := strings.ToLower(strings.TrimSpace(rule.PolicyStoreSourceType))
		if sourceType == "grouppolicy" || sourceType == "group policy" {
			rules = append(rules, rule)
		}
	}

	return rules
}

// ProfilesRejectLocalRules reports profiles where Group Policy prevents
// locally managed firewall rules from being merged into the effective policy.
func (a WindowsFirewallPolicyAudit) ProfilesRejectLocalRules() []string {
	var profiles []string

	for _, profile := range a.Profiles {
		value := strings.ToLower(strings.TrimSpace(profile.AllowLocalFirewallRules))
		if value == "false" || value == "0" || value == "no" {
			profiles = append(profiles, profile.Name)
		}
	}

	return profiles
}

// ProfilesRejectInboundRules reports profiles where inbound firewall rules
// are disabled and therefore cannot permit GitGate-managed connections.
func (a WindowsFirewallPolicyAudit) ProfilesRejectInboundRules() []string {
	var profiles []string

	for _, profile := range a.Profiles {
		value := strings.ToLower(strings.TrimSpace(profile.AllowInboundRules))
		if value == "false" || value == "0" || value == "no" {
			profiles = append(profiles, profile.Name)
		}
	}

	return profiles
}

func (windowsFirewallAuditPowerShellRunner) Run(
	ctx context.Context,
) ([]byte, error) {
	script := base64.StdEncoding.EncodeToString(
		encodePowerShellUTF16LE(windowsFirewallAuditScript),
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

	cmd.Env = os.Environ()

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	output, err := cmd.Output()
	if err != nil {
		details := strings.TrimSpace(stderr.String())
		if details == "" {
			return nil, fmt.Errorf("PowerShell execution failed: %w", err)
		}

		return nil, fmt.Errorf(
			"PowerShell execution failed: %w: %s",
			err,
			details,
		)
	}

	return output, nil
}

const windowsFirewallAuditScript = `
$ErrorActionPreference = 'Stop'

try {
    Import-Module NetSecurity -ErrorAction Stop
    Import-Module NetAdapter -ErrorAction Stop

    $profiles = @(
        Get-NetFirewallProfile -PolicyStore ActiveStore |
            ForEach-Object {
                [PSCustomObject]@{
                    name = [string]$_.Name
                    enabled = [bool]$_.Enabled
                    default_inbound_action = [string]$_.DefaultInboundAction
                    allow_inbound_rules = [string]$_.AllowInboundRules
                    allow_local_firewall_rules = [string]$_.AllowLocalFirewallRules
                    policy_store_source_type = [string]$_.PolicyStoreSourceType
                }
            }
    )

    $allowRules = @(
        Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow |
            ForEach-Object {
                $rule = $_
                $portFilters = @($rule | Get-NetFirewallPortFilter -ErrorAction Stop)

                $protocols = @(
                    $portFilters |
                        ForEach-Object { [string]$_.Protocol } |
                        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                        Sort-Object -Unique
                )

                $localPorts = @(
                    $portFilters |
                        ForEach-Object {
                            foreach ($port in @($_.LocalPort)) {
                                [string]$port
                            }
                        } |
                        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                        Sort-Object -Unique
                )

                $remotePorts = @(
                    $portFilters |
                        ForEach-Object {
                            foreach ($port in @($_.RemotePort)) {
                                [string]$port
                            }
                        } |
                        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                        Sort-Object -Unique
                )

                [PSCustomObject]@{
                    name = [string]$rule.Name
                    display_name = [string]$rule.DisplayName
                    description = [string]$rule.Description
                    policy_store_source_type = [string]$rule.PolicyStoreSourceType
                    policy_store_source = [string]$rule.PolicyStoreSource
                    protocols = @($protocols)
                    local_ports = @($localPorts)
                    remote_ports = @($remotePorts)
                }
            }
    )

    $routes = @(
        Get-NetRoute -PolicyStore ActiveStore |
            Where-Object {
                $_.DestinationPrefix -eq '0.0.0.0/0' -or
                $_.DestinationPrefix -eq '::/0'
            } |
            ForEach-Object {
                [PSCustomObject]@{
                    address_family = [string]$_.AddressFamily
                    destination_prefix = [string]$_.DestinationPrefix
                    interface_index = [int]$_.InterfaceIndex
                    interface_alias = [string]$_.InterfaceAlias
                    next_hop = [string]$_.NextHop
                    state = [string]$_.State
                }
            }
    )

    $interfaces = @(
        Get-NetAdapter -IncludeHidden |
            Where-Object { $_.Status -eq 'Up' } |
            ForEach-Object {
                [PSCustomObject]@{
                    interface_index = [int]$_.ifIndex
                    interface_alias = [string]$_.Name
                    connected = $true
                }
            }
    )

    $networkProfiles = @(
        Get-NetConnectionProfile |
            ForEach-Object {
                [PSCustomObject]@{
                    interface_index = [int]$_.InterfaceIndex
                    interface_alias = [string]$_.InterfaceAlias
                    network_category = [string]$_.NetworkCategory
                }
            }
    )

    $result = [PSCustomObject]@{
        profiles = @($profiles)
        allow_rules = @($allowRules)
        routes = @($routes)
        interfaces = @($interfaces)
        network_profiles = @($networkProfiles)
    }

    $result | ConvertTo-Json -Depth 8 -Compress
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
`
