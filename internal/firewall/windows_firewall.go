package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const (
	windowsFirewallRulePrefix = "GitGate-"
	windowsFirewallMarker     = "Managed by GitGate"
)

var ErrUnsupportedPlatform = errors.New(
	"Windows Defender Firewall backend is supported only on Windows",
)

type WindowsFirewall struct {
	runner firewallCommandRunner
}

type firewallCommandRunner interface {
	Run(ctx context.Context, operation string, rule windowsFirewallRule) error
}

type powershellRunner struct{}

type windowsFirewallRule struct {
	Name        string
	Description string
	RemoteIP    string
	Protocol    uint8
	LocalPort   uint16
}

type windowsFirewallRuleIdentity struct {
	ServerID        string `json:"server_id"`
	SourceIP        string `json:"source_ip"`
	Protocol        string `json:"protocol"`
	DestinationPort uint16 `json:"destination_port"`
}

func NewWindowsFirewall() (*WindowsFirewall, error) {
	if runtime.GOOS != "windows" {
		return nil, ErrUnsupportedPlatform
	}

	return &WindowsFirewall{
		runner: powershellRunner{},
	}, nil
}

func (f *WindowsFirewall) Allow(
	ctx context.Context,
	resource domain.Resource,
) error {
	if f == nil || f.runner == nil {
		return errors.New("Windows Firewall backend is not initialized")
	}

	rule, err := makeWindowsFirewallRule(resource)
	if err != nil {
		return err
	}

	if err := f.runner.Run(ctx, "allow", rule); err != nil {
		return fmt.Errorf(
			"create Windows Firewall rule %q: %w",
			rule.Name,
			err,
		)
	}

	return nil
}

func (f *WindowsFirewall) Deny(
	ctx context.Context,
	resource domain.Resource,
) error {
	if f == nil || f.runner == nil {
		return errors.New("Windows Firewall backend is not initialized")
	}

	rule, err := makeWindowsFirewallRule(resource)
	if err != nil {
		return err
	}

	if err := f.runner.Run(ctx, "deny", rule); err != nil {
		return fmt.Errorf(
			"remove Windows Firewall rule %q: %w",
			rule.Name,
			err,
		)
	}

	return nil
}

func makeWindowsFirewallRule(
	resource domain.Resource,
) (windowsFirewallRule, error) {
	if strings.TrimSpace(resource.ServerID) == "" {
		return windowsFirewallRule{}, errors.New(
			"firewall resource has an empty server ID",
		)
	}

	if !resource.SourceIP.IsValid() {
		return windowsFirewallRule{}, errors.New(
			"firewall resource has an invalid source IP",
		)
	}

	if resource.SourceIP.Zone() != "" {
		return windowsFirewallRule{}, errors.New(
			"firewall source IP must not contain a zone identifier",
		)
	}

	sourceIP := resource.SourceIP.Unmap()

	if sourceIP.IsUnspecified() {
		return windowsFirewallRule{}, errors.New(
			"firewall source IP must not be unspecified",
		)
	}

	if sourceIP.IsMulticast() {
		return windowsFirewallRule{}, errors.New(
			"firewall source IP must not be multicast",
		)
	}

	if resource.DestinationPort == 0 {
		return windowsFirewallRule{}, errors.New(
			"firewall destination port must be between 1 and 65535",
		)
	}

	var protocol uint8

	switch resource.Protocol {
	case domain.ProtocolTCP:
		protocol = 6
	case domain.ProtocolUDP:
		protocol = 17
	default:
		return windowsFirewallRule{}, fmt.Errorf(
			"unsupported firewall protocol %q",
			resource.Protocol,
		)
	}

	identity := windowsFirewallRuleIdentity{
		ServerID:        resource.ServerID,
		SourceIP:        sourceIP.String(),
		Protocol:        string(resource.Protocol),
		DestinationPort: resource.DestinationPort,
	}

	identityJSON, err := json.Marshal(identity)
	if err != nil {
		return windowsFirewallRule{}, fmt.Errorf(
			"encode firewall rule identity: %w",
			err,
		)
	}

	sum := sha256.Sum256(identityJSON)
	fingerprint := hex.EncodeToString(sum[:])

	return windowsFirewallRule{
		Name:        windowsFirewallRulePrefix + fingerprint[:24],
		Description: windowsFirewallMarker + "; ID=" + fingerprint,
		RemoteIP:    sourceIP.String(),
		Protocol:    protocol,
		LocalPort:   resource.DestinationPort,
	}, nil
}

func (powershellRunner) Run(
	ctx context.Context,
	operation string,
	rule windowsFirewallRule,
) error {
	if operation != "allow" && operation != "deny" {
		return fmt.Errorf(
			"unsupported firewall operation %q",
			operation,
		)
	}

	script := base64.StdEncoding.EncodeToString(
		encodePowerShellUTF16LE(windowsFirewallScript),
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
		"GITGATE_OPERATION="+operation,
		"GITGATE_RULE_NAME="+rule.Name,
		"GITGATE_RULE_DESCRIPTION="+rule.Description,
		"GITGATE_REMOTE_IP="+rule.RemoteIP,
		"GITGATE_PROTOCOL="+strconv.Itoa(int(rule.Protocol)),
		"GITGATE_LOCAL_PORT="+strconv.Itoa(int(rule.LocalPort)),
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

func encodePowerShellUTF16LE(script string) []byte {
	runes := utf16.Encode([]rune(script))
	encoded := make([]byte, len(runes)*2)

	for i, value := range runes {
		binary.LittleEndian.PutUint16(encoded[i*2:], value)
	}

	return encoded
}

const windowsFirewallScript = `
$ErrorActionPreference = 'Stop'

try {
    $operation = $env:GITGATE_OPERATION
    $name = $env:GITGATE_RULE_NAME
    $description = $env:GITGATE_RULE_DESCRIPTION

    if ([string]::IsNullOrWhiteSpace($name) -or
        [string]::IsNullOrWhiteSpace($description)) {
        throw 'GitGate firewall rule identity is missing.'
    }

    $policy = New-Object -ComObject HNetCfg.FwPolicy2
    $matches = @()

    foreach ($existing in $policy.Rules) {
        if ($existing.Name -eq $name) {
            $matches += $existing
        }
    }

    foreach ($existing in $matches) {
        if ($existing.Description -ne $description) {
            throw "A firewall rule named '$name' exists but is not owned by GitGate."
        }
    }

    if ($operation -eq 'deny') {
        if ($matches.Count -gt 0) {
            $policy.Rules.Remove($name)
        }
        exit 0
    }

    if ($operation -ne 'allow') {
        throw "Unsupported GitGate firewall operation: $operation"
    }

    if ($matches.Count -gt 1) {
        throw "Multiple GitGate firewall rules named '$name' exist; refusing automatic modification."
    }

    $isNew = $false

    if ($matches.Count -eq 1) {
        $rule = $matches[0]
    } else {
        $rule = New-Object -ComObject HNetCfg.FWRule
        $rule.Name = $name
        $isNew = $true
    }

    $rule.Description = $description
    $rule.Direction = 1
    $rule.Action = 1
    $rule.Enabled = $true
    $rule.Profiles = 7
    $rule.InterfaceTypes = 'All'
    $rule.EdgeTraversal = $false
    $rule.Protocol = [int]$env:GITGATE_PROTOCOL
    $rule.LocalPorts = [string]$env:GITGATE_LOCAL_PORT
    $rule.RemoteAddresses = [string]$env:GITGATE_REMOTE_IP

    if ($isNew) {
        $policy.Rules.Add($rule)
    }
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
`
