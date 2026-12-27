# Build and Release

## 1. Overview

GitGate is implemented as a Go application with a shared application core and platform-specific firewall implementations.

The repository currently provides one executable:

- `gitgate`

Supported operating systems:

- Linux.
- Windows.

Supported Linux firewall backends:

- Native nftables.
- iptables legacy.
- iptables-nft.

Windows uses Windows Defender Firewall.

The project includes Linux firewall installation preparation through the `gitgate install` command.

A complete installer, uninstaller, service management and automated deployment packages are not yet implemented.

This document distinguishes the existing build, installation preparation and test processes from planned distribution and deployment functionality.

## 2. Project Structure

The project uses a shared Go codebase.

The shared application includes:

- Configuration loading and validation.
- GitHub repository communication.
- Repository snapshot handling.
- Inventory validation.
- Access event validation.
- Target resolution.
- Grant acceptance.
- TTL enforcement.
- Persistent state management.
- Grant activation and expiration.
- Disabled-server revocation.
- Firewall reconciliation.

Platform-specific implementations provide:

- Linux firewall discovery.
- Linux firewall infrastructure preparation.
- Linux nftables runtime management.
- Linux iptables runtime management.
- Linux installation preparation CLI.
- Windows Defender Firewall integration.

Platform-specific firewall implementations use the common firewall interface.

Separate Linux and Windows application cores are not maintained.

## 3. Build Environment

The project uses Go modules.

The Go toolchain version declared by the repository is:

    go 1.25.0

Dependencies are managed through:

- `go.mod`
- `go.sum`

The current external configuration dependency is:

    gopkg.in/yaml.v3

Builds must use the Go version declared by the module or a compatible newer toolchain.

## 4. Executable

The current application entry point is:

    cmd/gitgate/main.go

The executable name is:

- Linux: `gitgate`
- Windows: `gitgate.exe`

The application supports two execution paths.

### 4.1 Normal Application Startup

The application accepts an optional configuration path:

    gitgate -config /path/to/gitgate.yaml

The default configuration path is:

    gitgate.yaml

The application:

1. Loads and validates local configuration.
2. Rejects unsupported firewall modes.
3. Initializes the GitHub client.
4. Initializes the platform-specific firewall backend.
5. Validates the configured Linux firewall infrastructure where applicable.
6. Opens the persistent state store.
7. Starts the polling loop.
8. Processes access events and grant lifecycle operations.

The application currently supports Preserve firewall mode only.

On Linux, the backend must already be configured in the local YAML file and its infrastructure must already exist.

The application does not automatically switch to another backend.

### 4.2 Linux Installation Preparation

The executable provides a Linux-only installation preparation command:

    gitgate install --config /etc/gitgate/gitgate.yaml

The configuration argument is optional:

    gitgate install

When omitted, the command uses:

    gitgate.yaml

The command:

1. Checks that the operating system is Linux.
2. Parses the command-line arguments.
3. Loads and validates the existing configuration.
4. Detects the active Linux packet-filtering backend.
5. Prepares GitGate-owned firewall infrastructure.
6. Validates the prepared infrastructure.
7. Writes the detected backend to `firewall.backend`.
8. Reports the selected backend and completion status.

Supported backend values:

- `nftables`
- `iptables`
- `iptables-nft`

The configuration must already contain all required application settings, including server identity and GitHub repository information.

The command does not generate a server UUID or register the server in GitHub.

The command requires sufficient operating-system privileges to inspect and prepare firewall infrastructure and update the configuration file.

If firewall preparation fails, the command returns an error.

If firewall preparation succeeds but configuration updating fails, the command reports that the firewall was prepared but the configuration could not be updated.

The command does not install the executable, create system users, configure systemd or enable automatic startup.

## 5. Supported Build Targets

The intended initial distribution targets are:

| Operating system | Architecture | Executable |
|---|---|---|
| Linux | amd64 | `gitgate` |
| Windows | amd64 | `gitgate.exe` |

Other architectures may be considered later.

Cross-compilation can be performed using Go environment variables.

Linux amd64:

    $env:GOOS = "linux"
    $env:GOARCH = "amd64"
    go build -o gitgate-linux-amd64 ./cmd/gitgate

Windows amd64:

    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    go build -o gitgate-windows-amd64.exe ./cmd/gitgate

The commands above are examples for PowerShell.

Build output must be checked for the intended operating system and architecture.

## 6. Build Verification

The following checks are used during development.

Format Go source:

    gofmt -w .

Run all tests:

    go test -count=1 -timeout 30s ./...

Run static analysis:

    go vet ./...

Build all packages:

    go build ./...

A successful build does not replace unit testing.

A successful unit test run does not prove that firewall rules behave correctly on a live operating system.

## 7. Platform-Specific Verification

### 7.1 Linux

Linux verification must cover:

- Native nftables backend.
- iptables legacy backend.
- iptables-nft backend.
- Backend detection.
- Command execution.
- Infrastructure preparation.
- Infrastructure validation.
- Installation preparation command.
- Configuration backend persistence.
- Runtime rule creation.
- Runtime rule removal.
- Ownership markers.
- IPv4 and IPv6.
- TCP and UDP.
- Preservation of unrelated firewall configuration.
- Command failures.
- Conflicting or incomplete infrastructure.

The Linux firewall unit tests use controlled command-runner implementations.

The installation preparation tests verify detection, preparation and configuration update behavior without requiring a live Linux firewall.

Live integration tests against actual Linux firewall implementations remain necessary.

### 7.2 Windows

Windows verification must cover:

- Windows Defender Firewall initialization.
- Firewall rule creation.
- Firewall rule removal.
- Exact remote source IP.
- TCP and UDP.
- IPv4 and IPv6.
- Rule identity.
- Ownership validation.
- Duplicate rule handling.
- Preservation of unrelated firewall rules.
- PowerShell execution failures.

Windows firewall unit tests use a controlled command runner.

Live integration tests on supported Windows versions remain necessary.

## 8. Configuration Distribution

The repository provides:

    config.example.yaml

It documents the expected local configuration structure.

The configuration includes:

- `server.id`
- `github.repository`
- `github.branch`
- `github.poll_interval`
- `access.global_max_ttl`
- `firewall.mode`
- `firewall.backend`
- `state.path`

The Linux firewall backend must match the infrastructure prepared on the machine.

Linux requires an explicit backend selection when the application starts.

The `gitgate install` command can detect the backend, prepare its infrastructure and write the detected value to `firewall.backend`.

Windows selects its platform firewall implementation independently of the Linux backend setting.

Configuration validation rejects unsupported backend identifiers and invalid required values.

The configuration model recognizes both `preserve` and `secure`, but the application runtime currently supports only `preserve`.

## 9. Linux Firewall Preparation

Linux firewall infrastructure preparation is implemented separately from the runtime application.

Available preparation functions:

- `PrepareNFTablesFirewall`
- `PrepareIPTablesFirewall`
- `PrepareDetectedLinuxFirewall`

Preparation supports the configured packet-filtering mechanisms:

- Native nftables.
- iptables legacy.
- iptables-nft.

The detected preparation workflow:

1. Detects the active packet-filtering backend.
2. Validates the detection result.
3. Prepares the corresponding GitGate-owned infrastructure.
4. Validates the prepared infrastructure.
5. Returns the selected backend.

The CLI installation preparation command invokes this workflow and persists the selected backend in the local configuration.

The preparation functions create or validate GitGate-owned firewall infrastructure.

They do not flush the complete firewall ruleset.

They do not intentionally modify unrelated administrator-owned firewall objects.

The runtime application uses the persisted backend selection and validates the infrastructure during startup.

It does not repeat automatic backend detection or silently change the selected backend.

## 10. Distribution Contents

A future official distribution is expected to include:

- GitGate executable.
- Example configuration.
- Installation instructions.
- Platform-specific installation components when implemented.
- Required documentation.
- Version information.
- Checksums.

Linux and Windows distributions should be published separately.

The current repository provides the GitGate executable and Linux firewall installation preparation command.

It does not yet produce complete platform installation packages.

The following components are not currently included:

- `gitgate-health`.
- Complete Linux installer.
- Windows installer.
- Uninstaller.
- systemd service definitions.
- Windows service registration components.
- Automated GitHub server registration workflow.
- Complete automated deployment workflow.

## 11. Installation Requirements

### 11.1 Implemented Linux Installation Preparation

The current Linux installation preparation command is:

    gitgate install --config /etc/gitgate/gitgate.yaml

It requires an existing, valid application configuration.

It detects the actual Linux packet-filtering backend, prepares GitGate-owned firewall infrastructure, validates the result and writes the detected backend into `firewall.backend`.

The command supports:

- Native nftables.
- iptables legacy.
- iptables-nft.

The command does not:

- Generate a new server UUID.
- Register the server in the GitHub inventory.
- Collect or configure GitHub credentials.
- Install the GitGate executable.
- Create a system user or group.
- Create persistent state directories.
- Install or configure systemd.
- Enable automatic startup.
- Configure a health-monitoring service.

The command must not report success if backend detection, firewall preparation, validation or configuration updating fails.

### 11.2 Future Complete Installer

A complete installer remains planned.

The intended installer must eventually:

1. Check operating-system compatibility.
2. Verify required privileges.
3. Collect the private GitHub control repository address.
4. Validate repository access.
5. Collect and securely validate GitHub credentials.
6. Generate a UUIDv4 when a new server identity is required.
7. Preserve an existing server ID during upgrades.
8. Register the server in the GitHub inventory.
9. Detect the actual Linux packet-filtering backend.
10. Prepare GitGate-owned firewall infrastructure.
11. Verify firewall integration.
12. Configure the local application.
13. Create protected persistent state directories.
14. Install and configure the application service.
15. Verify application startup.

The existing `gitgate install` command implements the Linux firewall preparation part of this broader workflow.

The remaining requirements describe future functionality and must not be interpreted as implemented behavior.

## 12. GitHub Registration

Each organization uses a private GitHub control repository for its GitGate servers.

The public GitGate source repository is separate from the operational control repository.

Server registration is not currently performed by the installation preparation command.

The intended registration workflow must:

- Generate a UUIDv4 for a genuinely new server.
- Preserve an existing server ID during redeployment.
- Add the server to the organization's inventory.
- Detect duplicate server IDs.
- Handle concurrent inventory updates safely.
- Verify successful registration.

The registration process must not overwrite or remove entries created by other concurrent deployments.

### 12.1 GitHub Credentials

The running application uses the configured GitHub credential to read repository data.

The credential must be stored locally with appropriate operating-system permissions.

Credentials must not appear in:

- Application logs.
- Diagnostic output.
- Command-line arguments.
- Public source repositories.
- Unprotected deployment variables.

The current repository does not include an interactive credential installation workflow.

### 12.2 Ansible Deployment

Ansible-based installation is a planned deployment option.

A future non-interactive installation workflow should support protected variables and Ansible Vault.

The deployment process must preserve server identity and apply the same validation requirements as manual installation.

Ansible installation and registration are not currently implemented.

## 13. Upgrade Requirements

A future upgrade process must preserve:

- Server ID.
- GitHub repository settings.
- GitHub branch.
- GitHub credential.
- Global maximum TTL.
- Selected Linux firewall backend.
- Persistent grant state.
- Accepted-event history.
- Original grant expiration timestamps.
- GitGate firewall ownership metadata.

An upgrade must never:

- Reaccept previously accepted grants.
- Extend existing grant TTL.
- Restore expired or revoked grants.
- Replace administrator firewall configuration.
- Silently select another firewall backend.
- Silently switch firewall modes.

Persistent state format changes must have an explicit migration procedure.

If migration fails, the original state must remain recoverable.

Automated upgrade and migration tooling are not currently implemented.

## 14. Uninstallation

The uninstaller is planned but not implemented.

The intended uninstallation workflow must:

1. Stop GitGate services.
2. Remove GitGate-owned temporary firewall permissions.
3. Remove GitGate-owned infrastructure only when ownership can be verified.
4. Preserve unrelated administrator firewall configuration.
5. Preserve or export persistent state when requested.
6. Report objects that cannot be safely removed.

Uninstallation must never flush the complete firewall ruleset.

Uninstallation must not automatically delete the server registration from the GitHub inventory.

A decommissioned server should normally be marked `disabled` by an administrator.

## 15. Health Monitoring and Recovery

A separate GitGateHealth executable and service are planned.

They are not currently implemented.

The intended health component may monitor application availability and perform controlled software recovery.

It must not:

- Modify accepted-event history.
- Change grant expiration timestamps.
- Create new access grants.
- Extend access TTL.
- Modify firewall rules independently.
- Modify firewall backups.
- Change the configured firewall backend.
- Change installation mode.

Recovery must never recreate access that has expired or been revoked.

## 16. Firewall Modes

The architecture defines two firewall modes.

### 16.1 Preserve

Preserve mode is the only mode currently supported by the application runtime.

It preserves administrator-owned firewall configuration and manages GitGate-owned temporary permissions.

Existing administrator firewall policies remain effective.

Preserve mode does not guarantee that unrelated inbound ports are closed.

### 16.2 Secure

Secure mode is planned functionality.

Its intended behavior is to establish a controlled inbound default-deny policy while preserving explicitly permitted permanent access.

A complete implementation requires:

- Effective firewall policy analysis.
- Permanent allowed port enforcement.
- Administrator connectivity protection.
- Conflict-aware configuration changes.
- Backups.
- Safe restoration.
- Verification of the effective packet-filtering behavior.

The application runtime currently rejects Secure mode.

The configuration model's acceptance of the `secure` value does not mean that Secure mode is available.

## 17. Testing Strategy

Testing is divided into common application behavior and platform-specific behavior.

### 17.1 Common Application

Tests must cover:

- Configuration loading and validation.
- GitHub communication.
- Repository snapshot consistency.
- Inventory validation.
- Event sequence validation.
- Event fingerprinting.
- Target resolution.
- Grant acceptance.
- Global maximum TTL.
- Persistent ledger behavior.
- Restart recovery.
- Grant expiration.
- Disabled-server revocation.
- Firewall failure handling.
- Duplicate grant handling.

### 17.2 Linux Platform

Tests must cover:

- Backend discovery.
- Linux command execution.
- Native nftables preparation.
- iptables preparation.
- Backend validation.
- Detected installation preparation.
- Configuration backend update.
- Runtime rule creation and removal.
- Ownership markers.
- IPv4 and IPv6.
- TCP and UDP.
- Preservation of unrelated rules.
- Missing or conflicting infrastructure.
- Command failures.
- Preparation rollback.

Live integration testing against actual Linux firewall implementations remains required.

### 17.3 Windows Platform

Tests must cover:

- Windows Defender Firewall integration.
- Rule creation and removal.
- Exact remote source IP.
- TCP and UDP.
- IPv4 and IPv6.
- Rule identity.
- Ownership validation.
- Duplicate rule handling.
- PowerShell execution failures.

Live integration testing on supported Windows versions remains required.

### 17.4 Future Installation Testing

When complete installation tooling is implemented, additional tests must cover:

- Manual installation.
- Non-interactive installation.
- GitHub credential validation.
- Server registration.
- Concurrent registration.
- Server identity preservation.
- Service installation.
- Firewall preparation.
- Upgrade and rollback.
- Uninstallation.
- Persistent state preservation.

## 18. Effective Firewall Testing

Successful rule creation is not sufficient evidence of correct network behavior.

Live integration tests must verify actual packet filtering.

Required scenarios include:

- A valid source IP can connect through an active grant.
- An unlisted source IP cannot use that grant.
- A different protocol does not match the permission.
- A different destination port does not match the permission.
- Expired grants no longer permit new connections.
- Multiple grants preserve access until the last applicable grant expires.
- Existing administrator deny rules remain effective.
- Preserve mode does not modify unrelated administrator rules.
- Firewall reloads do not silently remove required GitGate infrastructure.

IPv4 and IPv6 must be tested independently.

Secure-mode scenarios must be added only when Secure mode is implemented.

## 19. Release Process

Official release publication is a planned project capability.

The release process should eventually publish artifacts through GitHub Releases.

Each official release should include:

- Linux amd64 executable or distribution.
- Windows amd64 executable or distribution.
- SHA-256 checksums.
- Release notes.
- Version information.
- Compatibility information.
- Relevant documentation.

Release artifacts must be verified before publication.

Automated release packaging and publication are not currently documented as an implemented CI workflow.

## 20. Versioning

GitGate follows Semantic Versioning.

Format:

    MAJOR.MINOR.PATCH

Version changes:

- MAJOR: incompatible architecture, configuration or persistent-state changes.
- MINOR: backward-compatible functionality.
- PATCH: backward-compatible fixes.

Persistent-state format changes must be documented.

Release notes must describe relevant configuration and migration changes.

## 21. Release Quality Requirements

Before a stable release, the project must verify:

- Common application tests.
- Linux firewall backend tests.
- Windows firewall backend tests.
- Cross-platform builds.
- Configuration compatibility.
- Persistent state recovery.
- TTL enforcement.
- Disabled-server revocation.
- Effective firewall behavior.
- Installation preparation workflow.
- Installation and uninstallation workflows when implemented.
- Upgrade and migration procedures when implemented.
- Release artifact integrity.

A successful compilation alone is not sufficient for a stable release.

Unsupported configurations and incomplete platform functionality must be clearly documented.

## 22. Release Philosophy

GitGate prioritizes predictable behavior and a small operational footprint.

The project must preserve these principles:

- One shared application core.
- Simple local configuration.
- GitHub as the control plane.
- Exact source-IP restrictions.
- Reliable TTL enforcement.
- Persistent grant state.
- Safe firewall ownership.
- No blind modification of administrator configuration.
- Recoverable application state.
- Consistent Linux and Windows behavior.

Features must not be advertised as supported until their implementation and verification are complete.