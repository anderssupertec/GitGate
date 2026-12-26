# Build and Release

## 1. Project Structure

GitGate uses one Go codebase with a shared application core and platform-specific implementations.

The shared core includes:

- GitHub client.
- Configuration manager.
- Event processor.
- Access manager.
- TTL manager.
- Persistent state manager.
- Firewall reconciliation coordinator.
- Health reporting.

Platform-specific implementations provide:

- Firewall integration.
- Service management.
- Operating-system-specific state handling.
- Installation and uninstallation.

The project must not maintain separate application cores for Linux and Windows.

## 2. Official Build Targets

Initial official architectures:

- Linux amd64.
- Windows amd64.

Official executables:

| Platform | Executable |
|---|---|
| Linux | `gitgate` |
| Linux | `gitgate-health` |
| Windows | `gitgate.exe` |
| Windows | `gitgate-health.exe` |

Additional architectures may be considered later without changing the core architecture.

## 3. Build Requirements

Builds must be reproducible to the extent practical.

The release process must record:

- Git commit.
- Version.
- Build platform.
- Go toolchain version.
- Build configuration.

Platform-specific code must be selected through Go build constraints where appropriate.

Common functionality must remain in shared packages.

## 4. Distribution Contents

Each official distribution must include:

- GitGate executable.
- GitGateHealth executable.
- Installation scripts or installer.
- Uninstallation scripts.
- Platform service definitions or registration components.
- Firewall integration components.
- Required documentation.
- Version information.

Linux and Windows distributions must be published separately.

## 5. Installer Requirements

The installer is responsible for initial server configuration, GitHub registration and firewall integration.

It must:

1. Check operating-system compatibility.
2. Verify required privileges.
3. Ask the administrator for the exact URL of the private GitHub control repository.
4. Validate the repository address.
5. Open the GitHub Fine-grained PAT creation page in a browser, prefilled with the available token settings where supported.
6. Accept the generated token through a hidden input field.
7. Validate the token and verify access to the intended repository.
8. Generate a UUIDv4 if the server does not already have an identity.
9. Preserve an existing server ID during upgrades and redeployment.
10. Register the server in the GitHub inventory.
11. Detect the active firewall manager.
12. Offer both installation modes.
13. Configure GitHub repository settings.
14. Configure the local global maximum TTL.
15. Create protected persistent state directories.
16. Install GitGate and GitGateHealth services.
17. Verify service startup and firewall integration.

The installer must not complete registration if the repository or token is invalid or the required permissions are unavailable.

The running GitGate service uses the configured token for reading repository data. It does not modify repository contents during normal operation.

## 6. Firewall Installation Modes

Every platform installer must offer:

### 6.1 Preserve Existing Firewall Policy

The installer must:

- Preserve existing administrator firewall rules.
- Configure GitGate-owned temporary access rules.
- Verify that GitGate rules are installed correctly.
- Avoid modifying unrelated firewall configuration.

This mode does not guarantee that other inbound ports are closed.

### 6.2 Secure Firewall Policy

The installer must:

- Inspect the existing effective firewall policy.
- Ask the administrator to select permanent inbound ports.
- Identify conflicting inbound allow rules.
- Preserve the original configuration needed for restoration.
- Disable conflicting rules where safely supported.
- Install GitGate-controlled inbound policy.
- Verify effective default-deny behavior.
- Verify administrative connectivity.
- Complete installation only after successful verification.

If Secure mode cannot be reliably enforced, the installer must fail safely.

Examples include unsupported Linux firewall configurations and Windows Group Policy conflicts.

The installer must not silently downgrade to Preserve mode or report Secure mode as successful when its requirements are not met.

## 7. Firewall Backup and Restoration

Secure mode requires persistent backup and change-tracking information.

The backup must survive service restarts and software upgrades.

The installer and uninstaller must distinguish:

- Original administrator configuration.
- Changes made by GitGate.
- Subsequent administrator modifications.

Restoration must be conflict-aware.

GitGate must not blindly overwrite later administrator changes.

If safe restoration is impossible, the installer or uninstaller must report the problem and preserve the backup for administrative recovery.

GitGateHealth must never modify or recreate firewall backups.

## 8. Server Registration and Deployment

Each organization uses one private GitHub control repository for all its GitGate servers.

The public GitGate source repository is separate and is not used for operational server configuration.

Server registration is performed by the installer during initial setup or by an authorized deployment process.

Ansible is a supported deployment option.

### 8.1 Manual Installation

During manual installation:

1. The administrator enters the exact private control repository URL.
2. The installer opens the GitHub token creation page.
3. The administrator selects the intended repository and verifies the requested permissions.
4. The administrator generates a Fine-grained PAT.
5. The administrator enters the token into the installer through hidden input.
6. The installer validates the token.
7. The installer registers the server in `inventory.yaml`.
8. The installer completes local configuration and service installation.

The required token permissions are:

- Contents: Read and write.
- Metadata: Read-only.

The token must be restricted to the organization's private control repository.

### 8.2 Ansible Deployment

Ansible must support non-interactive installation and registration.

The repository URL and GitHub token are supplied through protected Ansible variables.

GitHub credentials must be stored in Ansible Vault.

The deployment process must:

- Pass registration parameters securely to the installer.
- Avoid plaintext secrets in inventory files and logs.
- Perform the same repository and token validation as manual installation.
- Register the server automatically.
- Preserve an existing server ID.
- Complete installation without interactive input.

### 8.3 GitHub Token

GitGate 1.0 uses one Fine-grained PAT for registration and subsequent service operation.

Required permissions:

- Contents: Read and write.
- Metadata: Read-only.

The token is stored locally with appropriate operating-system permissions.

The token must not appear in logs, command-line arguments or diagnostic output.

Although the token technically has write permission, the running GitGate service uses it only for reading repository data and does not perform repository modifications during normal operation.

### 8.4 Registration Process

The deployment or installation process must:

- Generate a UUIDv4 if the server has no existing ID.
- Preserve an existing ID.
- Register the server in the GitHub inventory.
- Handle concurrent inventory changes safely.
- Verify successful registration.

Registration must be idempotent.

Redeployment must not create a new identity for an existing server.

### 8.5 Concurrent Registration

Multiple servers may be registered simultaneously in the same private control repository.

GitHub inventory updates must use the current file SHA to prevent overwriting concurrent changes.

If an update fails because the file has changed:

1. Re-read the latest `inventory.yaml`.
2. Check whether the server ID is already registered.
3. Check for an existing matching registration.
4. Add the new server entry to the latest inventory.
5. Retry the update.

Retries must be bounded.

A successful registration must never overwrite or remove registrations created by other concurrent installation processes.

### 8.6 Server Identity and Lifecycle

The server ID must remain stable across:

- Service restarts.
- Software upgrades.
- Redeployment.
- Operating-system reinstallation when an existing ID can be restored from backup.

A genuinely new server receives a new UUIDv4.

Duplicate server IDs must be detected. Registration must stop if an ID already belongs to another server and the conflict cannot be safely resolved.

The inventory supports two server statuses:

- `active`
- `disabled`

A disabled server does not accept new grants.

Previously accepted grants remain governed by their original expiration timestamps.

Uninstallation must not automatically delete the server entry from `inventory.yaml`.

When a server is decommissioned, the administrator should normally mark its inventory entry as `disabled`.

The server entry and ID remain available for historical consistency and possible future reactivation.

## 9. Upgrade Requirements

Software upgrades must preserve:

- Server ID.
- Local accepted-event ledger.
- First acceptance timestamps.
- Grant expiration timestamps.
- Resolved access resources.
- GitHub repository settings.
- GitHub token.
- Global maximum TTL.
- Installation mode.
- Permanent allowed ports.
- Firewall migration backup.
- Firewall ownership metadata.

An upgrade must never:

- Reset the event history.
- Reaccept previously accepted grants.
- Extend TTL.
- Restore expired access.
- Replace administrator firewall configuration.
- Silently change installation mode.

Upgrades must be backward-compatible with supported persistent state formats or provide an explicit, validated migration procedure.

If a state migration fails, the original state must remain recoverable.

## 10. Health and Recovery

GitGateHealth is distributed and installed as a separate service.

It monitors actual GitGate functionality and may restart the main service or restore verified application binaries.

It must not modify:

- Event history.
- Persistent access state.
- Grant expiration.
- Firewall configuration.
- Firewall backups.
- Installation mode.
- Permanent allowed ports.

Recovery must not create access or extend TTL.

## 11. Testing Strategy

Testing must cover four areas.

### 11.1 Common Core

Tests include:

- GitHub communication.
- Repository snapshot consistency.
- Configuration validation.
- Event sequence validation.
- Event fingerprinting.
- Target resolution.
- Grant acceptance.
- TTL calculation.
- Persistent ledger behavior.
- Restart recovery.
- Clock changes.
- GitHub communication errors.

### 11.2 Linux Platform

Tests include:

- Native nftables.
- UFW.
- firewalld.
- Multiple firewall managers.
- systemd integration.
- IPv4 and IPv6.
- Firewall reloads.
- Secure-mode migration and restoration.
- Administrative connectivity protection.
- Interactive installation.
- Non-interactive Ansible installation.
- GitHub server registration.

### 11.3 Windows Platform

Tests include:

- Windows Defender Firewall.
- Windows Service Control Manager.
- IPv4 and IPv6.
- Firewall profiles.
- Group Policy interactions.
- Secure-mode migration and restoration.
- Administrative connectivity protection.
- Interactive installation.
- Non-interactive Ansible installation.
- GitHub server registration.

### 11.4 Health and Recovery

Tests include:

- Main service termination.
- Service restart.
- Repeated failure.
- Recovery backoff.
- Verified binary restoration.
- Ledger corruption.
- Missing firewall backup.
- Firewall manager failure.
- Time synchronization anomalies.

## 12. Effective Firewall Testing

Successful rule creation is not sufficient evidence of correct operation.

Tests must verify actual packet-filtering behavior.

Required scenarios include:

- Valid source IP can connect through an active grant.
- Unlisted source IP cannot use that grant.
- Wrong protocol is rejected.
- Wrong destination port is rejected.
- Expired grants no longer permit new connections.
- Multiple grants preserve access until the last applicable grant expires.
- Permanent allowed ports work in Secure mode.
- Other inbound ports are denied in Secure mode.
- Preserve mode does not modify existing administrator rules.
- Existing administrator deny rules remain effective.
- Firewall reloads do not silently remove intended GitGate policy.
- Restoration does not overwrite subsequent administrator changes.

Testing must include IPv4 and IPv6 independently.

## 13. Release Process

Official releases are published through GitHub Releases.

Each release must include:

- Linux amd64 distribution.
- Windows amd64 distribution.
- SHA-256 checksums.
- Release notes.
- Version information.
- Compatibility information.
- Relevant documentation updates.

Release artifacts must be verified before publication.

## 14. Versioning

GitGate follows Semantic Versioning.

Format:

`MAJOR.MINOR.PATCH`

Version changes:

- MAJOR: incompatible architecture, configuration or persistent-state changes.
- MINOR: backward-compatible functionality.
- PATCH: backward-compatible fixes.

Persistent-state format changes must be documented.

## 15. Release Quality Requirements

A release must not be published as stable unless:

- Common core tests pass.
- Supported Linux backend tests pass.
- Supported Windows backend tests pass.
- Health and recovery tests pass.
- Effective firewall behavior is verified.
- Both installation modes are tested.
- Manual installation and registration are tested.
- Ansible installation and registration are tested.
- Concurrent server registration is tested.
- Upgrade and restoration procedures are tested.
- Release artifacts and checksums are verified.

Unsupported configurations must be clearly documented.

## 16. Release Philosophy

GitGate prioritizes predictable behavior over feature count.

A release must preserve the project's core principles:

- Simple deployment.
- Small attack surface.
- Trusted-user access model.
- GitHub as the single control plane.
- Automatic firewall integration.
- Reliable TTL enforcement.
- Safe configuration restoration.
- Recoverable persistent state.
- Consistent Linux and Windows operation.