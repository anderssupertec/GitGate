# GitGate

**Lightweight, GitHub-managed temporary firewall access for Linux and Windows servers.**

GitGate is an open-source utility designed to provide temporary network access to trusted users without exposing administrative services permanently to the public Internet.

Access is managed through a private GitHub repository. Users do not need a dedicated client application, and servers do not require an inbound management port.

## Why GitGate?

Publicly exposed SSH, RDP and other administrative services are continuously scanned and targeted by automated attacks.

GitGate addresses this problem with a simple approach:

- Keep administrative ports closed by default.
- Grant temporary access to trusted users.
- Restrict each grant to an exact source IP address.
- Automatically remove access when its time limit expires.
- Manage access centrally through GitHub.

GitGate follows a trusted-user model. It is designed to reduce exposure to external threats, not to provide a comprehensive Zero Trust security platform.

## How It Works

1. An administrator or trusted user creates an access event in the organization's private GitHub control repository.
2. GitGate periodically checks the repository for new events.
3. The server validates the event and resolves its target servers.
4. Accepted grants are stored in a local persistent ledger.
5. GitGate applies the corresponding temporary firewall permissions.
6. Permissions expire automatically according to their original expiration timestamps.

GitHub is used to distribute new configuration and access events. The local ledger remains authoritative for grants already accepted by a server.

Communication with GitHub uses outbound HTTPS.

## Key Design Principles

- **Simple access model** — temporary grants for trusted users.
- **Exact source IP** — no unrestricted source ranges.
- **Automatic expiration** — access is time-limited.
- **Persistent state** — accepted grants survive service restarts.
- **Consistent configuration** — each polling cycle uses one Git commit snapshot.
- **Safe recovery** — software recovery must never recreate grants or extend their lifetime.
- **No management port** — no inbound API or web interface is required.

## Architecture

GitGate is designed around two independent services:

| Component | Responsibility | Status |
|---|---|---|
| GitGate | GitHub polling, event validation, access lifecycle and firewall reconciliation | Implemented |
| GitGateHealth | Health monitoring and controlled software recovery | Planned |

Both components are intended to use a shared Go codebase where appropriate.

GitGateHealth must never modify access history, grant expiration timestamps, firewall rules or firewall configuration backups.

## Firewall Modes

The architecture defines two firewall modes.

### Preserve

Preserves the administrator's existing firewall policy and manages only GitGate-owned temporary permissions.

This mode does not guarantee that unrelated inbound ports are closed. Existing administrator firewall rules remain effective.

<badge color="success">Implemented</badge>

### Secure

Establishes a controlled inbound default-deny policy, retaining explicitly selected permanent ports and allowing other access only through valid temporary grants.

Secure mode requires inspection, backup, controlled migration and verification of the effective firewall policy.

<badge color="warning">Not implemented</badge>

The current application runtime supports Preserve mode only.

## Linux Firewall Backends

GitGate supports three Linux packet-filtering backends:

- **nftables** — native nftables management.
- **iptables** — iptables legacy.
- **iptables-nft** — iptables using the nftables kernel infrastructure.

UFW and firewalld are not separate GitGate backends. GitGate identifies and manages the underlying packet-filtering mechanism.

The selected backend is stored in the local configuration under `firewall.backend`.

The running application validates and uses this configured backend rather than silently selecting another one.

### Linux Installation Preparation

The Linux CLI provides a firewall preparation command:

    gitgate install --config /etc/gitgate/gitgate.yaml

The command:

1. Checks that it is running on Linux.
2. Loads and validates the existing configuration.
3. Detects the active packet-filtering backend.
4. Prepares GitGate-owned firewall infrastructure.
5. Validates the prepared infrastructure.
6. Saves the detected backend to `firewall.backend`.

The configuration must already contain all required application settings.

Supported backends:

- `nftables`
- `iptables`
- `iptables-nft`

The command requires sufficient operating-system privileges to inspect and prepare firewall infrastructure and update the configuration file.

It does not flush the complete firewall ruleset or intentionally modify unrelated administrator-owned firewall objects.

The command does not install the GitGate executable, create system users, configure systemd or enable automatic startup. Those tasks belong to the future complete installer.

## Local Configuration

A sample local configuration is provided in [`config.example.yaml`](config.example.yaml).

Important settings include:

- `server.id` — stable UUIDv4 identifying the local server.
- `github.repository` — private control repository in `owner/repository` format.
- `github.branch` — branch containing the control configuration.
- `github.poll_interval` — GitHub polling interval.
- `access.global_max_ttl` — local maximum grant duration.
- `firewall.mode` — currently `preserve`.
- `firewall.backend` — Linux backend selection: `nftables`, `iptables` or `iptables-nft`.
- `state.path` — local persistent state file.

The Linux backend must match the firewall infrastructure prepared on the server.

Linux requires an explicit backend selection at application startup.

The `gitgate install` command can detect and save the selected backend.

## GitHub Control Repository

Each organization maintains one private GitHub repository for its GitGate configuration.

A typical repository layout:

    gitgate-control/
    ├── inventory.yaml
    ├── policies.yaml
    └── access/
        ├── user-one.yaml
        ├── user-two.yaml
        └── administrator.yaml

The control repository contains server inventory, access policies and access events.

The public GitGate source repository and the organization's private control repository serve different purposes.

### Server Inventory

Each server has:

- A unique name.
- A UUIDv4 identifier.
- A status.
- Optional tags.

The UUID identifies the server independently of its display name.

A server marked `disabled` does not receive new grants. Existing grants are revoked through the local revocation workflow.

### Access Events

Access events describe requested temporary permissions.

The application validates events, resolves target servers and records accepted grants locally.

Previously accepted events must not be accepted again after application restart or repository polling.

## Grant Lifecycle

The application manages grant lifecycle through persistent local state.

Supported operations include:

- Grant acceptance.
- Maximum TTL enforcement.
- Grant activation.
- Expiration.
- Firewall reconciliation.
- Disabled-server revocation.

The local state store uses an append-only JSONL ledger.

Grant expiration is based on the original accepted expiration timestamp. Restarting the application or polling GitHub does not extend an existing grant.

If firewall removal fails during revocation, the grant remains `revocation_pending`. The application retries removal during a subsequent polling cycle.

After successful removal, the grant becomes `revoked`.

Re-enabling a server does not restore previously revoked grants.

## Platform Support

### Linux

Implemented firewall backends:

- Native nftables.
- iptables legacy.
- iptables-nft.

Implemented functionality includes:

- Backend detection.
- Firewall infrastructure preparation.
- Infrastructure validation.
- Runtime rule creation and removal.
- Linux installation preparation command.
- Configuration backend persistence.

The application uses the selected backend saved in the local configuration.

### Windows

Windows uses Windows Defender Firewall.

The Windows implementation provides runtime firewall rule management through the platform-specific firewall integration.

Linux firewall backend selection does not apply to Windows.

## Security Model

GitGate follows several security principles:

- Exact source IP restrictions.
- Explicit TCP and UDP protocol validation.
- Explicit destination port validation.
- Stable server identity.
- Persistent grant state.
- Maximum grant TTL.
- Ownership markers for GitGate firewall objects.
- Preservation of unrelated firewall configuration.
- Fail-closed behavior when required infrastructure is missing or invalid.

GitGate does not provide a general-purpose firewall policy manager.

It manages only the permissions required by accepted temporary grants.

Firewall behavior is also affected by administrator-owned policies and other filtering chains on the host.

## Build

The project uses Go modules and declares Go 1.25.0.

Build all packages:

    go build ./...

Run tests:

    go test -count=1 -timeout 30s ./...

Run static analysis:

    go vet ./...

Format Go source:

    gofmt -w .

### Linux amd64

PowerShell:

    $env:GOOS = "linux"
    $env:GOARCH = "amd64"
    go build -o gitgate-linux-amd64 ./cmd/gitgate

### Windows amd64

PowerShell:

    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    go build -o gitgate-windows-amd64.exe ./cmd/gitgate

## Installation Status

The repository currently provides the GitGate executable and Linux firewall installation preparation command.

The following functionality is not yet implemented:

- Complete Linux installer.
- Windows installer.
- Uninstaller.
- systemd service installation and management.
- Windows service registration.
- Interactive GitHub credential configuration.
- Automatic server registration in the control repository.
- Ansible deployment.
- Automated application upgrades.
- Separate GitGateHealth executable.
- Secure firewall mode.
- Firewall backup and restoration workflow.

The existing `gitgate install` command prepares Linux firewall infrastructure and saves the detected backend. It is not a complete operating-system installation workflow.

## Documentation

Architecture and implementation details are maintained in:

- [`docs/architecture/04-configuration.md`](docs/architecture/04-configuration.md)
- [`docs/architecture/06-firewall-integration.md`](docs/architecture/06-firewall-integration.md)
- [`docs/architecture/09-linux-platform.md`](docs/architecture/09-linux-platform.md)
- [`docs/architecture/11-build-and-release.md`](docs/architecture/11-build-and-release.md)

The documentation distinguishes implemented functionality from planned features.

## Project Status

GitGate is under active development.

The current implementation provides:

- YAML configuration loading and validation.
- GitHub repository integration.
- Server inventory validation.
- Server identity based on UUIDv4.
- Access event processing.
- Persistent grant ledger.
- Global maximum TTL enforcement.
- Grant expiration.
- Disabled-server revocation.
- Windows Defender Firewall integration.
- Linux nftables backend.
- Linux iptables legacy backend.
- Linux iptables-nft backend.
- Linux firewall discovery and preparation.
- Linux installation preparation CLI.
- Configuration persistence of the detected Linux backend.

Complete installers, service lifecycle management, Secure mode, health monitoring and automated release packaging remain future work.

## License

See the repository license file.