# GitGate

A Git-based temporary network access control application for Linux and Windows servers. It manages firewall rules to restrict access to listening ports, allowing authorized IP addresses to connect only for explicitly defined periods.

GitGate is an open-source utility designed to provide temporary network access to trusted users without exposing administrative services permanently to the public Internet.

GitGate retrieves server inventory, access policies and access events from a private Git repository. Repository access is implemented through a provider abstraction.

The currently implemented provider is GitHub. GitLab, Gitea, Forgejo and Bitbucket are planned providers.

## Why GitGate?

Publicly exposed SSH, RDP and other administrative services are continuously scanned and targeted by automated attacks.

GitGate addresses this problem with a simple approach:

- Keep administrative ports closed by default.
- Grant temporary access to trusted users.
- Restrict each grant to an exact source IP address.
- Automatically remove access when its time limit expires.
- Manage access centrally through a Git repository.

GitGate follows a trusted-user model. It is designed to reduce exposure to external threats, not to provide a comprehensive Zero Trust security platform.

## How It Works

1. An administrator or trusted user creates an access event in the organization's private control repository.
2. GitGate periodically checks the repository for new events.
3. The server validates the event and resolves its target servers.
4. Accepted grants are stored in a local persistent ledger.
5. GitGate applies the corresponding temporary firewall permissions.
6. Permissions expire automatically according to their original expiration timestamps.

The repository distributes new configuration and access events. The local ledger remains authoritative for grants already accepted by a server.

Communication with the repository provider uses outbound HTTPS.

## Repository Providers

GitGate uses a provider-independent repository interface.

The intended supported providers are:

| Provider | Status |
|---|---|
| GitHub | Implemented |
| GitLab, including Self-Managed | Planned |
| Gitea | Planned |
| Forgejo | Planned |
| Bitbucket | Planned |

The configuration layer recognizes all five provider identifiers. Recognition does not mean that a provider is operational: currently, the service can initialize only the GitHub provider.

Provider-specific API and authentication logic is kept separate from application and domain logic.

## Key Design Principles

- **Simple access model** — temporary grants for trusted users.
- **Exact source IP** — no unrestricted source ranges.
- **Automatic expiration** — access is time-limited.
- **Persistent state** — accepted grants survive service restarts.
- **Consistent configuration** — each polling cycle uses one Git commit snapshot.
- **Safe recovery** — software recovery must never recreate grants or extend their lifetime.
- **Provider independence** — application logic does not depend on a specific Git hosting platform.
- **No management port** — no inbound API or web interface is required.

## Architecture

GitGate is designed around two independent services:

| Component | Responsibility | Status |
|---|---|---|
| GitGate | Repository polling, event validation, access lifecycle and firewall reconciliation | Implemented |
| GitGateHealth | Health monitoring and controlled software recovery | Planned |

Both components are intended to use a shared Go codebase where appropriate.

GitGateHealth must never modify access history, grant expiration timestamps, firewall rules or firewall configuration backups.

## Firewall Modes

The architecture defines two firewall modes.

### Preserve

Preserves the administrator's existing firewall policy and manages only GitGate-owned temporary permissions.

This mode does not guarantee that unrelated inbound ports are closed. Existing administrator firewall rules remain effective.

**Status: Implemented.**

### Secure

Establishes a controlled inbound default-deny policy, retaining explicitly selected permanent ports and allowing other access only through valid temporary grants.

Secure mode requires inspection, backup, controlled migration and verification of the effective firewall policy.

**Status: Not implemented.**

The current application runtime supports Preserve mode only.

## Linux Firewall Backends

GitGate supports three Linux packet-filtering backends:

- **nftables** — native nftables management.
- **iptables** — iptables legacy.
- **iptables-nft** — iptables using the nftables kernel infrastructure.

UFW and firewalld are not separate GitGate backends. GitGate identifies and manages the underlying packet-filtering mechanism.

The selected backend is stored in the local configuration under `firewall.backend`.

The running application validates and uses this configured backend rather than silently selecting another one.

### Linux Initial Installation

The Linux CLI provides an interactive initial installation command:

    gitgate install --config /etc/gitgate/gitgate.yaml

The installer currently supports Linux and the GitHub repository provider. It:

1. Prompts for the private control repository and branch.
2. Uses the operating-system hostname as the inventory server name.
3. Requests two different GitHub fine-grained Personal Access Tokens through hidden terminal input.
4. Validates the bootstrap token's repository write access.
5. Checks for an existing server registration under the hostname.
6. Reuses the registered UUIDv4 or generates a new one.
7. Initializes the control repository when appropriate, registers the server in `inventory.yaml`, and creates `access/initial.yaml` if missing.
8. Verifies that the runtime token can read and decode `inventory.yaml`.
9. Stores only the runtime token in the platform credential store.
10. Detects and prepares the Linux firewall backend.
11. Writes the initial local configuration without overwriting an existing file.

Token permissions must be configured by the administrator:

- Bootstrap token: repository Contents read/write access.
- Runtime token: repository Contents read access only.

The installer verifies runtime read access but cannot prove that the runtime token has no write permission. The administrator must ensure that the runtime token is configured without write permissions.

The bootstrap token is used only during installation and is not persisted. The runtime token is used by the service. On Linux it is stored in `/etc/gitgate/github.token` with mode `0600`. On Windows the credential implementation uses Windows Credential Manager, although the interactive installer is currently Linux-only.

The command prepares firewall infrastructure and creates the initial configuration. It does not install the executable, create or configure a systemd service, enable automatic startup, or provide an uninstaller.

## Local Configuration

A sample local configuration is provided in [`config.example.yaml`](config.example.yaml).

The provider-neutral configuration format is:

    server:
      id: "550e8400-e29b-41d4-a716-446655440000"

    repository:
      provider: github
      url: "https://github.com/organization/gitgate-control"
      branch: main

    poll_interval: 30s

    access:
      global_max_ttl: 24h

    firewall:
      mode: preserve
      backend: nftables

    state:
      path: "/var/lib/gitgate/state.jsonl"

Important settings:

- `server.id` — stable UUIDv4 identifying the local server.
- `repository.provider` — repository provider identifier.
- `repository.url` — URL of the private control repository.
- `repository.branch` — branch containing the control configuration.
- `poll_interval` — repository polling interval.
- `access.global_max_ttl` — local maximum grant duration.
- `firewall.mode` — currently `preserve`.
- `firewall.backend` — Linux backend selection: `nftables`, `iptables` or `iptables-nft`.
- `state.path` — local persistent state file.

Currently, `repository.provider: github` is the only operational provider. Other provider identifiers are accepted by configuration validation but rejected during provider initialization because their implementations are not yet available.

The configuration loader temporarily retains support for the legacy GitHub configuration format:

    github:
      repository: "organization/gitgate-control"
      branch: main
      poll_interval: 30s

New and legacy repository settings must not be mixed in the same configuration.

The Linux backend must match the firewall infrastructure prepared on the server.

## Control Repository

Each organization maintains one private control repository for its GitGate configuration.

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

The exact API and authentication requirements depend on the configured repository provider.

At present, the GitHub implementation uses GitHub repository access. Other providers will receive their own provider-specific implementations.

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

Grant expiration is based on the original accepted expiration timestamp. Restarting the application or polling the repository does not extend an existing grant.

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

Repository credentials must be stored using platform-appropriate secure mechanisms. They must not appear in logs, command-line arguments or diagnostic output.

The planned provider implementations must preserve the same application-level security requirements while using provider-specific authentication and API mechanisms.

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

The repository provides the GitGate executable and an interactive Linux initial installation workflow for the GitHub provider.

The following functionality is not yet implemented:

- Windows installer.
- Uninstaller.
- systemd service installation and management.
- Windows service registration.
- Provider-independent installation for providers other than GitHub.
- Ansible deployment.
- Automated application upgrades.
- Separate GitGateHealth executable.
- Secure firewall mode.
- Firewall backup and restoration workflow.
- GitLab provider.
- Gitea provider.
- Forgejo provider.
- Bitbucket provider.

The existing `gitgate install` command performs initial GitHub repository registration, provisions separate bootstrap and runtime credentials, prepares Linux firewall infrastructure and writes the initial local configuration. It is not a complete operating-system installation workflow.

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
- Provider-independent repository reader interface.
- GitHub repository integration.
- GitHub repository provider factory integration.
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
- Linux interactive initial installer with GitHub bootstrap/runtime tokens and server registration.
- Configuration persistence of the detected Linux backend.

The configuration layer recognizes the planned provider identifiers, but only GitHub is currently implemented as a working repository provider.

Windows installation, service lifecycle management, provider implementations beyond GitHub, Secure mode, health monitoring and automated release packaging remain future work.

## License

See the repository license file.