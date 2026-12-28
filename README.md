
# GitGate

A Git-based temporary network access control application for Linux and Windows servers. GitGate manages firewall rules to restrict access to network services, allowing authorized IP addresses to connect only for explicitly defined periods.

GitGate is an open-source utility designed to reduce the exposure of administrative interfaces, databases, infrastructure panels and other network services to the public Internet.

GitGate retrieves server inventory, access policies and access events from a private Git repository. Repository access is implemented through a provider-independent abstraction.

Supported repository providers:

- GitHub
- GitLab, including Self-Managed
- Gitea
- Forgejo
- Bitbucket Cloud

## Why GitGate?

Publicly exposed SSH, RDP, database ports and administration panels are continuously scanned and targeted by automated attacks.

GitGate addresses this problem with a simple approach:

- Keep protected ports closed by default when Secure Mode is enabled.
- Grant temporary access to trusted users.
- Restrict each grant to an exact source IP address.
- Automatically remove access when its time limit expires.
- Manage access centrally through a Git repository.
- Avoid exposing an additional management API or web interface.

GitGate follows a trusted-user model. It is designed to reduce exposure to external threats, not to provide a comprehensive Zero Trust security platform.

## What Can You Protect with GitGate?

GitGate works at the network layer (TCP and UDP). It does not need to understand the application protocol running behind a port.

In **Secure Mode**, practically any network service can be protected by the firewall: its port remains inaccessible unless it is explicitly allowed by the permanent firewall configuration or a valid temporary access grant.

Examples include:

### Remote Access

- SSH — TCP `22`
- RDP — TCP `3389`
- WinRM / PowerShell Remoting — TCP `5985` and `5986`
- VNC — commonly TCP `5900`

### Server and Container Management Panels

- Proxmox VE — TCP `8006`
- Cockpit — TCP `9090`
- Portainer — commonly TCP `9443`
- Webmin — commonly TCP `10000`
- Nginx Proxy Manager — commonly TCP `81` for its administration interface
- Traefik Dashboard
- 3X-UI and other VPN management panels

### Databases and Data Services

Protect direct database access and connect from tools such as DataGrip, DBeaver or database clients without leaving database ports permanently exposed to the public Internet.

- PostgreSQL — TCP `5432`
- MySQL / MariaDB — TCP `3306`
- Redis — TCP `6379`
- MongoDB — TCP `27017`
- ClickHouse — TCP `8123` (HTTP) and `9000` (native protocol)

### DevOps, Monitoring and Infrastructure

- Kubernetes API — TCP `6443`
- Grafana — commonly TCP `3000`
- Prometheus — commonly TCP `9090`
- Zabbix
- Private Git servers
- Container registries
- CI/CD services
- Internal administration and monitoring interfaces

### VPN and Proxy Endpoints

- OpenVPN — commonly UDP `1194` (or TCP, depending on configuration)
- SOCKS5 proxies
- HTTP/HTTPS proxies
- WireGuard — commonly UDP `51820`
- Custom VPN and tunneling endpoints
- Custom management ports

These are examples, not a fixed list of supported applications. GitGate does not need a dedicated integration for each service. If a service accepts network connections over TCP or UDP, its listening port can be managed by the firewall.

**Important:** The ports above are common defaults, not mandatory values. Configure GitGate for the actual ports and protocols used by your services. Some applications use different ports or multiple ports.

In Preserve Mode, GitGate manages only its own temporary permissions and does not close unrelated ports. Use Secure Mode when you want a default-deny inbound policy.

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

GitGate uses a provider-independent repository interface. Provider-specific API and authentication logic is isolated from application and domain logic.

| Provider | Status |
|---|---|
| GitHub | Implemented |
| GitLab, including Self-Managed | Implemented |
| Gitea | Implemented |
| Forgejo | Implemented |
| Bitbucket Cloud | Implemented |
| Bitbucket Data Center | Not supported |

All five supported providers implement repository reading and installation bootstrap operations.

## Key Design Principles

- **Simple access model** — temporary grants for trusted users.
- **Exact source IP** — no unrestricted source ranges.
- **Automatic expiration** — access is time-limited.
- **Persistent state** — accepted grants survive service restarts.
- **Consistent configuration** — each polling cycle uses one Git commit snapshot.
- **Safe recovery** — software recovery must never recreate grants or extend their lifetime.
- **Provider independence** — application logic does not depend on a specific Git hosting platform.
- **No management port** — no inbound API or web interface is required.
- **Default-deny option** — Secure Mode can restrict inbound traffic to explicitly permitted services and temporary grants.

## Architecture

GitGate is designed around two independent services:

| Component | Responsibility | Status |
|---|---|---|
| GitGate | Repository polling, event validation, access lifecycle and firewall reconciliation | Implemented |
| GitGateHealth | Health monitoring and controlled software recovery | Planned |

Both components are intended to use a shared Go codebase where appropriate.

GitGateHealth must never modify access history, grant expiration timestamps, firewall rules or firewall configuration backups.

## Firewall Modes

GitGate provides two firewall modes.

### Preserve

Preserves the administrator's existing firewall policy and manages only GitGate-owned temporary permissions.

- Existing administrator firewall rules remain effective.
- GitGate adds and removes temporary permissions for accepted grants.
- Unrelated firewall configuration is not intentionally replaced.
- This mode does not guarantee that unrelated inbound ports are closed.

**Status: Implemented on Linux and Windows.**

### Secure

Establishes a controlled inbound default-deny policy.

- Inbound traffic is denied by default.
- Explicitly configured permanent ports remain accessible.
- Temporary access grants allow exact source IP, protocol and destination port combinations.
- Temporary permissions are removed when their grants expire.
- The firewall policy is prepared and verified before Secure Mode is activated.

Secure Mode changes the effective inbound firewall policy. Administrators must review the consequences and ensure that required management and service ports are included in the permanent allowed ports configuration.

**Status: Implemented on Linux. Windows implementation is planned.**

## Linux Firewall Backends

GitGate supports three Linux packet-filtering backends:

- **nftables** — native nftables management.
- **iptables-legacy** — direct iptables and ip6tables management.
- **iptables-nft** — uses the nftables backend because it shares the nftables kernel ruleset.

UFW and firewalld are not separate GitGate backends. GitGate identifies and manages the underlying packet-filtering mechanism.

The selected backend is stored in the local configuration under `firewall.backend`.

The running application validates and uses this configured backend rather than silently selecting another one.

Secure Mode uses a default-deny inbound policy and explicitly configured permanent ports. Existing firewall policy may be changed when Secure Mode is prepared. Administrators should review their firewall requirements before enabling it.

## Installation

The Linux CLI supports both interactive installation and non-interactive automated installation.

### Interactive Installation

The interactive installation command is:

    gitgate install --config /etc/gitgate/gitgate.yaml

The installer requests the required repository and credential information through terminal input. It performs repository bootstrap, validates runtime read access, prepares the Linux firewall and writes the initial configuration.

### Automated Installation

The installer also supports non-interactive operation, suitable for automation tools such as Ansible.

The automated installation supports all five repository providers:

- GitHub
- GitLab
- Gitea
- Forgejo
- Bitbucket Cloud

The installation mode is selected explicitly:

    --firewall-mode preserve
    --firewall-mode secure

Permanent firewall ports can be supplied using:

    --permanent-allowed-ports 22/tcp,443/tcp,51820/udp

Bootstrap and runtime tokens are supplied through protected secret files rather than command-line arguments.

Example:

    gitgate install \
      --provider gitlab \
      --repository https://gitlab.example.com/organization/gitgate-control \
      --branch main \
      --server-name server-01 \
      --firewall-mode secure \
      --permanent-allowed-ports 22/tcp,443/tcp \
      --bootstrap-token-file /run/secrets/gitgate-bootstrap \
      --runtime-token-file /run/secrets/gitgate-runtime \
      --config /etc/gitgate/gitgate.yaml

The example uses GitLab Self-Managed. For GitHub, `--repository` accepts the `owner/repository` form.

Run the following commands to see the available options:

    gitgate --help
    gitgate install --help

The automated installation performs repository bootstrap and prepares the initial local configuration. It validates bootstrap write access, checks or creates the server registration, validates runtime read access, prepares the selected Linux firewall mode and stores the runtime credential.

The bootstrap token is not persisted. The runtime token is stored using the platform credential mechanism.

**Installation scope:** the CLI prepares GitGate for operation. It does not currently provide a complete operating-system deployment workflow, systemd service installation, Windows service registration, automatic upgrades or an uninstaller.

## Repository Credentials

GitGate uses two separate repository credentials during installation:

- **Bootstrap token** — repository read/write access, used only during installation.
- **Runtime token** — repository read access, used by the running service.

The installer verifies that the runtime token can read the repository. It cannot prove that the token has no write permissions; administrators must configure the token with read-only permissions.

The bootstrap token must never be reused as the runtime token.

Credentials must not be placed in command-line arguments, logs or diagnostic output.

On Linux, the runtime credential is stored in a protected file. On Windows, the credential implementation uses Windows Credential Manager.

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
      permanent_allowed_ports:
        - protocol: tcp
          port: 22
        - protocol: tcp
          port: 443

    state:
      path: "/var/lib/gitgate/state.jsonl"

Important settings:

- `server.id` — stable UUIDv4 identifying the local server.
- `repository.provider` — repository provider identifier.
- `repository.url` — URL of the private control repository.
- `repository.branch` — branch containing the control configuration.
- `poll_interval` — repository polling interval.
- `access.global_max_ttl` — local maximum grant duration.
- `firewall.mode` — `preserve` or `secure`.
- `firewall.backend` — Linux backend selection: `nftables`, `iptables` or `iptables-nft`.
- `firewall.permanent_allowed_ports` — ports that remain accessible in Secure Mode.
- `state.path` — local persistent state file.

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
- iptables-legacy.
- iptables-nft.

Implemented functionality includes:

- Backend detection.
- Firewall infrastructure preparation.
- Infrastructure validation.
- Runtime rule creation and removal.
- Preserve Mode.
- Secure Mode with default-deny inbound policy.
- Permanent allowed ports.
- Automated and interactive installation preparation.
- Configuration backend persistence.

### Windows

Windows uses Windows Defender Firewall.

The Windows implementation provides runtime firewall rule management through the platform-specific firewall integration.

Implemented:

- Preserve Mode.
- Runtime firewall rule management.

Planned:

- Secure Mode with verified default-deny inbound policy.
- Permanent allowed ports for Secure Mode.
- Automated Windows installation.
- Windows service installation and lifecycle management.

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
- Fail-closed behavior when required infrastructure is missing or invalid.
- Separation of bootstrap and runtime credentials.

GitGate does not provide a general-purpose firewall policy manager.

Preserve Mode manages only GitGate-owned temporary permissions. Secure Mode establishes a controlled inbound default-deny policy on supported platforms.

Firewall behavior is also affected by administrator-owned policies, operating-system configuration and other filtering mechanisms on the host. Administrators remain responsible for ensuring that required permanent services are allowed.

Repository credentials must be stored using platform-appropriate secure mechanisms. They must not appear in logs, command-line arguments or diagnostic output.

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

## Project Status

The current implementation provides:

- YAML configuration loading and validation.
- Provider-independent repository reader and bootstrap interfaces.
- GitHub repository integration.
- GitLab repository integration, including Self-Managed.
- Gitea repository integration.
- Forgejo repository integration.
- Bitbucket Cloud repository integration.
- Server inventory validation.
- Server identity based on UUIDv4.
- Access event processing.
- Persistent grant ledger.
- Global maximum TTL enforcement.
- Grant expiration.
- Disabled-server revocation.
- Windows Defender Firewall Preserve Mode integration.
- Linux nftables backend.
- Linux iptables-legacy backend.
- Linux iptables-nft backend.
- Linux firewall discovery and preparation.
- Linux Secure Mode.
- Permanent allowed ports for Linux Secure Mode.
- Interactive Linux installation.
- Non-interactive provider-independent Linux installation.
- Separate bootstrap and runtime credential handling.

Planned functionality includes:

- Windows Secure Mode.
- Complete Windows installation and service lifecycle management.
- systemd service installation and management.
- Uninstaller.
- Automated application upgrades.
- Separate GitGateHealth executable.
- Automated release packaging.

GitGate is under active development. The documentation distinguishes implemented functionality from planned features.

## Documentation

Architecture and implementation details are maintained in:

- [`docs/architecture/04-configuration.md`](docs/architecture/04-configuration.md)
- [`docs/architecture/06-firewall-integration.md`](docs/architecture/06-firewall-integration.md)
- [`docs/architecture/09-linux-platform.md`](docs/architecture/09-linux-platform.md)
- [`docs/architecture/10-windows-platform.md`](docs/architecture/10-windows-platform.md)
- [`docs/architecture/11-build-and-release.md`](docs/architecture/11-build-and-release.md)

## License

See the repository license file.
