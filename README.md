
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

| Component | Responsibility |
|---|---|
| GitGate | GitHub polling, event validation, access lifecycle and firewall reconciliation |
| GitGateHealth | Health monitoring and controlled software recovery |

Both components use a shared Go codebase where appropriate.

GitGateHealth must never modify access history, grant expiration timestamps, firewall rules or firewall configuration backups.

## Firewall Modes

The design specifies two installation modes.

### Preserve

Preserves the administrator's existing firewall policy and manages only GitGate-owned temporary permissions.

This mode does not guarantee that unrelated inbound ports are closed.

### Secure

Establishes a controlled inbound default-deny policy, retaining explicitly selected permanent ports and allowing other access only through valid temporary grants.

Secure mode requires inspection, backup, controlled migration and verification of the effective firewall policy.

Both modes are part of the product design. Platform-specific implementation is still in development.

## GitHub Control Repository

Each organization maintains one private GitHub repository for its GitGate configuration.

A typical repository layout:

```text
gitgate-control/
├── inventory.yaml
├── policies.yaml
└── access/
    ├── user-one.yaml
    ├── user-two.yaml
    └── administrator.yaml
```

The public GitGate repository contains application source code and documentation. It is independent of the private control repository.

## Supported Platforms

Planned initial targets:

| Platform | Firewall integration | Service manager |
|---|---|---|
| Linux amd64 | nftables | systemd |
| Windows amd64 | Windows Defender Firewall | Windows Service |

Platform-specific firewall backends, installation and recovery components are under development.

## Technology

- Go
- GitHub REST API
- YAML configuration
- Persistent local state
- Linux and Windows platform integration

## Project Status

**Pre-release — active development.**

The current codebase contains the core components for GitHub communication, configuration and event processing, persistent grant state, expiration and firewall reconciliation interfaces.

The following components are still under development:

- Application entry points and service integration.
- Linux and Windows firewall backends.
- Installation and server registration.
- GitGateHealth.
- Secure firewall policy installation and restoration.

GitGate is not yet ready for production deployment.

## Documentation

Architecture and design documentation:

[`docs/architecture/`](docs/architecture/)

## License

Apache License 2.0. See [LICENSE](LICENSE).
