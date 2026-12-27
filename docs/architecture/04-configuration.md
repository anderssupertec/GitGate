# Configuration

## 1. Configuration Overview

GitGate uses two configuration sources:

1. GitHub repository configuration — server inventory, access policies and user access events.
2. Local server configuration — server identity, GitHub connection settings and platform-specific settings.

GitGate uses two separate GitHub repositories:

- **Public GitGate repository** — source code, documentation and software releases.
- **Private control repository** — operational configuration and access management for a specific organization.

Each organization using GitGate maintains its own private control repository.

One private control repository can manage any number of Linux and Windows servers belonging to that organization.

GitHub is the source of new configuration and access events.

The local persistent state is authoritative for grants already accepted by the server.

The running GitGate service uses the configured GitHub token to read repository data. Although the token technically has read/write permissions, the service does not perform repository modifications during normal operation.

Server registration and repository modifications are intended to be performed by the installer or a separate authorized administrative process. Automated registration is not yet implemented.

## 2. GitHub Repository Structure

The recommended private control repository structure is:

    gitgate-control/
    ├── inventory.yaml
    ├── policies.yaml
    └── access/
        ├── alexey.yaml
        ├── elena.yaml
        └── admin.yaml

All files must be validated before their contents are used.

A processing cycle must use one consistent Git commit SHA for all configuration and event files.

The public GitGate source repository is independent of this private control repository.

## 3. Server Inventory

The inventory defines registered servers and their attributes.

Example:

    servers:
      vps-01:
        id: "550e8400-e29b-41d4-a716-446655440000"
        tags:
          - prod
          - web
        status: active

      vps-02:
        id: "a3c5f8e2-7d91-4b60-9e24-123456789abc"
        tags:
          - staging
        status: active

### 3.1 Server Identity

Every server must have a unique `Server.id`.

Requirements:

- UUIDv4.
- Generated during installation or registration.
- Stable across restarts and software upgrades.
- Preserved during redeployment.
- Never regenerated automatically for an already registered server.

Ansible or another deployment process must preserve an existing ID.

After an operating system reinstallation, an existing ID should be restored from a configuration backup when available.

A genuinely new server receives a new UUIDv4.

Duplicate server IDs must be detected. Registration must stop if an ID already belongs to another server and the conflict cannot be safely resolved.

Inventory keys and hostnames are descriptive identifiers only. They are not server identities.

### 3.2 Server Status

Supported values:

- `active`
- `disabled`

An active server participates in normal GitGate access management.

A disabled server:

- Does not accept new grants.
- Retains its inventory entry and Server.id.
- Does not have its identity automatically deleted.
- Can be returned to active status by an administrator.

When a server is disabled, GitGate attempts to revoke its existing grants. If firewall removal fails, revocation remains pending and is retried during subsequent processing.

Previously revoked grants are not restored when a server becomes active again.

When a server is decommissioned, its inventory entry should normally be retained with status `disabled`.

## 4. Access Policies

Policies define the maximum access duration and other restrictions applicable to grants.

Example:

    max_duration: 8h

    allowed_protocols:
      - tcp
      - udp

The effective maximum duration is the most restrictive applicable limit:

- The global maximum TTL configured locally on the server.
- The maximum duration defined by the applicable GitHub policy.

A GitHub policy must never override or increase the local global maximum TTL.

Additional policy restrictions may be introduced when required, but should remain simple and explicit.

## 5. Access Events

Each user has a separate event file under `access/`.

Only grant events are supported.

Example:

    events:
      - id: "001"
        action: grant
        targets:
          servers:
            - vps-01
          tags: []
        source_ip: "203.0.113.25"
        protocol: tcp
        ports:
          - 22
        duration: 2h

      - id: "002"
        action: grant
        targets:
          servers: []
          tags:
            - staging
        source_ip: "198.51.100.40"
        protocol: tcp
        ports:
          - 443
        duration: 30m

### 5.1 Event Identifiers

Event IDs are strings.

They are interpreted numerically for sequence validation and ordering.

Leading zeros must be preserved.

IDs must increase strictly within each user's event history.

Gaps are allowed. Previously used IDs must never be reused.

### 5.2 Source IP

Every grant must specify one concrete source IP address.

IPv4 and IPv6 addresses are supported.

Wildcard addresses and unrestricted source ranges are prohibited.

Examples of invalid values:

- `0.0.0.0/0`
- `::/0`
- `any`
- `*`

### 5.3 Protocol and Ports

Initial supported protocols:

- TCP
- UDP

Each grant must specify one or more valid destination ports.

Protocol-specific restrictions must be validated before accepting the event.

### 5.4 Target Resolution

A grant can target specific servers, tags or both.

If both are specified, the resulting target set is the union of matching servers.

Targets are resolved when the event is first accepted.

The resolved server identities and access resources are stored in the local ledger.

Subsequent inventory or tag changes must not retroactively change an accepted grant.

A server added to a tag after an event has been accepted must not automatically receive that earlier grant.

Disabled servers must not receive new grants, including grants targeting their tags.

## 6. Firewall Installation Modes

The architecture defines two firewall installation modes. The current runtime implementation supports Preserve mode only.

### 6.1 Preserve Existing Firewall Policy

This mode preserves the existing administrator firewall policy.

GitGate:

- Uses the configured firewall backend.
- Validates the expected GitGate firewall infrastructure.
- Manages its own temporary access rules.
- Does not intentionally modify unrelated administrator rules.
- Does not guarantee that other permanently allowed inbound ports are closed.

This mode is intended for servers where the administrator wants to retain the existing firewall policy.

### 6.2 Secure Firewall Policy

This is a planned installation mode and is not currently supported by the runtime.

The intended behavior is to establish a controlled inbound default-deny policy.

During installation, the administrator explicitly selects permanent inbound ports that must remain accessible.

All other inbound access is intended to be permitted only through valid GitHub grants with exact source IP restrictions and expiration times.

The future installer must:

1. Inspect the existing effective firewall policy.
2. Identify conflicting inbound allow rules.
3. Show the administrator the proposed policy and permanent ports.
4. Preserve the original configuration needed for restoration.
5. Disable conflicting inbound allow rules within the supported scope.
6. Apply the GitGate-controlled policy.
7. Verify the effective result.
8. Roll back if the required policy cannot be established.

The installer must not report successful Secure mode installation if another firewall manager, operating-system policy or unsupported configuration prevents enforcement.

## 7. Local Server Configuration

The local configuration is stored on the server and is not committed to the GitHub repository.

A complete example is provided in the repository as `config.example.yaml`.

Example:

    server:
      id: "550e8400-e29b-41d4-a716-446655440000"

    github:
      repository: "organization/gitgate-control"
      branch: "main"
      poll_interval: 30s

    access:
      global_max_ttl: 24h

    firewall:
      mode: preserve
      backend: nftables

    state:
      path: "/var/lib/gitgate/state.jsonl"

The example uses native nftables. On another Linux installation, `firewall.backend` must match the backend detected and prepared for that server.

Supported Linux backend values:

- `nftables`
- `iptables`
- `iptables-nft`

The configuration loader rejects unknown YAML fields and validates the decoded configuration.

### 7.1 Server ID

The local server ID must match the corresponding inventory entry.

A mismatch must be reported and must not be silently corrected by generating a new identity.

### 7.2 GitHub Settings

The configuration identifies the private control repository and branch used by GitGate.

The GitHub token must have access only to the intended control repository.

The token requires:

- Contents: Read and write.
- Metadata: Read-only.

The token is used by the running service for reading repository data. The service must not modify repository contents during normal operation.

The token must be stored securely using platform-appropriate mechanisms and restricted filesystem permissions.

The token must not appear in logs, command-line arguments or diagnostic output.

### 7.3 Polling Interval

The polling interval controls how frequently GitGate checks GitHub for configuration and new events.

Polling must not extend the TTL of previously accepted grants.

Temporary GitHub communication errors are handled through ordinary request retries. Existing accepted grants continue to be managed using the local ledger.

### 7.4 Global Maximum TTL

The global maximum TTL is a local security limit.

No GitHub policy or event can increase it.

The configured value must be greater than zero.

### 7.5 Firewall Mode

The configuration currently accepts the values:

- `preserve`
- `secure`

However, the current application runtime supports only `preserve`.

Selecting `secure` does not enable Secure mode. The application entry point rejects unsupported runtime modes.

Secure mode requires a future installer, policy migration, verification and restoration implementation.

Changing modes after installation requires an explicit administrative operation. It must not happen as an automatic side effect of ordinary configuration polling.

### 7.6 Linux Firewall Backend

Linux requires an explicit `firewall.backend` selection.

Supported values:

- `nftables`
- `iptables`
- `iptables-nft`

The configured value must match the backend prepared on the server.

The running application uses the configured selection and validates the corresponding backend infrastructure. It does not automatically switch to another backend.

Windows does not require this setting.

### 7.7 Permanent Allowed Ports

The configuration loader supports a list of permanent allowed ports.

Each entry specifies:

- Protocol: `tcp` or `udp`.
- Destination port: 1–65535.

Duplicate entries and unsupported protocols are rejected.

Permanent allowed ports are intended for Secure mode and are not currently applied by the runtime.

## 8. Firewall Configuration Backup and Restoration

Secure mode requires preservation of the original firewall configuration before making changes.

The backup is local and must be stored with appropriate filesystem permissions.

It must contain sufficient information to identify:

- The original firewall configuration relevant to the migration.
- The conflicting rules disabled by the installer.
- The original state of those rules.
- The GitGate changes made during installation.
- The identifiers or fingerprints needed to recognize those changes later.
- The installation mode and platform information.

The backup must not be treated as a complete replacement for the live firewall configuration.

### 8.1 Ownership and Change Tracking

GitGate must distinguish between its own changes and subsequent administrator changes.

Before restoring a disabled rule, GitGate must verify that the rule has not been independently changed or replaced.

Restoration must be limited to changes that GitGate can safely identify and reverse.

GitGate must not overwrite unrelated firewall configuration or newer administrator modifications.

### 8.2 Backup Integrity

Backup data must be validated before use.

If backup data is missing, corrupted or inconsistent, GitGate must not attempt blind restoration.

It must report the problem and provide diagnostic information for administrative recovery.

### 8.3 Backup Lifecycle

The backup must survive:

- GitGate service restarts.
- Operating-system restarts.
- GitGate software upgrades.

GitGateHealth must never modify or recreate firewall backups.

Uninstallation must preserve the backup until restoration has been completed or an administrator has explicitly chosen to retain the current firewall configuration.

These backup and restoration requirements apply to the planned Secure mode. They are not currently implemented.

## 9. Local Persistent State

GitGate maintains local persistent state independently of GitHub.

The state includes:

- Accepted event identifiers.
- User event-file identity.
- Event fingerprints.
- First acceptance timestamps.
- Immutable expiration timestamps.
- Resolved target server identities.
- Resolved access resources.
- Processing status.
- Information required for firewall reconciliation.

The local ledger is authoritative for accepted grants.

It must not be deleted or reset during ordinary upgrades or service recovery.

The configured `state.path` identifies the local JSONL state file.

## 10. Configuration Validation

GitGate validates local configuration before starting normal application processing.

Validation includes:

- YAML syntax and structure.
- Required fields.
- UUIDv4 format.
- Control repository format.
- GitHub branch.
- Polling interval.
- Global maximum TTL.
- Firewall mode.
- Linux firewall backend selection.
- Permanent allowed port definitions.
- State file path.

Unknown YAML fields and multiple YAML documents are rejected.

Inventory and access event validation are performed separately when processing repository data.

Invalid configuration must not result in unrestricted access or an unintended firewall policy.

A configuration update must be processed consistently using one Git commit SHA.

## 11. Server Registration

Server registration is intended to be performed by the installer during initial setup or by an authorized deployment process.

Each organization uses one private control repository for all its GitGate servers.

Registration requires a GitHub Fine-grained Personal Access Token (PAT) with access restricted to that repository.

The installer and automated registration workflow are not yet implemented.

### 11.1 Manual Registration

The planned interactive installation process must:

1. Enter the exact URL of the private control repository.
2. Validate the repository address.
3. Open the GitHub token creation page in a browser, with the token name and available settings prefilled where supported.
4. Select the intended private repository and verify the requested permissions.
5. Generate the token on GitHub.
6. Accept the token through a hidden input field.

The installer must validate the token and verify that it can access and modify the intended repository.

The installer must not continue registration if the token is invalid or has insufficient permissions.

### 11.2 Ansible Registration

For automated deployment, the repository URL and GitHub token are supplied through Ansible variables protected by Ansible Vault.

The token must not be exposed in plaintext inventory files, logs or command-line arguments.

The Ansible installation process must perform the same registration and validation steps as interactive installation without requiring manual interaction.

### 11.3 Registration Token

GitGate 1.0 is designed to use one Fine-grained PAT for registration and subsequent service operation.

Required permissions:

- Contents: Read and write.
- Metadata: Read-only.

The token is restricted to the organization's private control repository.

The token is stored locally with appropriate operating-system permissions.

Although the token technically has write permission, the running GitGate service uses it only for repository reading and does not perform repository modifications during normal operation.

### 11.4 Inventory Registration

The planned registration process must:

1. Generate a UUIDv4 if the server does not already have an ID.
2. Preserve an existing ID during redeployment.
3. Read the current `inventory.yaml`.
4. Add the server entry without modifying existing server entries.
5. Commit the updated inventory to GitHub.
6. Verify successful registration.
7. Complete local configuration and service installation.

Registration must be idempotent: repeating it must not create duplicate server identities.

### 11.5 Concurrent Registration

Multiple servers may be registered simultaneously in the same private control repository.

GitHub file updates must use the current file SHA to prevent overwriting concurrent changes.

If an update fails because the file has changed:

1. Re-read the latest `inventory.yaml`.
2. Verify that the server ID has not already been registered.
3. Check for an existing matching registration.
4. Apply the new server entry to the latest inventory.
5. Retry the update.

Retries must be bounded.

A successful registration must never overwrite or remove registrations created by other concurrent installation processes.

### 11.6 Uninstallation and Registration Retention

Uninstalling GitGate must not automatically delete the server entry from `inventory.yaml`.

The administrator may change the server status to `disabled` when decommissioning the server.

The inventory entry and Server.id should be retained for historical consistency and possible future reactivation.

During uninstallation, GitGate must remove its own temporary firewall rules and handle Secure mode restoration according to the firewall backup and restoration requirements in this document.