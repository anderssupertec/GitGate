# Linux Platform

## 1. Supported Platform

GitGate supports native Linux server installations.

Initial official architecture:

- Linux amd64.
- Go native binaries.
- systemd service management.

The Linux distribution includes two executables:

- `gitgate`
- `gitgate-health`

No Docker, custom kernel module or separate client application is required.

## 2. Supported Firewall Backends

GitGate supports three Linux packet-filtering backends:

- Native nftables.
- iptables legacy.
- iptables-nft.

UFW and firewalld are not separate GitGate backends.

They are firewall management tools that may configure the underlying packet-filtering infrastructure.

GitGate identifies and manages the actual packet-filtering backend.

### 2.1 Backend Detection

The installer must detect the backend during installation.

When `iptables` is available, the installer executes:

`iptables -V`

The output determines the backend:

- `(legacy)` identifies iptables legacy.
- `(nf_tables)` identifies iptables-nft.

Unknown output must be rejected.

When `iptables` is unavailable, the installer may detect native nftables through the `nft` command.

The presence of `nft` alone is not sufficient to identify native nftables because iptables-nft also uses the nftables kernel infrastructure.

If the active backend cannot be identified reliably, installation must stop.

### 2.2 Backend Persistence

The installer must persist the selected backend and the metadata required to identify GitGate-owned firewall infrastructure.

The running service must use this stored selection.

It must not silently switch backends during startup.

The service must verify that the expected backend and GitGate-owned infrastructure remain available.

If they are missing or incompatible, the service must fail closed and report the problem.

## 3. Firewall Infrastructure Preparation

Initial firewall infrastructure preparation belongs to installation.

The installer must:

- Detect the actual backend.
- Validate the backend.
- Create GitGate-owned chains, tables or equivalent objects.
- Connect GitGate infrastructure to the intended packet-processing path.
- Verify the resulting integration.
- Persist backend and ownership metadata.

GitGate must never flush the complete firewall ruleset.

It must never replace or delete unrelated administrator-owned objects.

The running service manages only temporary GitGate-owned permissions.

The installer and uninstaller are not yet implemented. These requirements describe the intended architecture.

## 4. Backend-Specific Requirements

### 4.1 Native nftables

For native nftables:

- GitGate uses clearly identifiable GitGate-owned tables and chains.
- It does not flush the ruleset.
- It does not replace administrator tables or chains.
- It inspects relevant hooks, priorities and packet-processing paths.
- It does not assume that an independent base chain overrides other filtering chains.
- It accounts for the fact that an `accept` verdict in one base chain does not prevent a later base chain from dropping a packet.
- It does not assume ordering between equal-priority base chains.
- It does not assume that a regular chain can be jumped to from a different table.

The backend must establish a verified integration arrangement.

If this cannot be done safely, installation must fail without changing unrelated firewall objects.

### 4.2 iptables legacy

For iptables legacy:

- GitGate manages its infrastructure through the iptables command family.
- It uses dedicated GitGate-owned chains.
- It uses identifiable jump rules.
- It does not flush built-in chains.
- It does not replace administrator-owned chains.
- It does not delete unrelated rules.
- It verifies the intended packet-processing path.

IPv4 and IPv6 must be handled independently.

### 4.3 iptables-nft

For iptables-nft:

- GitGate manages its infrastructure through the iptables command family.
- It does not manage iptables-nft rules directly through the nft command.
- It uses dedicated GitGate-owned chains.
- It uses identifiable jump rules.
- It does not flush built-in chains.
- It does not replace administrator-owned chains.
- It verifies the intended packet-processing path.

The fact that iptables-nft uses nftables in the kernel does not make it equivalent to native nftables management.

IPv4 and IPv6 must be handled independently.

## 5. Installation Modes

The architecture defines two installation modes.

### 5.1 Preserve Existing Firewall Policy

In this mode:

- Existing administrator firewall rules remain unchanged.
- GitGate creates its own integration infrastructure.
- GitGate manages only its own temporary access rules.
- GitGate does not modify unrelated rules.
- Existing administrator allow and deny rules remain effective.

This mode does not guarantee that all inbound ports other than GitGate-managed ports are closed.

### 5.2 Secure Firewall Policy

In this mode, GitGate establishes a controlled inbound default-deny policy.

During installation, the administrator selects permanent inbound ports.

The installer must inspect the effective firewall policy, identify conflicting inbound allow rules, preserve the original configuration and apply changes only where safe and supported.

It must verify the effective policy and administrative connectivity before completing installation.

If reliable enforcement is impossible, installation must fail safely.

Secure mode is not currently implemented.

## 6. Administrative Connectivity Protection

The installer must identify the current administrative access path where possible.

Before changing firewall policy, it must consider:

- Current management connection.
- SSH access.
- Other explicitly selected administrative ports.
- Network interfaces.
- IPv4 and IPv6 connectivity.
- Existing filtering paths.

The administrator must explicitly select permanent ports that must remain accessible.

The installer must apply changes in a guarded sequence and verify the resulting policy.

If verification fails, it must attempt to restore only the changes it made.

It must not overwrite subsequent administrator changes.

## 7. Firewall Ownership and Restoration

Every GitGate-created firewall object must be identifiable as GitGate-owned.

Installation metadata must record:

- Selected backend.
- GitGate-owned objects.
- Installation mode.
- Relevant identifiers or fingerprints.
- Original configuration required for restoration, where applicable.
- Changes made during installation.

Restoration must be conflict-aware.

Before restoring a previously modified rule, GitGate must verify that the rule has not been independently modified or replaced.

Missing or corrupted backup data must never trigger blind restoration.

## 8. Temporary Access Rules

Every temporary rule must specify:

- Exact source IP.
- Protocol.
- Destination port.
- Appropriate address family.
- GitGate ownership.

Wildcard source addresses and unrestricted ranges are prohibited.

The backend must not create broader permissions than the accepted grant requires.

Multiple grants for an identical resource are combined using the maximum expiration among active grants.

## 9. TTL and Reconciliation

TTL is managed by GitGate using its local persistent ledger.

The firewall backend does not independently determine grant expiration.

For each grant:

`expires_at = first_seen_at + duration`

The expiration timestamp must remain unchanged across:

- GitHub polling.
- GitGate restarts.
- systemd restarts.
- Operating-system restarts.
- Firewall reloads.
- Firewall reconciliation.

Reconciliation must be idempotent.

The backend must create missing temporary rules, remove expired rules and preserve permissions still required by other active grants.

The service must never extend access because of a firewall failure or restart.

## 10. System Time

GitGate uses UTC for persistent timestamps.

Monotonic time should be used while running to measure elapsed durations.

The service must monitor time synchronization and detect significant clock changes.

A backward clock adjustment must never extend access.

A grant conclusively marked expired must never become active again because the clock is corrected.

After restart, GitGate must recover expiration information from the local ledger and must not assign new acceptance timestamps to previously accepted events.

If reliable expiration cannot be established, access must not be extended by assumption.

## 11. Persistent State

Linux persistent state must survive:

- Service restarts.
- Operating-system restarts.
- GitHub outages.
- Firewall reloads.
- Software upgrades.

It includes:

- Server ID.
- Accepted event ledger.
- Event fingerprints.
- Original acceptance timestamps.
- Expiration timestamps.
- Resolved access resources.
- Firewall processing status.
- Selected firewall backend.
- GitGate firewall ownership metadata.
- Installation mode.
- Secure-mode backup and restoration metadata, where applicable.

The state directory must have restrictive filesystem permissions.

GitGateHealth must never modify the ledger or firewall backup.

## 12. Service Management

GitGate runs as a systemd service.

GitGateHealth runs as an independent systemd service.

Both must:

- Start automatically at boot.
- Use controlled restart policies.
- Produce useful service diagnostics.
- Avoid endless restart loops.

Only GitGate performs access lifecycle management and firewall reconciliation.

## 13. Privileges

The service must have the minimum practical privileges required for its operation.

Firewall management requires elevated privileges or appropriate capabilities.

GitGate must not receive unnecessary access to unrelated system resources.

Persistent state, credentials and backup files must be protected through appropriate ownership and permissions.

## 14. Logging

Linux logging uses journald.

Logs should include:

- GitHub polling status.
- Configuration validation.
- Event acceptance.
- Grant expiration.
- Selected firewall backend.
- Firewall infrastructure validation.
- Firewall operations.
- Reconciliation results.
- Backup and restoration operations.
- Time anomalies.
- Health and recovery events.

Credentials and secrets must never be logged.

## 15. Installation and Uninstallation

The installer must:

- Detect the actual packet-filtering backend.
- Validate the detected backend.
- Prepare GitGate-owned firewall infrastructure.
- Verify effective integration.
- Persist backend selection and ownership metadata.
- Configure systemd services.
- Create protected persistent state directories.
- Preserve the server ID during upgrades.

Uninstallation must:

1. Stop GitGate services.
2. Remove GitGate-owned temporary access rules.
3. Remove GitGate-owned integration objects where safe.
4. Restore Secure-mode changes only when restoration is safe.
5. Preserve administrator modifications made after installation.
6. Retain backup information if restoration cannot be completed safely.
7. Report any remaining manual recovery requirements.

Uninstallation must not flush the firewall or remove unrelated administrator rules.

## 16. Compatibility and Testing

GitGate must maintain an explicit Linux compatibility matrix.

Testing must cover:

- Native nftables.
- iptables legacy.
- iptables-nft.
- IPv4 and IPv6.
- TCP and UDP.
- Exact source-IP restrictions.
- Temporary access grants.
- TTL expiration.
- Service and operating-system restarts.
- Firewall reloads.
- Multiple nftables base chains and priorities.
- Administrative connectivity protection.
- Firewall ownership.
- Installation and uninstallation.
- Backup integrity and restoration.
- Subsequent administrator changes.
- Failure and rollback behavior.

Tests must verify actual packet filtering, not merely successful rule creation.

Unsupported or unverified firewall configurations must be rejected or clearly reported.