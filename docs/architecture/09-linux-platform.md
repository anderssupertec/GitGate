# Linux Platform

## 1. Platform Support

GitGate includes Linux-specific firewall implementations.

The Linux firewall layer currently supports three packet-filtering backends:

- Native nftables.
- iptables legacy.
- iptables-nft.

The implementations use the system firewall command-line utilities through a common command runner.

The following components are implemented:

- Linux firewall backend discovery.
- GitGate-owned firewall infrastructure preparation.
- Firewall infrastructure validation.
- Linux installation preparation command.
- Persistence of the detected backend in local configuration.
- Runtime firewall rule management.

The following components are not yet implemented:

- Complete Linux installer and package installation.
- Linux uninstaller.
- systemd service installation and management.
- Separate GitGateHealth executable.
- Secure firewall mode.
- Automatic application upgrades and restoration.

This document distinguishes implemented functionality from planned platform requirements.

## 2. Supported Firewall Backends

GitGate identifies the actual packet-filtering mechanism rather than the firewall management frontend.

Supported backend identifiers:

- `nftables`
- `iptables`
- `iptables-nft`

UFW and firewalld are not separate GitGate backends.

They are firewall management tools and are not directly integrated with GitGate.

### 2.1 Backend Detection

The Linux firewall discovery implementation identifies the available packet-filtering backend.

Detection order:

1. Check whether `iptables` is available.
2. If available, execute `iptables -V`.
3. Classify the output:
   - `(legacy)` identifies iptables legacy.
   - `(nf_tables)` identifies iptables-nft.
4. If iptables is unavailable, check native nftables using `nft list ruleset`.

The presence of the `nft` executable alone does not establish that native nftables is the selected backend. iptables-nft also uses the nftables kernel infrastructure.

Unknown iptables versions, ambiguous detection results and unsuccessful required probes are reported as errors.

The discovery implementation does not modify firewall configuration.

### 2.2 Backend Selection at Runtime

The running application does not automatically select a Linux backend.

The backend is stored in local configuration:

    firewall:
      mode: preserve
      backend: nftables

Supported values are:

- `nftables`
- `iptables`
- `iptables-nft`

The application constructs the configured backend and validates its availability and GitGate-owned infrastructure during startup.

It does not silently switch to another backend.

On Linux, an empty backend selection is rejected.

The Windows firewall implementation is selected independently of the Linux backend setting.

### 2.3 Backend Selection During Installation

The CLI provides a Linux installation preparation command:

    gitgate install --config /etc/gitgate/gitgate.yaml

The command:

1. Requires Linux.
2. Loads and validates the existing configuration.
3. Detects the active packet-filtering backend.
4. Validates the detection result.
5. Prepares GitGate-owned firewall infrastructure.
6. Validates the prepared infrastructure.
7. Writes the detected backend to `firewall.backend`.
8. Reports the selected backend.

The command does not generate missing server identity, GitHub repository settings or other required configuration values.

A complete valid configuration must exist before firewall preparation begins.

The command does not silently select a fallback backend when detection or preparation fails.

The ordinary application startup path does not repeat automatic backend detection or change the saved selection.

## 3. Linux Command Execution

Linux firewall operations use the common `LinuxCommandRunner` interface.

The interface provides:

- `LookPath(command)` to locate an executable.
- `Run(ctx, command, args...)` to execute a command with context cancellation.

The production implementation uses the operating system process execution facilities.

Tests use controlled command-runner implementations to verify command arguments, output handling and failure behavior.

Firewall commands must be executed with explicit arguments rather than by constructing shell command strings.

Command failures must be propagated to the caller.

## 4. Firewall Infrastructure Preparation

GitGate provides explicit preparation functions for the supported Linux backends.

The preparation functions are:

- `PrepareNFTablesFirewall`
- `PrepareIPTablesFirewall`

The installation preparation workflow is exposed through:

- `PrepareDetectedLinuxFirewall`

The public detection and preparation workflow detects the backend, prepares its GitGate-owned infrastructure and validates the result.

Preparation is separate from ordinary runtime rule management.

Preparation must not flush the complete firewall ruleset or modify unrelated administrator-owned objects.

### 4.1 Native nftables Preparation

Native nftables preparation creates the GitGate-owned infrastructure:

- Table: `inet gitgate`
- Chain: `input`
- Hook: `input`
- Chain type: `filter`
- Priority: `filter`
- Policy: `accept`

The table and chain contain GitGate ownership markers.

If the table already exists, preparation validates its ownership marker and the expected chain configuration.

Unexpected existing configuration is treated as a conflict.

If chain creation fails after a new table has been created, preparation attempts to remove only that newly created table.

Preparation does not flush the ruleset or modify unrelated tables and chains.

### 4.2 iptables Preparation

iptables preparation creates:

- Chain: `GITGATE_IN`
- INPUT anchor rule with the marker `GitGate:anchor:v1`

The chain and anchor are created only when the expected GitGate infrastructure is absent.

Existing infrastructure is inspected before any changes are made.

Unexpected chains, anchors or unmarked rules are treated as conflicts.

If anchor creation fails after a new chain has been created, preparation attempts to remove only that newly created chain.

IPv4 is required.

IPv6 preparation is performed when the corresponding `ip6tables` executable is available.

### 4.3 iptables-nft Preparation

iptables-nft uses the same iptables preparation mechanism and ownership model as iptables legacy.

The selected manager must match the actual `iptables -V` output.

GitGate manages iptables-nft rules through the iptables command family.

It does not directly manipulate iptables-nft rules through the nft command.

## 5. Runtime Firewall Backends

Runtime firewall backends manage only GitGate-owned temporary access rules.

They do not create the initial infrastructure automatically.

The infrastructure must already be prepared and validated.

### 5.1 Native nftables Backend

The native backend manages rules in:

    inet gitgate input

Each managed rule contains:

- Address family (`ip` or `ip6`).
- Exact source IP address.
- Protocol (`tcp` or `udp`).
- Destination port.
- Packet counter.
- Accept verdict.
- GitGate ownership comment.

Rule identity is derived from the server ID, source IP, protocol and destination port.

The ownership comment uses the prefix:

    GitGate:rule:

Before adding or removing rules, the backend validates the prepared infrastructure.

`Allow` is idempotent: an existing unique matching rule is not added again.

Duplicate matching rules are treated as an error.

`Deny` removes only rules matching the expected GitGate ownership marker and resource expression.

Rules are removed by their nftables handles.

The backend does not flush the table or chain.

### 5.2 iptables Backend

The iptables backend manages rules in:

    GITGATE_IN

The INPUT chain must contain the expected GitGate anchor:

    GitGate:anchor:v1

Managed rules contain:

- Exact source IP address.
- Protocol (`tcp` or `udp`).
- Destination port.
- GitGate ownership comment.

The ownership comment uses the prefix:

    GitGate:rule:

The backend validates the prepared chain and anchor before modifying rules.

`Allow` is idempotent.

`Deny` removes only the exact expected GitGate rule.

Unrelated rules in the chain and built-in chains are preserved.

IPv4 and IPv6 are handled through their respective iptables command families.

### 5.3 Backend Validation

Both Linux runtime backend implementations expose validation.

Validation checks that:

- The required command is available.
- The configured backend matches the actual iptables implementation where applicable.
- GitGate-owned infrastructure exists.
- The expected chain and anchor configuration is present.
- Unexpected or unowned configuration is not silently accepted.

The application performs this validation during startup.

A missing or incompatible infrastructure causes startup to fail rather than silently selecting another backend.

## 6. Packet Filtering Semantics

GitGate must not assume that creating an independent firewall chain automatically grants access through the complete packet-filtering system.

For native nftables:

- An `accept` verdict in one base chain does not prevent another base chain from dropping the packet.
- Base-chain priority affects processing order.
- Equal-priority base-chain ordering must not be assumed.
- Existing administrator rules and other filtering chains remain relevant.

For iptables and iptables-nft, GitGate uses its dedicated chain and INPUT anchor.

The current implementation prepares and validates its own infrastructure. It does not perform a complete analysis of all administrator firewall policies or guarantee that a GitGate accept rule overrides every other filtering decision.

Actual packet-filtering behavior depends on the complete system configuration.

## 7. Firewall Modes

The configuration model defines two firewall modes:

- `preserve`
- `secure`

### 7.1 Preserve Mode

Preserve mode is the only firewall mode currently supported by the application runtime.

In this mode:

- GitGate manages its own temporary access rules.
- Existing administrator-owned firewall objects are not flushed or replaced.
- GitGate does not intentionally remove unrelated rules.
- Firewall infrastructure must be prepared before the application starts.
- Existing administrator filtering policies remain effective.

Preserve mode does not guarantee that all inbound ports other than GitGate-managed ports are closed.

### 7.2 Secure Mode

Secure mode is defined as a future operating mode.

Its intended behavior is to establish a controlled inbound default-deny policy while preserving explicitly permitted permanent access.

The configuration model recognizes the `secure` value, but the application runtime rejects it.

The following functionality is not implemented:

- Effective firewall policy analysis.
- Permanent inbound port enforcement.
- Administrator connectivity protection.
- Secure-mode backups.
- Conflict-aware policy modification.
- Secure-mode restoration.

The `firewall.permanent_allowed_ports` configuration field is validated by the configuration layer but is not currently applied by the runtime.

## 8. Access Rule Restrictions

Every temporary firewall rule must be limited to the accepted resource.

A resource includes:

- Server ID.
- Exact source IP address.
- Protocol.
- Destination port.

The Linux backends validate resource parameters before executing firewall commands.

The source address must be a valid IP address without a zone identifier. Unspecified and multicast addresses are rejected.

Supported protocols are TCP and UDP.

The backends do not intentionally create wildcard source-address permissions or broader port ranges.

## 9. Grant Lifecycle and Reconciliation

GitGate manages access expiration in its application and persistent state layers.

The firewall backend does not independently determine grant expiration.

The application is responsible for:

- Accepting grants.
- Enforcing the configured maximum TTL.
- Tracking expiration.
- Removing expired permissions.
- Reconciling the firewall with persistent grant state.

Multiple active grants for the same resource must not cause unnecessary duplicate firewall rules.

A permission must remain available while it is still required by an active grant.

Firewall operation failures must be reported and must not be interpreted as successful permission removal.

The application must not extend a grant's expiration merely because a firewall operation failed.

## 10. Disabled Servers and Revocation

When the local server is marked `disabled` in the inventory, the poller does not accept new grants for that server.

It attempts to revoke existing grants.

The revocation process uses the following states:

- `revocation_pending`
- `revoked`

If firewall rule removal fails, the grant remains `revocation_pending`.

A subsequent polling cycle retries the revocation.

After successful firewall removal, the grant is marked `revoked`.

Re-enabling a server does not restore grants that have already been revoked.

## 11. Persistent State

The application uses the configured local state path.

The current state implementation is an append-only JSONL store.

It persists grant lifecycle records, including the information needed to recover accepted grants and their statuses.

Persistent state is required to maintain grant lifecycle behavior across application restarts.

The Linux firewall backend selection is stored in the local YAML configuration.

The following installation-related state is not yet implemented:

- Firewall installation ownership registry.
- Original firewall configuration backups.
- Secure-mode restoration metadata.

The Linux installation workflow must eventually establish appropriate filesystem ownership and restrictive permissions for persistent state.

## 12. System Time and Expiration

Grant expiration is managed by the application.

The application must use persisted expiration information when recovering grants after restart.

Previously accepted grants must not receive new acceptance timestamps merely because the service restarts or polls GitHub again.

A firewall failure must not extend the accepted grant's expiration.

A conclusively expired or revoked grant must not become active again through ordinary reconciliation.

Additional Linux-specific monitoring and recovery for significant system clock changes is planned work and is not part of the current firewall backend implementation.

## 13. Service Management and Privileges

The Linux application currently provides its runtime entry point and firewall command integration.

The `gitgate install` command prepares GitGate-owned firewall infrastructure and updates the selected backend in the existing local configuration.

It does not:

- Install the GitGate executable.
- Create a system user or group.
- Create or configure a systemd service.
- Enable automatic startup.
- Configure GitHub credentials.
- Register the server in the control repository.
- Create persistent state directories.
- Install or configure a health-monitoring service.

A systemd service definition and automated service installation are not yet implemented.

The future Linux installation workflow must define:

- Service user and group.
- Required firewall privileges.
- Persistent state directory ownership.
- Credential storage and permissions.
- Startup and restart policies.
- Logging and diagnostics.

Firewall operations require sufficient operating-system privileges.

GitGate should receive only the privileges required for its actual operation.

## 14. Logging and Diagnostics

Firewall command failures and validation errors must be returned to the application.

Diagnostics should identify:

- Selected backend.
- Missing firewall executable.
- Backend mismatch.
- Missing or invalid GitGate infrastructure.
- Ownership conflicts.
- Firewall command failures.
- Rule creation and removal failures.
- Revocation failures.

Credentials and secrets must never be logged.

Integration with journald and a dedicated health executable are planned platform features, not current implementation requirements.

## 15. Installation and Uninstallation

### 15.1 Linux Installation Preparation

The repository provides the following installation preparation command:

    gitgate install --config /etc/gitgate/gitgate.yaml

The command requires an existing, valid configuration.

It detects the active Linux packet-filtering backend, prepares the corresponding GitGate-owned firewall infrastructure, validates the result and writes the detected backend into `firewall.backend`.

The command does not generate a server UUID, register the server in GitHub or configure credentials.

It does not install the executable, create system users, configure systemd or enable automatic startup.

The command must be run with sufficient privileges to inspect and prepare the selected firewall backend and update the configuration file.

The ordinary application startup continues to use the saved backend selection.

### 15.2 Future Complete Installer

A complete Linux installer remains planned.

It must eventually:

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

### 15.3 Uninstallation

The uninstaller is not implemented.

The intended uninstallation workflow must:

1. Stop GitGate services.
2. Remove GitGate-owned temporary access rules.
3. Remove GitGate-owned integration objects only when ownership can be verified.
4. Preserve unrelated administrator configuration.
5. Report any objects that cannot be safely removed.

Secure-mode restoration and backup handling remain future requirements.

Uninstallation must never flush the complete firewall ruleset.

## 16. Compatibility and Testing

The Linux firewall implementation includes unit tests for:

- Backend detection.
- Linux command execution.
- Native nftables preparation.
- iptables preparation.
- Backend validation.
- Native nftables runtime operations.
- iptables runtime operations.
- IPv4 and IPv6 resource handling.
- TCP and UDP validation.
- Exact source-IP restrictions.
- Rule idempotency.
- Duplicate rule detection.
- Ownership markers.
- Preservation of unrelated rules.
- Missing or conflicting infrastructure.
- Command failures.
- Preparation rollback behavior.
- Detected backend installation workflow.
- Configuration backend update.

Unit tests use controlled command-runner implementations.

They verify command construction and backend behavior without requiring a live Linux firewall.

Live integration testing against actual Linux firewall implementations remains necessary.

The compatibility matrix must eventually cover:

- Native nftables.
- iptables legacy.
- iptables-nft.
- IPv4 and IPv6.
- TCP and UDP.
- Actual packet filtering.
- Firewall reloads.
- Service and operating-system restarts.
- Multiple nftables base chains and priorities.
- Administrator policy conflicts.
- Installation and uninstallation.
- Backup and restoration.
- Failure and rollback behavior.

Unsupported or unverified firewall configurations must not be treated as successfully prepared.