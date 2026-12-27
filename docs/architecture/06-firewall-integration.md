# Firewall Integration

## 1. Purpose

GitGate manages temporary inbound network access through native firewall facilities.

Current firewall implementations:

- Linux: native nftables.
- Linux: iptables legacy.
- Linux: iptables-nft.
- Windows: Windows Defender Firewall.

GitGate manages temporary permissions associated with accepted access grants.

Every managed permission must be restricted to a concrete source IP address, protocol and destination port.

GitGate must not intentionally modify administrator-owned firewall rules.

This document distinguishes implemented behavior from planned installation and policy-management functionality.

## 2. Core Requirements

Firewall backends must follow these requirements:

- Only accepted grants may create temporary access.
- Every temporary permission must specify an exact source IP address.
- Every permission must specify its protocol and destination port.
- IPv4 and IPv6 must be handled correctly.
- Expiration is managed locally by GitGate.
- Rule creation must be idempotent.
- Firewall failures must be reported.
- No unrestricted fallback permission may be created.
- Administrator-owned firewall configuration must not be intentionally removed.
- Successful rule creation must not be treated as proof of effective network access.

The application must preserve the accepted grant's original expiration time across polling and restarts.

## 3. Firewall Interface

Platform-specific firewall implementations satisfy the common `Firewall` interface:

- `Allow(ctx, resource)`
- `Deny(ctx, resource)`

The interface operates on a concrete `domain.Resource`.

A resource identifies:

- Server ID.
- Source IP address.
- Protocol.
- Destination port.

`Allow` creates or ensures the corresponding GitGate-managed permission.

`Deny` removes the corresponding GitGate-managed permission.

Both operations must preserve unrelated administrator-owned firewall rules.

## 4. Linux Backend Selection

GitGate supports three Linux backend identifiers:

- `nftables`
- `iptables`
- `iptables-nft`

UFW and firewalld are not separate GitGate backends.

They are firewall management tools and are not directly integrated with the GitGate runtime.

### 4.1 Detection

The Linux discovery implementation identifies the actual packet-filtering mechanism.

Detection checks `iptables` first.

When `iptables` is available, GitGate executes:

    iptables -V

The output determines the backend:

- `(legacy)` identifies iptables legacy.
- `(nf_tables)` identifies iptables-nft.

If iptables is unavailable, GitGate may identify native nftables using:

    nft list ruleset

The presence of the `nft` executable alone does not prove that native nftables is the selected backend.

iptables-nft also uses the nftables kernel infrastructure.

Unknown output, ambiguous detection and unsuccessful required probes must be reported as errors.

Detection does not modify firewall configuration.

### 4.2 Runtime Selection

The application does not automatically select a Linux backend during startup.

The backend must be explicitly configured:

    firewall:
      mode: preserve
      backend: nftables

The application constructs the configured implementation and validates it.

An empty Linux backend selection is rejected.

The application does not silently switch to another backend.

Automatic detection and persistence of the selected backend by an installer are planned functionality.

## 5. Linux Command Execution

Linux firewall operations use the common `LinuxCommandRunner` interface.

It provides:

- `LookPath(command)` to locate an executable.
- `Run(ctx, command, args...)` to execute a command with context cancellation.

The production implementation uses operating-system process execution.

Tests use controlled command-runner implementations.

Commands are executed with explicit arguments rather than shell command strings.

Command failures are propagated to the caller.

## 6. Linux Firewall Infrastructure Preparation

Initial Linux firewall infrastructure is prepared separately from ordinary runtime rule management.

The repository provides:

- `PrepareNFTablesFirewall`
- `PrepareIPTablesFirewall`

These functions are intended for an installation or administrative preparation workflow.

A Linux installer does not currently exist. Preparation is therefore not automatically performed by the application.

Preparation must not flush the complete firewall ruleset or modify unrelated administrator-owned objects.

### 6.1 Native nftables

The native nftables implementation uses:

- Table: `inet gitgate`
- Chain: `input`
- Chain type: `filter`
- Hook: `input`
- Priority: `filter`
- Policy: `accept`

The table and chain contain GitGate ownership markers.

If the table already exists, preparation validates the expected ownership marker and chain configuration.

Unexpected existing configuration is treated as a conflict.

If chain creation fails after a new table has been created, preparation attempts to remove only that newly created table.

The preparation implementation does not flush the ruleset or modify unrelated tables and chains.

### 6.2 iptables legacy

The iptables preparation implementation creates:

- Chain: `GITGATE_IN`
- INPUT anchor with marker `GitGate:anchor:v1`

The chain and anchor are created only when the expected GitGate infrastructure is absent.

Existing infrastructure is inspected before changes are made.

Unexpected chains, anchors or unmarked rules are treated as conflicts.

If anchor creation fails after a new chain has been created, preparation attempts to remove only that newly created chain.

IPv4 is required.

IPv6 preparation is performed when the corresponding `ip6tables` executable is available.

### 6.3 iptables-nft

iptables-nft uses the same preparation mechanism as iptables legacy.

The selected manager must match the actual `iptables -V` output.

GitGate manages iptables-nft through the iptables command family.

It does not directly manipulate iptables-nft rules through the nft command.

## 7. Linux Runtime Rule Management

Linux runtime backends manage only GitGate-owned temporary permissions.

They require prepared infrastructure.

They validate the infrastructure before performing rule operations.

### 7.1 Native nftables Rules

The native backend manages rules in:

    inet gitgate input

Each managed rule specifies:

- Address family (`ip` or `ip6`).
- Exact source IP address.
- Protocol (`tcp` or `udp`).
- Destination port.
- Packet counter.
- Accept verdict.
- GitGate ownership comment.

The ownership comment uses the prefix:

    GitGate:rule:

Rule identity is derived from the server ID, source IP, protocol and destination port.

`Allow` is idempotent:

- One matching rule: no additional rule is created.
- No matching rule: the rule is added.
- Multiple matching rules: an error is returned.

`Deny` removes only rules matching the expected GitGate ownership marker and resource expression.

Rules are removed by their nftables handles.

The backend does not flush the table or chain.

### 7.2 iptables Rules

The iptables backend manages rules in:

    GITGATE_IN

The INPUT chain must contain the expected GitGate anchor:

    GitGate:anchor:v1

Managed rules specify:

- Exact source IP address.
- Protocol (`tcp` or `udp`).
- Destination port.
- GitGate ownership comment.

The ownership comment uses the prefix:

    GitGate:rule:

The backend validates the prepared chain and anchor before modifying rules.

`Allow` is idempotent.

`Deny` removes only the exact expected GitGate rule.

Unrelated rules are preserved.

IPv4 and IPv6 use their respective iptables command families.

### 7.3 Backend Validation

Both Linux runtime backends expose validation.

Validation checks:

- Required command availability.
- Actual iptables implementation where applicable.
- Prepared GitGate infrastructure.
- Expected chain and anchor configuration.
- Ownership and unexpected configuration conflicts.

The application performs validation during startup.

Missing or incompatible infrastructure causes startup to fail.

The application does not silently select another backend or prepare a different firewall implementation.

## 8. Linux Packet-Processing Semantics

Creating a GitGate-owned allow rule does not guarantee that a packet will be accepted by the complete firewall configuration.

For native nftables:

- An `accept` verdict in one base chain does not prevent another base chain from dropping the packet.
- Base-chain priority affects processing order.
- Equal-priority base-chain ordering must not be assumed.
- Existing administrator rules and other filtering chains remain relevant.

For iptables and iptables-nft, GitGate uses its dedicated chain and INPUT anchor.

The current implementation prepares and validates its own infrastructure. It does not perform a complete analysis of every administrator firewall policy or guarantee that a GitGate accept rule overrides every other filtering decision.

Actual packet-filtering behavior depends on the complete system configuration.

## 9. Windows Firewall Backend

The Windows backend uses Windows Defender Firewall through its native COM management interfaces, invoked through PowerShell.

It does not require a custom WFP driver or kernel module.

The backend creates and removes GitGate-managed inbound allow rules.

### 9.1 Rule Properties

A Windows temporary rule specifies:

- Exact remote source IP address.
- Protocol.
- Local destination port.
- Inbound direction.
- Enabled firewall profiles.
- GitGate ownership metadata.

The current implementation enables the rule for all three Windows firewall profiles.

TCP and UDP are supported.

IPv4 and IPv6 source addresses are validated and represented as exact remote addresses.

### 9.2 Rule Identity and Ownership

Windows rule names use the prefix:

    GitGate-

The rule name includes a fingerprint derived from:

- Server ID.
- Source IP.
- Protocol.
- Destination port.

The description contains:

    Managed by GitGate

It also includes the full resource fingerprint.

Before modifying a rule, the backend checks its name and ownership description.

A rule with the expected name but a different description is treated as an ownership conflict.

Multiple matching rules are rejected rather than modified automatically.

`Deny` removes only the corresponding GitGate-owned rule.

Unrelated Windows Firewall rules are not intentionally modified.

### 9.3 Windows Policy Limitations

The current backend manages individual temporary allow rules.

It does not:

- Establish a global inbound default-deny policy.
- Disable administrator-owned allow rules.
- Analyze Group Policy.
- Guarantee that every temporary allow rule results in effective connectivity.
- Implement Secure mode installation or restoration.

Existing Windows Firewall policy remains effective.

## 10. Firewall Modes

The configuration model defines two firewall modes:

- `preserve`
- `secure`

### 10.1 Preserve Mode

Preserve mode is the only mode currently supported by the application runtime.

In this mode:

- GitGate manages its own temporary permissions.
- Existing administrator-owned firewall objects are preserved.
- GitGate does not flush or replace the complete firewall configuration.
- Linux runtime requires pre-prepared GitGate infrastructure.
- Existing administrator filtering policies remain effective.

Preserve mode does not guarantee that all inbound ports other than GitGate-managed ports are closed.

### 10.2 Secure Mode

Secure mode is a future feature.

Its intended behavior is to establish a controlled inbound default-deny policy while preserving explicitly permitted permanent access.

The configuration model recognizes the `secure` value, but the application runtime rejects it.

The following functionality is not implemented:

- Effective firewall policy analysis.
- Permanent inbound port enforcement.
- Administrator connectivity protection.
- Conflict-aware modification of administrator rules.
- Secure-mode backups.
- Secure-mode restoration.

The `firewall.permanent_allowed_ports` configuration field is validated but is not currently applied by the runtime.

Secure mode must not be treated as available merely because its configuration value is recognized.

## 11. Multiple Grants for the Same Resource

Multiple active grants may refer to an identical firewall resource.

The effective permission must remain while at least one active grant requires it.

For an identical resource, the effective expiration is the maximum expiration among its active grants.

When one grant expires, the permission must remain if another active grant still requires it.

The permission is removed only when no active grant requires it.

The application uses the local grant ledger to determine whether another active grant still requires the resource.

## 12. TTL Enforcement

GitGate manages grant expiration locally.

The firewall backend does not independently determine expiration.

For each accepted grant:

    expires_at = first_seen_at + duration

The expiration timestamp must not be extended by:

- GitHub polling.
- Application restart.
- Service restart.
- Operating-system restart.
- Firewall rule recreation.

At expiration:

- The grant becomes inactive.
- Its contribution to desired firewall state is removed.
- The corresponding temporary permission is removed when no other active grant requires it.

Existing established connections may be affected by operating-system firewall behavior. GitGate does not guarantee their preservation.

## 13. Grant Activation and Expiration

The application restores firewall permissions for eligible, unexpired grants.

Expired, revoked and revocation-pending grants are not reactivated.

When a firewall operation fails during activation or expiration, the application records the firewall error status and returns the error.

A firewall failure must not be interpreted as successful permission removal.

The application must not assign a new acceptance timestamp or extend the expiration of an existing grant during recovery.

## 14. Disabled Server Revocation

When the local server is marked `disabled` in the inventory, the poller does not accept new grants for that server.

Existing grants are revoked through the application revocation workflow.

The revocation process uses:

- `revocation_pending`
- `revoked`

If firewall rule removal fails, the grant remains `revocation_pending`.

A subsequent polling cycle retries the revocation.

After successful firewall removal, the grant is marked `revoked`.

Re-enabling a server does not restore grants that have already been revoked.

## 15. Failure Handling

Firewall operations may fail because of:

- Insufficient privileges.
- Missing firewall commands.
- Backend mismatch.
- Missing or incompatible GitGate infrastructure.
- Ownership conflicts.
- Operating-system errors.
- Firewall command failures.

GitGate must:

1. Preserve the accepted-event and grant ledger.
2. Return and report the failed operation.
3. Avoid creating broader fallback permissions.
4. Preserve the original expiration time.
5. Retry lifecycle operations through subsequent application processing where applicable.

A firewall failure must never cause a grant to be accepted again with a new TTL.

A failed revocation must remain pending until removal succeeds.

## 16. Ownership and Restoration

Every GitGate-managed firewall rule must have an identifiable ownership marker or fingerprint.

Runtime operations must be limited to the exact GitGate-managed resource.

The current Linux preparation and runtime implementations validate their expected ownership markers.

The Windows backend validates the rule name and description before modifying a rule.

A complete installation ownership registry and backup/restore system are not implemented.

Future installation and uninstallation workflows must:

- Record the selected backend.
- Record GitGate-owned infrastructure.
- Verify ownership before removing objects.
- Preserve administrator modifications.
- Avoid blind restoration.
- Report objects that cannot be safely removed.

GitGate must never flush the complete firewall ruleset.

## 17. Privileges and Service Management

Firewall management requires sufficient operating-system privileges.

The application should run with the minimum practical privileges required for its selected backend.

A Linux systemd installation workflow is not yet implemented.

The following remain planned:

- Service user and group configuration.
- systemd service definitions.
- Persistent state directory ownership.
- Credential storage and permissions.
- Automated service installation and removal.
- Dedicated health service.

## 18. Logging and Diagnostics

Firewall failures and validation errors must be returned to the application.

Diagnostics should identify:

- Selected backend.
- Firewall operation.
- Affected GitGate-managed resource.
- Missing executable.
- Backend mismatch.
- Missing or invalid infrastructure.
- Ownership conflict.
- Command failure.
- Grant lifecycle operation failure.

Credentials and secrets must never be logged.

Integration with journald and a dedicated health executable are planned platform features.

## 19. Installation and Uninstallation

The installer and uninstaller are not implemented.

The intended installation workflow must eventually:

1. Detect the actual packet-filtering backend.
2. Validate the backend.
3. Prepare GitGate-owned firewall infrastructure.
4. Verify the prepared infrastructure.
5. Persist the selected backend.
6. Configure application services.
7. Create protected persistent state directories.

The application currently requires an explicitly configured Linux backend and pre-prepared firewall infrastructure.

The intended uninstallation workflow must:

1. Stop GitGate services.
2. Remove GitGate-owned temporary permissions.
3. Remove GitGate-owned integration objects only when ownership can be verified.
4. Preserve unrelated administrator configuration.
5. Report objects that cannot be safely removed.

Secure-mode restoration and backup handling remain future requirements.

## 20. Testing and Verification

The firewall implementations include unit tests covering:

- Linux backend discovery.
- Linux command execution.
- Native nftables preparation.
- iptables preparation.
- Linux backend validation.
- Native nftables runtime operations.
- iptables runtime operations.
- Windows Firewall rule creation and removal.
- IPv4 and IPv6 resource validation.
- TCP and UDP.
- Exact source-IP restrictions.
- Rule identity and ownership markers.
- Idempotent rule creation.
- Duplicate rule detection.
- Preservation of unrelated rules.
- Missing and conflicting infrastructure.
- Command failures.
- Preparation rollback behavior.

Linux unit tests use controlled command-runner implementations.

Windows unit tests use a controlled firewall command runner.

These tests verify application logic and command behavior. They do not replace live integration tests against actual operating-system firewall implementations.

The compatibility matrix must eventually include:

- Native nftables.
- iptables legacy.
- iptables-nft.
- Windows Defender Firewall.
- IPv4 and IPv6.
- TCP and UDP.
- Actual packet filtering.
- Existing administrator policies.
- Firewall reloads and restarts.
- Multiple nftables base chains and priorities.
- Installation and uninstallation.
- Backup and restoration.
- Failure and rollback behavior.

Successful rule creation alone is not sufficient evidence that the intended network access policy is effective.

Unsupported or unverified configurations must be rejected or clearly reported.