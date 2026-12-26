# Firewall Integration

## 1. Purpose

GitGate manages temporary inbound network access through the native firewall facilities of the supported operating system.

Supported backends:

- Linux: nftables, UFW and firewalld.
- Windows: Windows Defender Firewall.

GitGate must integrate automatically with the active firewall manager.

It must not require administrators to manually create chains, rules or firewall integration points.

The installer offers two modes:

- Preserve Existing Firewall Policy.
- Secure Firewall Policy.

The selected mode determines which existing firewall changes GitGate is authorized to perform.

## 2. Core Requirements

All firewall backends must follow these requirements:

- Only valid, accepted grants may create temporary access.
- Every temporary permission must be restricted to a concrete source IP.
- Every permission must specify its protocol and destination port.
- IPv4 and IPv6 must be handled correctly.
- Expiration must be enforced locally.
- Reconciliation must be idempotent.
- GitGate must never create unrestricted fallback access.
- Firewall failures must be reported and retried safely.
- Existing established connections should be preserved where the operating system permits, without guaranteeing this behavior.
- The effective firewall policy must be verified, not merely the existence of GitGate rules.

## 3. Installation Modes

### 3.1 Preserve Existing Firewall Policy

This mode is designed to coexist with an administrator's existing firewall configuration.

GitGate must:

1. Detect the active firewall manager.
2. Identify a supported integration method.
3. Create its own temporary access rules.
4. Remove only temporary rules owned by GitGate.
5. Preserve existing administrator rules.
6. Verify that its own rules have been installed correctly.

GitGate does not modify existing administrator allow or deny rules in this mode.

The effective firewall policy may still permit inbound access independently of GitGate.

Therefore, this mode does not guarantee that all non-GitGate inbound ports are closed.

### 3.2 Secure Firewall Policy

This mode establishes a controlled inbound default-deny policy.

The administrator explicitly selects permanent inbound ports during installation.

The effective inbound policy must permit:

- Established or related traffic where supported and appropriate.
- Explicitly selected permanent inbound ports.
- Temporary access granted through GitHub and managed by GitGate.

All other new inbound connections must be denied.

Temporary access must always be restricted to the exact source IP, protocol and destination port defined by the accepted grant.

#### Installation procedure

The installer must:

1. Inspect the effective firewall configuration.
2. Identify active firewall managers and competing policy sources.
3. Identify inbound allow rules that conflict with the intended default-deny policy.
4. Present the proposed changes and permanent allowed ports.
5. Preserve the original configuration required for restoration.
6. Disable conflicting inbound allow rules within the supported scope.
7. Install the GitGate-controlled policy.
8. Verify effective inbound behavior.
9. Confirm that administrative connectivity is preserved.
10. Complete installation only after successful verification.

If the operating system, firewall manager or external policy source prevents reliable enforcement, installation must fail safely.

Examples include:

- Windows Group Policy overriding or preventing the required local policy.
- Multiple active Linux firewall managers with conflicting rules.
- Unsupported nftables configurations.
- Firewall rules that cannot be safely identified or restored.

The installer must not silently leave a partially secured configuration or report Secure mode as successful when the intended policy is not enforced.

## 4. Firewall Ownership and Restoration

GitGate must maintain explicit ownership of every firewall object it creates.

Objects created by GitGate must be identifiable through stable names, identifiers or equivalent metadata.

In Preserve mode, GitGate owns only its temporary access objects.

In Secure mode, GitGate additionally owns the specific migration changes performed during installation, including the disabling of conflicting inbound allow rules.

GitGate must maintain a local record of:

- Original firewall configuration relevant to the migration.
- Rules disabled by the installer.
- Original state of those rules.
- GitGate-created policy objects.
- Identifiers or fingerprints used to recognize managed changes.
- Installation mode and platform details.

### 4.1 Restoration

Restoration must be conflict-aware.

Before re-enabling a previously disabled rule, GitGate must verify that the rule still corresponds to the original configuration and has not been independently modified or replaced.

GitGate must not overwrite subsequent administrator changes.

If safe restoration is impossible, GitGate must leave the affected configuration untouched and report the required administrative action.

Missing or corrupted backup data must never trigger blind restoration.

## 5. Temporary Access Rules

Every accepted grant resolves to one or more concrete firewall permissions.

A permission is identified by:

- Target server.
- Source IP address.
- Address family.
- Protocol.
- Destination port.

The source IP must be an exact IPv4 or IPv6 address.

The following are prohibited:

- Any-source permissions.
- Unrestricted IPv4 or IPv6 ranges.
- Wildcard source addresses.
- Wildcard destination ports.
- Rules broader than the accepted grant.

GitGate must not convert a concrete source IP into an unrestricted address range.

## 6. Multiple Grants for the Same Resource

Multiple active grants may refer to the same firewall resource.

For an identical resource, the effective expiration is the maximum expiration among its active grants.

When one grant expires, the corresponding firewall permission must remain if another active grant still requires it.

The permission is removed only when no active grant requires it.

## 7. TTL Enforcement

GitGate manages expiration using its local persistent ledger.

The firewall backend must not be treated as the authoritative source of grant expiration.

For each accepted grant:

`expires_at = first_seen_at + duration`

The expiration timestamp is immutable.

Polling GitHub, restarting services or reapplying firewall rules must never extend it.

At expiration:

- The grant becomes inactive.
- Its contribution to desired firewall state is removed.
- The corresponding temporary permission is removed when no other active grant requires it.
- New connections must no longer be permitted through that grant.

Existing established connections should remain operational where the operating system and firewall permit.

No guarantee of connection preservation is made.

## 8. Desired-State Reconciliation

GitGate calculates the desired firewall state from:

- The local accepted-event ledger.
- Original expiration timestamps.
- Current server identity.
- Successfully resolved access resources.
- The selected installation mode.
- Permanent allowed ports in Secure mode.

The backend compares the desired state with the actual GitGate-managed firewall state.

It must:

- Create missing permissions.
- Remove expired or no-longer-required permissions.
- Repair missing GitGate-owned objects.
- Remove duplicate managed objects.
- Avoid modifying unrelated rules.
- Verify successful application.

Reconciliation must be idempotent.

Repeated execution with unchanged inputs must not produce additional rules or change expiration timestamps.

The backend must not blindly replace the entire firewall configuration.

## 9. Linux Backend

The Linux backend supports:

- Native nftables.
- UFW.
- firewalld.

The backend must detect the active firewall manager and use its supported management interface.

### 9.1 Native nftables

For native nftables integration:

- GitGate must use clearly identifiable, GitGate-owned tables and chains where appropriate.
- GitGate must never flush or replace unrelated administrator tables or chains.
- Existing administrator base chains must be considered when evaluating effective packet filtering.
- The backend must inspect relevant hooks, priorities and verdict behavior.
- An `accept` verdict in one base chain does not guarantee acceptance if another relevant base chain later drops the packet.
- Equal-priority base-chain ordering must not be assumed.
- A regular chain can only be jumped to from a chain in the same table.

GitGate must not assume that a separate GitGate table can be reached through an arbitrary administrator chain.

Automatic integration must use a verified and supported integration arrangement.

If the existing ruleset does not provide a safe integration path, GitGate must report the incompatibility and refuse to claim successful installation.

Secure mode must additionally verify that conflicting existing inbound allow rules have been safely disabled and that the effective inbound policy is default-deny apart from explicitly permitted traffic.

### 9.2 UFW

When UFW is active:

- GitGate must use supported UFW management interfaces.
- It must not directly edit UFW-generated nftables or iptables rules.
- Existing UFW rules must be preserved in Preserve mode.
- Secure mode may disable identified conflicting inbound allow rules through supported UFW operations.
- GitGate must preserve enough information to restore those rules safely.
- UFW reloads and restarts must not silently remove GitGate's intended policy.
- IPv4 and IPv6 behavior must be verified independently.

GitGate must not assume that a successfully added UFW rule guarantees the intended effective policy.

### 9.3 firewalld

When firewalld is active:

- GitGate must use supported firewalld interfaces.
- It must identify relevant zones and interfaces.
- It must not use deprecated direct-rule interfaces.
- Existing runtime and permanent configuration must be considered.
- GitGate-owned objects must survive normal firewalld reloads and restarts.
- Preserve mode must not alter unrelated administrator configuration.
- Secure mode may disable identified conflicting inbound allow rules using supported interfaces.
- Restoration must be conflict-aware.

The effective behavior must be verified after installation and during reconciliation.

### 9.4 Multiple Linux Firewall Managers

If multiple firewall managers appear active, GitGate must determine whether their combined behavior can be safely understood and managed.

If it cannot establish reliable integration, it must not modify the firewall and must report the conflict.

It must not choose a manager arbitrarily.

## 10. Windows Backend

The Windows backend uses Windows Defender Firewall through supported native management interfaces.

It must not require:

- A custom WFP driver.
- A kernel component.
- A separate firewall service.
- An inbound management interface.

### 10.1 Temporary Rules

A temporary inbound allow rule must specify:

- Exact remote source IP address.
- Protocol.
- Local destination port.
- Inbound direction.
- Appropriate enabled profiles.

IPv4 and IPv6 must be handled independently.

GitGate-owned rules must be clearly identifiable.

The service must remove expired temporary rules.

It must not rely on native firewall rule expiration unless the relevant behavior is explicitly supported and verified.

### 10.2 Preserve Mode

In Preserve mode:

- Existing administrator rules remain unchanged.
- GitGate creates and manages only its own temporary rules.
- Existing explicit block rules and effective policy continue to apply.

### 10.3 Secure Mode

In Secure mode:

- The installer must inspect effective Windows Defender Firewall policy.
- The administrator selects permanent allowed ports.
- Conflicting local inbound allow rules must be disabled where safely supported.
- The original state must be preserved.
- GitGate must verify the resulting effective policy.

Group Policy and other externally managed policy sources must be considered.

If they prevent reliable enforcement, Secure mode installation must fail rather than claim success.

GitGate must never disable Windows Defender Firewall as a workaround.

### 10.4 Connection Behavior

Removal of a temporary rule may affect established connections depending on Windows Firewall behavior.

GitGate does not guarantee preservation of established connections.

## 11. Firewall Failure Handling

Firewall operations may fail because of:

- Permission errors.
- Firewall manager failures.
- Configuration conflicts.
- Unsupported policy.
- Operating-system errors.
- Temporary resource unavailability.

GitGate must:

1. Preserve the accepted-event ledger.
2. Record the failed operation.
3. Avoid creating broader fallback permissions.
4. Retry reconciliation with bounded backoff.
5. Report degraded or unhealthy status as appropriate.

A firewall failure must never cause a grant to be accepted again with a new TTL.

Expired grants must never be restored as active access during recovery.

## 12. Service Privileges

GitGate must run with the minimum practical privileges required to manage its selected firewall backend.

It must not require unnecessary administrative access to unrelated system resources.

The service must protect its local configuration, ledger and backup data using appropriate filesystem permissions.

## 13. Logging and Diagnostics

Firewall operations must produce structured diagnostic information.

Logs should include:

- Operation type.
- Firewall manager.
- Installation mode.
- Affected GitGate-owned object.
- Target resource.
- Success or failure.
- Error details.
- Reconciliation result.

Logs must not expose GitHub credentials or other secrets.

## 14. Compatibility and Verification

Firewall behavior differs across operating-system versions and firewall-manager implementations.

GitGate must maintain an explicit tested compatibility matrix.

Testing must verify actual packet-filtering behavior, including:

- IPv4 and IPv6.
- TCP and UDP.
- Exact source-IP restrictions.
- Permanent allowed ports.
- Temporary grants.
- Expiration.
- Existing administrator rules.
- Secure mode default-deny behavior.
- Firewall reloads and restarts.
- Restoration after uninstallation.
- Group Policy interactions on Windows.
- Multiple base chains and rule priorities in nftables.

Creating a rule successfully is not sufficient evidence that the intended security policy is effective.

Unsupported or unverified configurations must be rejected or clearly reported as unsupported.