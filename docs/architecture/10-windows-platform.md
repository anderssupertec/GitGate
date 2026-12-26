# Windows Platform

## 1. Supported Platform

GitGate supports native Windows Server installations.

Initial official architecture:

- Windows Server amd64.
- Native Go executables.
- Windows Service Control Manager.

The Windows distribution includes:

- `gitgate.exe`
- `gitgate-health.exe`

No Docker, custom kernel driver, WFP driver or separate client application is required.

## 2. Firewall Backend

GitGate uses Windows Defender Firewall through supported native Windows management interfaces.

The backend must:

- Detect the effective firewall configuration.
- Create and manage GitGate-owned temporary rules.
- Support IPv4 and IPv6.
- Respect applicable firewall profiles.
- Verify effective policy where possible.
- Detect conflicts with externally managed policies.

GitGate must never disable Windows Defender Firewall as a workaround.

## 3. Installation Modes

The installer must offer two modes.

### 3.1 Preserve Existing Firewall Policy

In this mode:

- Existing administrator firewall rules remain unchanged.
- GitGate creates and manages only its own temporary access rules.
- GitGate removes only rules it owns.
- Existing explicit block rules and effective firewall policy remain in force.

This mode does not guarantee that all inbound ports other than GitGate-managed ports are closed.

### 3.2 Secure Firewall Policy

In this mode, GitGate establishes a controlled inbound default-deny policy.

During installation, the administrator explicitly selects permanent inbound ports.

All other inbound access is permitted only through valid GitHub grants with exact source IP restrictions, protocol, destination port and TTL.

The installer must:

1. Inspect the effective Windows Defender Firewall configuration.
2. Identify active firewall profiles.
3. Identify conflicting inbound allow rules.
4. Inspect policy sources, including Group Policy.
5. Present the proposed changes and permanent allowed ports.
6. Preserve the original configuration required for restoration.
7. Disable conflicting inbound allow rules within the supported local policy scope.
8. Install GitGate-controlled firewall rules.
9. Verify the effective policy.
10. Complete installation only after successful verification.

If Group Policy or another external policy source prevents reliable enforcement, Secure mode installation must fail safely.

GitGate must not claim Secure mode is active when the effective policy does not provide the intended protection.

## 4. Administrative Connectivity Protection

The installer must consider the administrative access path before changing firewall policy.

This includes:

- Current management connection.
- Remote Desktop, if used.
- Other explicitly selected administrative ports.
- Active network profiles.
- IPv4 and IPv6 connectivity.
- Existing firewall policy.

The administrator must explicitly select permanent ports that must remain accessible.

Changes must be applied in a guarded sequence.

The installer must verify the resulting effective policy and administrative connectivity before finalizing installation.

If verification fails, it must attempt to restore its own changes.

Rollback must not overwrite subsequent administrator modifications.

## 5. Temporary Firewall Rules

Every temporary inbound allow rule must specify:

- Exact remote source IP address.
- Protocol.
- Local destination port.
- Inbound direction.
- Appropriate firewall profiles.
- GitGate ownership.

IPv4 and IPv6 must be handled independently.

Wildcard source addresses and unrestricted ranges are prohibited.

GitGate must not create broader permissions than the accepted grant requires.

### 5.1 Rule Identification

GitGate-owned rules must be identifiable through stable names, identifiers or equivalent metadata.

The service must never delete unrelated administrator rules.

Duplicate GitGate-owned rules must be detected and reconciled.

## 6. Preserve Mode

In Preserve mode:

- Existing administrator rules remain unchanged.
- GitGate creates and manages only its own temporary rules.
- Existing explicit block rules remain effective.
- The resulting effective firewall behavior must be verified where supported.

GitGate must not assume that creating an allow rule guarantees the intended connection will succeed.

## 7. Secure Mode

Secure mode establishes a controlled inbound default-deny policy.

The administrator selects permanent allowed ports during installation.

Conflicting inbound allow rules must be identified and disabled where safely supported.

The installer must preserve the original state of every rule it changes.

The effective firewall policy must allow:

- Explicitly selected permanent inbound ports.
- Valid GitHub-granted temporary access.
- Established or related traffic where supported and appropriate.

All other new inbound connections must be denied.

### 7.1 Group Policy

Windows Group Policy may define or enforce firewall settings independently of local configuration.

The installer must inspect applicable policy and determine whether the intended Secure mode behavior can be enforced.

If conflicting Group Policy settings prevent reliable enforcement:

- Secure mode installation must fail.
- GitGate must not disable Windows Defender Firewall.
- The installer must explain the conflict.
- Any changes already made by the installer must be rolled back safely.

GitGate must not silently claim that local rules provide default-deny protection when externally managed policy allows conflicting inbound access.

## 8. Firewall Backup and Restoration

Secure mode requires a local backup of the original firewall configuration relevant to the migration.

The backup must record:

- Original rules relevant to the migration.
- Rules disabled by the installer.
- Original enabled or disabled state.
- Relevant rule properties.
- GitGate-created policy objects.
- Identifiers or fingerprints needed for restoration.
- Installation mode and platform information.

Backup data must be protected using appropriate filesystem permissions.

### 8.1 Conflict-Aware Restoration

Before re-enabling a previously disabled rule, GitGate must verify that the rule still corresponds to the original configuration.

If an administrator has modified, replaced or independently managed the rule, GitGate must not overwrite that change.

Restoration must be limited to changes that GitGate can safely identify and reverse.

If safe restoration is impossible, GitGate must report the remaining manual recovery requirements.

### 8.2 Backup Integrity

Backup data must be validated before use.

Missing, corrupted or inconsistent backup data must never trigger blind restoration.

GitGateHealth must not recreate or modify firewall backups.

## 9. TTL Management

GitGate manages grant expiration through its local persistent ledger.

Windows Defender Firewall rules must not be treated as the authoritative source of expiration.

For each accepted grant:

`expires_at = first_seen_at + duration`

The expiration timestamp is immutable.

Repeated GitHub polling, service restarts, operating-system restarts and firewall reconciliation must never extend a grant.

When a grant expires:

- It becomes inactive.
- Its contribution to desired firewall state is removed.
- The corresponding temporary rule is removed when no other active grant requires it.

GitGate must not rely on native per-rule expiration unless the relevant functionality is explicitly supported and verified.

## 10. Multiple Grants for the Same Resource

Multiple active grants may refer to the same firewall resource.

For identical resources, the effective expiration is the maximum expiration among active grants.

When one grant expires, the firewall rule remains if another active grant still requires it.

The rule is removed only when no active grant requires it.

## 11. Established Connections

Removal of a temporary firewall rule may affect established connections depending on Windows Firewall behavior and the effective policy.

GitGate should preserve established connections where the operating system permits.

However, preservation is not guaranteed.

GitGate must not extend grant expiration to preserve an existing connection.

## 12. System Time

GitGate uses UTC for persistent timestamps.

Monotonic time should be used while running to measure elapsed durations wherever possible.

The service must monitor system time synchronization and detect significant clock changes.

A backward clock adjustment must never extend access.

A grant conclusively marked expired must never become active again because of a later clock correction.

After restart, GitGate must recover expiration information from the local ledger.

If reliable expiration cannot be established, access must not be extended by assumption.

## 13. Persistent State

Persistent state must survive:

- GitGate service restarts.
- Windows restarts.
- GitHub outages.
- Firewall policy refreshes.
- Software upgrades.

It includes:

- Server ID.
- Accepted event ledger.
- Event fingerprints.
- First acceptance timestamps.
- Expiration timestamps.
- Resolved access resources.
- Firewall processing status.
- Installation mode.
- Permanent allowed ports.
- Secure-mode firewall backup and restoration metadata.

Persistent data must be protected through appropriate Windows filesystem permissions.

GitGateHealth must never modify the event ledger or firewall backup.

## 14. Windows Service Management

GitGate runs as a Windows service.

GitGateHealth runs as an independent Windows service.

Both must:

- Start automatically with Windows.
- Use controlled restart policies.
- Report useful diagnostic information.
- Avoid endless restart loops.

Only GitGate performs access lifecycle management and firewall reconciliation.

## 15. Service Privileges

GitGate must use the minimum practical privileges required for firewall management and service operation.

It must not receive unnecessary access to unrelated system resources.

Local configuration, credentials, event ledger and firewall backup files must be protected against unauthorized modification.

## 16. Logging

Windows logging uses Windows Event Log.

Logs should include:

- GitHub polling status.
- Configuration validation.
- Event acceptance.
- Grant expiration.
- Firewall operations.
- Effective policy verification.
- Group Policy conflicts.
- Backup and restoration operations.
- Time anomalies.
- Health and recovery events.

Credentials and secrets must never be logged.

## 17. Installation and Uninstallation

The installer must:

- Detect Windows Defender Firewall availability.
- Offer both installation modes.
- Inspect effective firewall policy.
- Validate administrative connectivity.
- Configure GitGate-owned rules automatically.
- Verify effective firewall behavior.
- Register both Windows services.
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

Uninstallation must never disable Windows Defender Firewall or remove unrelated administrator rules.

## 18. Compatibility and Testing

GitGate must maintain an explicit Windows Server compatibility matrix.

Testing must cover:

- Supported Windows Server versions.
- Windows Defender Firewall profiles.
- IPv4 and IPv6.
- TCP and UDP.
- Exact remote source-IP restrictions.
- Permanent allowed ports.
- Temporary access grants.
- TTL expiration.
- Service and operating-system restarts.
- Firewall policy refreshes.
- Secure mode default-deny behavior.
- Group Policy interactions.
- Administrative connectivity protection.
- Backup integrity and restoration.
- Subsequent administrator modifications.
- Failure and rollback behavior.
- Established connection behavior.

Tests must verify actual effective firewall behavior, not merely successful rule creation.

Unsupported or unverified policy configurations must be rejected or clearly reported.