# Firewall Integration

## 1. Purpose

GitGate manages temporary inbound network access through native firewall facilities of the supported operating system.

Supported platforms:

- Linux: nftables, iptables legacy, iptables-nft.
- Windows: Windows Defender Firewall.

GitGate must manage only firewall objects owned by GitGate.

Linux firewall implementation is based on the actual packet-filtering backend, not on the distribution's firewall management frontend.

UFW and firewalld are not separate GitGate backends. They are management tools that may configure the underlying packet-filtering infrastructure.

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
- Existing administrator rules must be preserved in Preserve mode.
- GitGate must never flush or replace the complete firewall configuration.
- Successful rule creation must not be treated as proof of effective network access.

## 3. Firewall Installation and Runtime Responsibilities

Firewall discovery and initial infrastructure preparation belong to installation.

The installer must:

1. Detect the actual packet-filtering backend.
2. Validate that the backend is supported.
3. Prepare GitGate-owned firewall infrastructure.
4. Verify that the infrastructure exists and is usable.
5. Persist the selected backend and installation metadata.
6. Configure the GitGate service.

The running service must:

- Read the selected backend from the installed configuration.
- Verify that the expected GitGate infrastructure is present.
- Manage only GitGate-owned temporary access rules.
- Reconcile desired and actual GitGate-owned state.
- Fail closed if the expected infrastructure is missing or incompatible.

The running service must not silently select a different backend or recreate the installation configuration using a different firewall implementation.

Uninstallation must remove only GitGate-owned firewall objects.

The installer and uninstaller are not yet implemented. The requirements in this document describe the intended architecture and must not be interpreted as currently available functionality.

## 4. Linux Backend Detection

GitGate supports three Linux packet-filtering backends:

- `nftables`
- `iptables`
- `iptables-nft`

Detection must identify the implementation actually used by the `iptables` command.

### 4.1 iptables

When `iptables` is available, GitGate must execute:

`iptables -V`

The output identifies the backend:

- `(legacy)` means `iptables`.
- `(nf_tables)` means `iptables-nft`.

Unknown or unrecognized output must be rejected.

GitGate must not infer the backend merely from the presence of executable files.

### 4.2 Native nftables

When `iptables` is unavailable, GitGate may detect native nftables using the `nft` command.

It must verify that nftables is available and that the ruleset can be inspected.

The presence of the `nft` executable alone does not prove that native nftables is the selected backend.

In particular, `iptables-nft` also uses the nftables kernel infrastructure.

### 4.3 Ambiguous or Unsupported Configuration

Detection must fail safely when:

- The active backend cannot be identified.
- Required inspection commands fail.
- The detected implementation is unsupported.
- The configuration is ambiguous.
- GitGate cannot establish a safe integration arrangement.

GitGate must not select a backend arbitrarily.

## 5. Linux Backend Ownership

GitGate must create clearly identifiable objects that belong exclusively to GitGate.

The exact object names and metadata must be stable and documented.

GitGate must not:

- Flush the complete nftables ruleset.
- Flush iptables tables.
- Replace administrator-owned chains.
- Delete unrelated rules.
- Modify UFW or firewalld configuration as a substitute for backend ownership.
- Assume that an allow rule overrides an unrelated deny rule.

All operations must be limited to GitGate-owned objects.

## 6. Native nftables Integration

For native nftables, GitGate must use dedicated tables and chains where appropriate.

The backend must account for nftables packet-processing semantics.

Important constraints:

- Regular chains belong to a specific table.
- A regular chain can only be jumped to from a chain in the same table.
- An independent base chain is not automatically equivalent to integration into an existing filtering path.
- An `accept` verdict in one base chain does not guarantee acceptance if another relevant base chain later drops the packet.
- Equal-priority base-chain ordering must not be assumed.

GitGate must inspect relevant hooks, priorities, interfaces and verdict behavior before preparing its integration.

The backend must not assume that creating a separate GitGate table automatically provides effective inbound access.

If a safe and verifiable integration arrangement cannot be established, installation must fail without modifying unrelated firewall objects.

## 7. iptables Integration

For both iptables legacy and iptables-nft, GitGate must manage its infrastructure through the `iptables` command family.

The `iptables-nft` backend must not manage its rules directly through the `nft` command.

GitGate must use dedicated chains and clearly identifiable jump rules.

It must not:

- Flush built-in chains.
- Replace existing administrator chains.
- Delete unrelated rules.
- Modify rules outside its ownership.
- Assume that an ACCEPT verdict in a GitGate chain overrides later filtering decisions.

The backend must verify that its chains are connected to the intended packet-processing path.

IPv4 and IPv6 must be handled independently using the appropriate command interfaces.

If the required integration cannot be established safely, GitGate must refuse to install or activate its firewall integration.

## 8. Installation Modes

The architecture defines two installation modes.

### 8.1 Preserve Existing Firewall Policy

This mode is designed to coexist with administrator firewall configuration.

GitGate must:

1. Preserve existing administrator rules.
2. Create its own integration infrastructure.
3. Manage only GitGate-owned temporary permissions.
4. Verify that its integration is present.
5. Remove only its own temporary permissions during normal operation.

Existing administrator allow and deny rules remain effective.

This mode does not guarantee that all non-GitGate inbound ports are closed.

### 8.2 Secure Firewall Policy

This mode establishes a controlled inbound default-deny policy.

The administrator explicitly selects permanent inbound ports during installation.

The installer must:

1. Inspect the effective firewall configuration.
2. Identify relevant filtering paths and conflicting inbound allow rules.
3. Present the proposed changes and permanent allowed ports.
4. Preserve the original configuration required for restoration.
5. Disable conflicting inbound allow rules only where safely supported.
6. Install the GitGate-controlled policy.
7. Verify effective inbound behavior.
8. Verify that administrative connectivity is preserved.
9. Complete installation only after successful verification.

If reliable enforcement is impossible, installation must fail safely.

Secure mode must not be silently downgraded to Preserve mode.

Secure mode is a separate installation feature and is not currently implemented.

## 9. Firewall Ownership and Restoration

GitGate must maintain explicit ownership of every firewall object it creates.

Installation metadata must identify:

- Selected backend.
- GitGate-owned tables, chains and rules.
- Installation mode.
- Relevant object identifiers or fingerprints.
- Original configuration required for restoration, where applicable.
- Changes made during installation.

Restoration must be conflict-aware.

Before restoring a previously modified rule, GitGate must verify that the rule still corresponds to the original configuration and has not been independently changed or replaced.

GitGate must never overwrite subsequent administrator changes.

Missing or corrupted backup data must never trigger blind restoration.

## 10. Temporary Access Rules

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
- Unrestricted address ranges.
- Wildcard source addresses.
- Wildcard destination ports.
- Rules broader than the accepted grant.

## 11. Multiple Grants for the Same Resource

Multiple active grants may refer to the same firewall resource.

For an identical resource, the effective expiration is the maximum expiration among its active grants.

When one grant expires, the corresponding firewall permission must remain if another active grant still requires it.

The permission is removed only when no active grant requires it.

## 12. TTL Enforcement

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

Existing established connections may be affected by firewall behavior. GitGate does not guarantee their preservation.

## 13. Desired-State Reconciliation

GitGate calculates desired firewall state from:

- The local accepted-event ledger.
- Original expiration timestamps.
- Current server identity.
- Successfully resolved access resources.
- GitGate-owned firewall infrastructure.

The backend compares desired state with actual GitGate-managed firewall state.

It must:

- Create missing permissions.
- Remove expired or no-longer-required permissions.
- Repair missing GitGate-owned objects where safe.
- Remove duplicate managed objects.
- Avoid modifying unrelated rules.
- Verify successful application.

Reconciliation must be idempotent.

The backend must not blindly replace the entire firewall configuration.

## 14. Windows Backend

The Windows backend uses Windows Defender Firewall through supported native management interfaces.

It must not require:

- A custom WFP driver.
- A kernel component.
- A separate firewall service.
- An inbound management interface.

### 14.1 Temporary Rules

A temporary inbound allow rule must specify:

- Exact remote source IP address.
- Protocol.
- Local destination port.
- Inbound direction.
- Appropriate enabled profiles.

IPv4 and IPv6 must be handled independently.

GitGate-owned rules must be clearly identifiable.

The service must remove expired temporary rules.

### 14.2 Preserve Mode

In Preserve mode:

- Existing administrator rules remain unchanged.
- GitGate creates and manages only its own temporary rules.
- Existing explicit block rules and effective policy continue to apply.

### 14.3 Secure Mode

In Secure mode:

- The installer must inspect effective Windows Defender Firewall policy.
- The administrator selects permanent allowed ports.
- Conflicting local inbound allow rules must be disabled where safely supported.
- The original state must be preserved.
- GitGate must verify the resulting effective policy.

Group Policy and other externally managed policy sources must be considered.

If they prevent reliable enforcement, Secure mode installation must fail.

GitGate must never disable Windows Defender Firewall as a workaround.

## 15. Firewall Failure Handling

Firewall operations may fail because of:

- Permission errors.
- Firewall command failures.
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

## 16. Service Privileges

GitGate must run with the minimum practical privileges required to manage its selected firewall backend.

It must not require unnecessary administrative access to unrelated system resources.

The service must protect its local configuration and ledger using appropriate filesystem permissions.

## 17. Logging and Diagnostics

Firewall operations must produce structured diagnostic information.

Logs should include:

- Operation type.
- Selected backend.
- Installation mode.
- Affected GitGate-owned object.
- Target resource.
- Success or failure.
- Error details.
- Reconciliation result.

Logs must not expose GitHub credentials or other secrets.

## 18. Compatibility and Verification

GitGate must maintain an explicit tested compatibility matrix.

Testing must verify actual packet-filtering behavior, including:

- IPv4 and IPv6.
- TCP and UDP.
- Exact source-IP restrictions.
- Temporary grants.
- Expiration.
- Existing administrator rules.
- Firewall reloads and restarts.
- Multiple nftables base chains and rule priorities.
- iptables legacy behavior.
- iptables-nft behavior.
- Installation and uninstallation.
- Restoration after uninstallation.

Creating a rule successfully is not sufficient evidence that the intended security policy is effective.

Unsupported or unverified configurations must be rejected or clearly reported as unsupported.