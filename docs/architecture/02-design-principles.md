\# Design Principles



\## 1. Simplicity First



GitGate must remain a lightweight and predictable firewall access management system.



Every component must have a clearly defined purpose.



Avoid unnecessary abstractions, dependencies, background processes and configuration complexity.



The implementation must favor straightforward behavior that can be understood, tested and maintained.



\## 2. Trusted-User Model



GitGate is designed for environments where access is granted to trusted users.



Its primary security objective is to reduce exposure to external attackers, automated scanners and opportunistic attacks by eliminating unnecessary permanently open inbound ports.



GitGate is not a Zero Trust security platform.



It does not attempt to provide:



\- Continuous identity verification.

\- Protection against malicious authorized users.

\- Individual session monitoring or revocation.

\- Advanced per-user behavioral controls.

\- Full endpoint or network security monitoring.



Advanced security requirements belong to the separate KnockGate project.



\## 3. GitHub as the Single Control Plane



GitHub is the only supported control plane.



GitGate retrieves configuration and access events from a designated GitHub repository through outbound HTTPS connections.



The running service requires read-only access.



It must not require:



\- Inbound management ports.

\- Webhooks.

\- GitHub Actions.

\- Persistent GitHub write credentials.

\- GitLab, Gitea, Bitbucket or other repository providers.



Server registration and repository administration are performed separately by authorized deployment or administrative processes.



\## 4. Service-Only Operation



GitGate operates exclusively as a system service.



Supported service managers:



\- Linux: systemd.

\- Windows: Windows Service Control Manager.



No client application, user-facing CLI or interactive management interface is required.



Users submit access requests through the designated GitHub repository.



\## 5. Shared Core, Platform-Specific Backends



GitGate uses one common Go application core.



Common functionality includes:



\- GitHub communication.

\- Configuration validation.

\- Event processing.

\- Access lifecycle management.

\- TTL management.

\- Persistent state management.

\- Desired firewall state calculation.



Platform-specific components implement firewall and service integration.



Initial supported platforms:



\- Linux amd64.

\- Windows amd64.



Linux uses nftables, UFW or firewalld integration as appropriate.



Windows uses Windows Defender Firewall.



\## 6. Minimal and Explicit Firewall Ownership



GitGate must not indiscriminately flush, overwrite or rebuild firewall configurations.



Its behavior depends on the installation mode selected by the administrator.



\### 6.1 Preserve Existing Firewall Policy



In this mode:



\- Existing administrator firewall rules remain unchanged.

\- GitGate creates and manages only its own temporary access rules.

\- GitGate removes only rules that it owns.

\- Existing firewall policy continues to determine the final effective access.

\- GitGate does not promise to close ports already permitted by the existing policy.



This mode prioritizes compatibility with existing firewall configurations.



\### 6.2 Secure Firewall Policy



In this mode, GitGate establishes a controlled inbound default-deny policy.



The administrator selects permanent inbound ports during installation.



All other inbound access is permitted only through valid GitHub grants, restricted to the exact source IP address, protocol, destination port and expiration time.



The installer must:



1\. Inspect the existing effective firewall policy.

2\. Identify conflicting inbound allow rules.

3\. Present the proposed permanent allowed ports and policy changes.

4\. Preserve the original configuration needed for restoration.

5\. Temporarily disable conflicting existing allow rules.

6\. Install the GitGate-controlled policy.

7\. Verify the effective inbound behavior.

8\. Roll back the installation if the required policy cannot be established.



GitGate must not silently claim Secure mode is active if conflicting rules, operating-system policy or another firewall manager prevent enforcement.



In particular, Windows Group Policy and Linux firewall-manager interactions must be considered.



\### 6.3 Restoration and Administrator Changes



GitGate must retain sufficient information to restore the original configuration when Secure mode is removed.



Restoration must be conflict-aware.



It must not blindly overwrite newer administrator changes made after installation.



GitGate must distinguish between:



\- Original configuration preserved during installation.

\- Changes made and owned by GitGate.

\- Subsequent administrator modifications.



If safe restoration cannot be performed automatically, GitGate must report the remaining changes and provide the information required for administrative recovery.



\## 7. Automatic Firewall Integration



Firewall integration must be automatic.



The administrator selects the installation mode and, in Secure mode, permanent allowed ports. Manual editing of firewall chains or rules must not be a prerequisite.



GitGate must:



\- Detect the active firewall implementation.

\- Use the supported management interface for that implementation.

\- Configure its integration automatically.

\- Verify the resulting effective policy.

\- Detect conflicting or unsupported configurations.

\- Fail safely if reliable integration is impossible.



GitGate must not assume that creating an allow rule guarantees access or that creating a drop rule guarantees isolation.



The effective behavior of the complete firewall configuration must be considered.



\## 8. Time-Limited Access



Every accepted grant has an immutable expiration timestamp.



The expiration is calculated from the first acceptance time recorded by the server:



`expires\_at = first\_seen\_at + duration`



Repeated GitHub polling must never extend an existing grant.



The effective expiration for an identical resource granted multiple times is the maximum expiration among its active grants.



After expiration, GitGate must remove the corresponding temporary permission so that new connections are no longer allowed.



Existing established connections should be preserved where the operating system and firewall permit, but this behavior is not guaranteed.



\### 8.1 Time Sources



GitGate uses UTC timestamps for persistent state and event processing.



During normal operation, monotonic time should be used wherever possible for measuring elapsed durations.



The service must:



\- Monitor system time synchronization.

\- Detect significant system clock changes.

\- Avoid extending access because of a backward clock adjustment.

\- Recalculate remaining expiration time safely after restart.

\- Record significant time corrections for diagnostics.



If reliable expiration cannot be established, GitGate must not extend access by assumption.



\## 9. Append-Only Event History



GitHub access events form an append-only request history.



Only grant events are supported.



There is no event-based revoke operation.



Each user maintains an independent sequence of event identifiers.



Event identifiers are strings and must be interpreted numerically for sequence ordering.



Gaps are allowed, but identifiers must increase strictly and must never be reused.



Previously accepted events must not be silently modified or deleted.



GitGate detects modifications or disappearance of previously accepted events and reports an integrity violation.



The local persistent ledger records accepted events and their original acceptance timestamps.



\## 10. Persistent State and Recovery



The local event ledger is essential to correct access lifecycle management.



It stores accepted grant information, immutable expiration timestamps and resolved access resources.



The ledger must survive:



\- Service restarts.

\- Operating-system restarts.

\- GitHub outages.

\- Temporary firewall failures.

\- Software upgrades.



The local ledger is authoritative for already accepted grants.



GitHub remains the source of new configuration and events.



GitGateHealth must not recreate, reset or modify the event ledger.



If persistent state is missing or corrupted, GitGate must not reconstruct previously accepted grants from historical GitHub events.



It must enter a safe state and report the need for administrative recovery.



\## 11. Fail-Safe Behavior



GitGate must prefer restricted access over unintended exposure.



Examples:



\- Invalid configuration must not create new access.

\- Invalid source IP addresses must never result in unrestricted access.

\- Expired grants must not be restored.

\- GitHub outages must not extend access.

\- Firewall failures must not produce unrestricted fallback rules.

\- Unsupported firewall configurations must not be reported as successfully secured.

\- Corrupted local state must not be silently recreated.



Existing valid grants must remain governed by their original expiration timestamps.



\## 12. Health Monitoring and Recovery



GitGateHealth is an independent health-monitoring and software-recovery service.



It monitors actual GitGate functionality rather than relying only on process status.



It may restart GitGate or restore verified application binaries.



It must not:



\- Modify the local event ledger.

\- Recreate accepted grants.

\- Extend expiration timestamps.

\- Restore or rewrite firewall policy backups.

\- Independently grant network access.



Firewall policy reconciliation remains the responsibility of GitGate and its platform-specific backend.



\## 13. No Unnecessary Dependencies



GitGate should use the Go standard library wherever practical.



External dependencies must have a clear technical justification.



No database server, custom kernel driver, container runtime or separate client application is required.



\## 14. Distribution



Initial official distributions:



\- GitGate Server for Linux amd64.

\- GitGate Server for Windows amd64.



Each distribution includes:



\- GitGate service executable.

\- GitGateHealth executable.

\- Required installation components.

\- Platform-specific service integration.

\- Installation and recovery documentation.



Official releases are published through GitHub Releases and include SHA-256 checksums.



\## 15. Design Priorities



The project follows these priorities:



1\. Simplicity.

2\. Small attack surface.

3\. Trusted-user access model.

4\. Predictable expiration.

5\. Safe and automatic firewall integration.

6\. Preservation and recoverability of administrator configuration.

7\. Reliable local state.

8\. Minimal dependencies.

9\. Consistent Linux and Windows behavior.

10\. Clear operational diagnostics.

