\# System Architecture



\## 1. Overview



GitGate is a lightweight, GitHub-managed firewall access control system for Linux and Windows servers.



It provides temporary network access to trusted users while reducing permanently exposed inbound ports.



GitGate operates as a native system service and communicates with a private GitHub repository through outbound HTTPS connections.



The architecture consists of:



\- GitHub Control Repository.

\- GitGate Core.

\- Platform-Specific Firewall Backend.

\- Local Persistent State.

\- GitGateHealth.

\- Native Operating System Service Manager.



\## 2. High-Level Architecture



```text

&#x20;                Private GitHub Repository

&#x20;                ┌────────────────────────┐

&#x20;                │ Server Inventory       │

&#x20;                │ Access Policies        │

&#x20;                │ User Access Events    │

&#x20;                └───────────┬────────────┘

&#x20;                            │

&#x20;                      Outbound HTTPS

&#x20;                            │

&#x20;                ┌───────────▼────────────┐

&#x20;                │      GitGate Core      │

&#x20;                │                        │

&#x20;                │ GitHub Client          │

&#x20;                │ Configuration Manager  │

&#x20;                │ Event Processor        │

&#x20;                │ Access Manager         │

&#x20;                │ TTL Manager            │

&#x20;                │ State Manager          │

&#x20;                └───────────┬────────────┘

&#x20;                            │

&#x20;                   Platform Backend

&#x20;                            │

&#x20;                ┌───────────▼────────────┐

&#x20;                │     System Firewall    │

&#x20;                │                        │

&#x20;                │ Linux: nftables        │

&#x20;                │ Windows: Defender      │

&#x20;                │         Firewall       │

&#x20;                └────────────────────────┘



&#x20;                ┌────────────────────────┐

&#x20;                │    Local Persistent    │

&#x20;                │         State          │

&#x20;                │                        │

&#x20;                │ Accepted Event Ledger  │

&#x20;                │ Original Expirations   │

&#x20;                │ Resolved Access Grants │

&#x20;                └────────────────────────┘



&#x20;                ┌────────────────────────┐

&#x20;                │      GitGateHealth     │

&#x20;                │                        │

&#x20;                │ Service Monitoring     │

&#x20;                │ Software Recovery      │

&#x20;                └────────────────────────┘

```



\## 3. GitHub Control Repository



Each team operates a separate private GitHub repository for its GitGate configuration.



The repository contains:



\- Server inventory.

\- Access policies.

\- User access event files.



GitHub is the authoritative source for new configuration and access requests.



GitGate uses outbound HTTPS to retrieve repository data. No inbound management interface, webhook endpoint or GitHub Actions workflow is required.



\### Configuration snapshots



Every processing cycle uses a single Git commit SHA.



All configuration and event files processed during that cycle must belong to the same commit.



A newer commit is processed during the next cycle.



This ensures that inventory, policies and access events are evaluated as one consistent configuration snapshot.



\## 4. Server Identity and Registration



Every GitGate installation has a unique persistent `Server.id`.



\- The identifier is generated as UUIDv4 during installation.

\- It remains unchanged across restarts, upgrades and redeployments.

\- Ansible must preserve an existing identifier.

\- Hostnames and inventory names are not used as server identities.



Server registration is performed by the deployment process, such as Ansible.



The deployment process registers the server in the private GitHub repository.



Registration must be idempotent and handle concurrent inventory updates safely.



The running GitGate service requires read access to the repository. It does not require persistent write credentials.



A server processes only access events that resolve to its own registered identity.



\## 5. GitGate Core



GitGate Core contains platform-independent application logic.



\### GitHub Client



Responsible for:



\- Connecting to GitHub through HTTPS.

\- Retrieving repository configuration.

\- Reading event files.

\- Obtaining a consistent repository snapshot.

\- Handling API errors and temporary connectivity failures.



\### Configuration Manager



Responsible for:



\- Loading inventory and policies.

\- Validating configuration.

\- Resolving server identity and tags.

\- Enforcing global configuration limits.



\### Event Processor



Responsible for:



\- Discovering new access events.

\- Validating event structure and sequence.

\- Detecting modification or deletion of previously accepted events.

\- Preparing validated grants for acceptance.



\### Access Manager



Responsible for:



\- Resolving access targets.

\- Associating grants with the local server.

\- Combining multiple grants for the same resource.

\- Calculating effective access permissions.



\### TTL Manager



Responsible for:



\- Maintaining original grant expiration times.

\- Detecting expired grants.

\- Ensuring repeated polling never extends an existing grant.

\- Triggering firewall reconciliation when access expires.



\### State Manager



Responsible for:



\- Persisting accepted event records.

\- Maintaining event fingerprints and acceptance timestamps.

\- Storing resolved targets and access definitions.

\- Recovering application state after GitGate restarts.



\## 6. Local Persistent State



GitGate maintains local persistent state independently of GitHub availability.



The local ledger records:



\- User event-file identity.

\- Event ID.

\- Event fingerprint.

\- First acceptance timestamp.

\- Original expiration timestamp.

\- Resolved server targets.

\- Resolved access definitions.

\- Processing status.



The local ledger is essential for preserving the original lifecycle of accepted grants.



GitHub outages, repeated polling and service restarts must never extend an accepted grant's TTL.



Previously accepted grants are evaluated using their persisted local records, not by reinterpreting their original events against newer inventory or policy configurations.



GitGate reconstructs its desired runtime firewall state from the local ledger and current time.



\## 7. Firewall Backend



GitGate uses native firewall technologies.



\- Linux: nftables.

\- Windows: Windows Defender Firewall.



The backend is responsible for:



\- Creating and maintaining GitGate-owned firewall objects.

\- Applying validated temporary access grants.

\- Removing expired permissions.

\- Reconciling actual firewall state with the desired state.

\- Preserving unrelated administrator-managed firewall configuration.



GitGate must not assume it is the only owner of the system firewall.



\### Installation modes



During installation, the administrator must be offered two modes.



\*\*Preserve Existing Firewall Policy\*\*



\- Preserve the existing firewall policy.

\- Integrate GitGate automatically.

\- Manage temporary access through GitHub without replacing unrelated firewall rules.



\*\*Secure Firewall Policy\*\*



\- Deny all inbound connections by default.

\- Permanently allow only ports explicitly selected by the administrator.

\- Allow other inbound ports only through active GitHub-managed grants.

\- Restrict every temporary grant to its specified source IP and TTL.



The installer must verify administrative connectivity and provide automatic rollback if the restrictive policy cannot be safely applied.



Both modes require automatic platform-specific firewall integration.



If safe integration cannot be established, installation must report the problem rather than silently modify unrelated firewall configuration.



\## 8. GitGateHealth



GitGateHealth is an independent native system service.



Its responsibility is to monitor and recover the GitGate software itself.



It monitors:



\- GitGate process availability.

\- Service responsiveness.

\- Basic application health.

\- Whether GitGate is functioning rather than merely running as a process.



It may initiate controlled recovery when GitGate becomes unresponsive or stops.



\### Recovery boundaries



GitGateHealth restores only the GitGate software service.



It must not:



\- Restore or replace the local event ledger.

\- Restore previous access states.

\- Restore firewall backups.

\- Revert accepted event history.

\- Extend or recreate expired grants.

\- Modify GitHub configuration.



GitGate itself is responsible for reconstructing the desired firewall state from its persistent local ledger after recovery.



GitGateHealth must never become an alternative access-control authority.



\## 9. Operating System Service Management



GitGate runs as a native operating system service.



\- Linux: systemd.

\- Windows: Windows Service Control Manager.



GitGateHealth runs as a separate native service.



The operating system service manager provides normal boot-time service startup.



GitGateHealth independently monitors GitGate and controls its recovery process.



The recovery architecture must have a single clearly defined owner for restart decisions, avoiding conflicting automatic restart loops between the service manager and GitGateHealth.



\## 10. Communication Model



GitGate uses outbound HTTPS connections to GitHub.



There are no inbound management connections.



The communication model is intentionally simple:



1\. GitGate connects to GitHub.

2\. GitGate retrieves a consistent repository snapshot.

3\. GitGate validates configuration and new events.

4\. GitGate persists newly accepted grants.

5\. GitGate reconciles the firewall with the desired access state.

6\. GitGate periodically repeats the process.

7\. Expired permissions are removed independently of GitHub availability.



GitGateHealth communicates locally with the GitGate service and operating system service manager.



\## 11. Failure Handling



GitGate must remain predictable during failures.



Examples:



\- GitHub unavailable: continue enforcing already accepted grants according to their original expiration times.

\- GitGate restart: recover the local ledger and reconstruct desired firewall state.

\- Firewall operation failure: retain accepted event records and retry reconciliation without extending TTL.

\- Invalid new event: reject it without creating a firewall permission.

\- Previously accepted event modified or deleted: report an integrity violation.

\- GitGate software failure: GitGateHealth attempts controlled software recovery without modifying local state.



\## 12. Architectural Boundaries



GitGate is designed for trusted-user access management.



It is not a Zero Trust platform.



It does not provide continuous identity verification, individual session revocation or protection against malicious authorized users.



Its primary purpose is to reduce exposure to external attackers and automated network scanners by keeping unnecessary inbound ports closed.



Advanced access-control and Zero Trust requirements belong to the separate KnockGate project.

