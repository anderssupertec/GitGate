\# GitGate — Event Model



\## 1. Overview



GitGate uses an append-only event model to process temporary network access requests.



Each user has an independent event history stored in an individual YAML file in the GitHub repository.



The event model ensures that:



\- Every new request is uniquely identifiable.

\- Previously processed requests are never processed again.

\- Repeated GitHub polling does not extend existing access.

\- Event modifications and deletions can be detected.

\- Access expiration survives service restarts.

\- Multiple active requests for the same network resource are handled correctly.



The initial implementation supports grant events only.



Individual revocation events are intentionally outside the project scope.



\## 2. Event Structure



Each event represents one access grant.



Example:



&#x20;   events:

&#x20;     - id: "001"

&#x20;       type: grant

&#x20;       ip: 203.0.113.15

&#x20;       targets:

&#x20;         servers: \[vps-01]

&#x20;         tags: \[prod]

&#x20;       access:

&#x20;         - port: 22

&#x20;           protocol: tcp

&#x20;       duration: 2h



An event contains:



\- id: Unique sequential identifier within the user's event history.

\- type: Event type. Initially, only grant is supported.

\- ip: Source IP address.

\- targets: Target servers and/or server tags.

\- access: Direct network access definitions, or a policy reference.

\- duration: Requested access duration.



The user's identity is determined by the corresponding user event file.



\## 3. Event Identifiers



Each user maintains an independent sequence of event identifiers.



Example:



&#x20;   events:

&#x20;     - id: "001"

&#x20;       type: grant

&#x20;       ...



&#x20;     - id: "002"

&#x20;       type: grant

&#x20;       ...



&#x20;     - id: "003"

&#x20;       type: grant

&#x20;       ...



Identifiers must:



\- Be unique within the user's event history.

\- Increase monotonically.

\- Never be reused.

\- Remain unchanged after acceptance.



Identifiers are represented as strings to preserve leading zeros.



The combination of the user file identity and event ID uniquely identifies an event.



A new event must have an identifier greater than the previously observed identifier.



Gaps in the sequence are permitted, but identifiers must never move backwards or be reused.



\## 4. Append-Only Event History



User event files are append-only.



Users add new events without modifying previously submitted events.



Previously accepted events must never be:



\- Modified.

\- Deleted.

\- Replaced with another event.

\- Reused under a different request.



GitGate must detect modifications or deletions of previously accepted events by comparing the current repository contents with its persistent local event ledger.



An inconsistent event history must be reported and must not be interpreted as a new access grant or a revocation.



\## 5. Event Processing



GitGate periodically retrieves user event files from GitHub.



For each event, the Event Processor performs the following operations:



1\. Identify the user and event ID.

2\. Check whether the event has already been processed.

3\. Validate the event structure and contents.

4\. Resolve the requested servers and access definitions.

5\. Record the event's first acceptance time.

6\. Calculate its expiration timestamp.

7\. Persist the accepted event in local state.

8\. Reconcile the desired firewall state.



An already processed event is never accepted again.



Repeated polling of the same event must not modify its original acceptance time or expiration timestamp.



\## 6. Event Acceptance Time



The event acceptance time is determined by the local GitGate server.



GitHub commit timestamps are not used to calculate access duration.



For each newly accepted event:



&#x20;   expires\_at = first\_seen\_at + duration



The values first\_seen\_at and expires\_at are stored persistently.



A service restart or repeated repository polling must never extend the original expiration.



\## 7. Event Fingerprints



GitGate maintains a cryptographic fingerprint of every accepted event.



The fingerprint is calculated using SHA-256 over a deterministic representation of the validated event.



The local event ledger stores:



\- User file identity.

\- Event ID.

\- Event fingerprint.

\- First acceptance timestamp.

\- Expiration timestamp.

\- Resolved target servers.

\- Resolved access definitions.

\- Processing status.



When GitGate retrieves the event history again, it compares previously accepted events with their locally stored fingerprints.



Any modification or disappearance of a previously accepted event is treated as an event history integrity violation.



This mechanism detects changes relative to the server's previously observed history. It does not independently prove the integrity of repository history before the server's initial enrollment.



\## 8. Target and Policy Resolution



At the time an event is first accepted, GitGate resolves its targets and access definitions.



The resolved values are stored in local state.



This means:



\- Changes to server tags do not retroactively change previously accepted grants.

\- Adding a new server to an existing tag does not automatically grant it access through an older event.

\- Changes to an access policy do not retroactively modify previously accepted grants.



New events use the current valid repository configuration.



\## 9. Multiple Active Grants



Multiple grant events may apply to the same network resource.



For example:



&#x20;   Event 001:

&#x20;     IP: 203.0.113.15

&#x20;     Server: vps-01

&#x20;     Port: 22/tcp

&#x20;     Duration: 2h



&#x20;   Event 002:

&#x20;     IP: 203.0.113.15

&#x20;     Server: vps-01

&#x20;     Port: 22/tcp

&#x20;     Duration: 1h



The effective access expiration is the latest expiration among all applicable active grants.



For each resource:



&#x20;   effective\_expires\_at = max(active\_grant\_expiration\_times)



When one grant expires, other still-active grants continue to provide access.



The firewall permission is removed only when no active grant remains for that resource.



\## 10. Resource Identity



An effective network resource is identified by the combination of:



\- Target server.

\- Source IP address.

\- Network protocol.

\- Destination port, where applicable.



Address family must be preserved when distinguishing IPv4 and IPv6 resources.



The internal model must not assume that every network protocol uses port numbers.



\## 11. Local Event Ledger



The local event ledger is essential for reliable operation.



It must survive:



\- Normal service restarts.

\- Operating system restarts.

\- Temporary GitHub API failures.

\- Firewall reconciliation failures.



The ledger must preserve previously accepted event identifiers, fingerprints, acceptance timestamps, and expiration timestamps.



The ledger must be updated durably before the corresponding firewall permission is applied.



If firewall application fails, GitGate must retry reconciliation without accepting the same event again or extending its expiration.



\## 12. Crash Recovery and Idempotency



Event processing must be idempotent.



If GitGate stops unexpectedly during event processing, it must be able to resume safely.



On restart:



1\. Load the persistent local event ledger.

2\. Validate its integrity.

3\. Retrieve the current GitHub event histories.

4\. Compare them with previously accepted events.

5\. Identify genuinely new events.

6\. Recalculate the desired firewall state using stored expiration timestamps.

7\. Apply the required firewall changes.



Previously expired grants must never become active again because of a restart or recovery operation.



\## 13. Event History Integrity Limitations



The local event ledger detects changes to events that the server has already accepted.



It cannot independently detect historical changes made before the server first observes a user's event file.



The initial repository snapshot is therefore trusted during initial enrollment.



Repository permissions and GitHub's own revision history provide additional administrative protection.



GitGate is not intended to provide cryptographic non-repudiation or protection against malicious actions by authorized repository administrators.



\## 14. Event Model Philosophy



The event model is intentionally simple.



It provides:



\- Sequential identifiers.

\- Append-only request history.

\- Local acceptance timestamps.

\- Persistent event fingerprints.

\- Idempotent processing.

\- Automatic expiration.

\- No individual revocation mechanism.



The event model must remain consistent with GitGate's trusted-user security philosophy.



\*\*A new access request is a new event. An existing event is never reused, modified, or reprocessed as a new request.\*\*

