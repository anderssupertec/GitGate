# Access Lifecycle

## 1. Overview

GitGate manages temporary network access through an event-driven lifecycle.

The lifecycle consists of:

1. GitHub polling.
2. Configuration snapshot acquisition.
3. Event discovery.
4. Event validation.
5. Target resolution.
6. Grant acceptance.
7. Persistent ledger update.
8. Firewall reconciliation.
9. Active access management.
10. Expiration.
11. Recovery.

The local persistent ledger is authoritative for accepted grants.

GitHub is the source of new configuration and access events.

## 2. GitHub Polling

GitGate periodically retrieves repository data using outbound HTTPS.

Each processing cycle must use one consistent Git commit SHA.

Configuration and event files must not be mixed across different repository snapshots.

Polling must not change the acceptance timestamp or expiration of an already accepted grant.

GitHub outages must not extend access.

## 3. Event Discovery

GitGate compares the retrieved event history with its local accepted-event ledger.

Events are identified by:

- User event-file identity.
- Event ID.

Event IDs are strings and must be compared numerically for sequence validation.

Leading zeros must be preserved.

New events are processed only if their identifiers satisfy the required sequence rules.

Previously accepted events are not accepted again.

## 4. Event Validation

Before acceptance, GitGate validates:

- Event structure.
- Event ID.
- Action type.
- Source IP address.
- Protocol.
- Destination ports.
- Duration.
- Target definitions.
- Server status.
- Applicable access policies.
- Local global maximum TTL.

Only valid grant events may proceed.

Invalid events must be recorded for diagnostics and must not create firewall permissions.

## 5. Target Resolution

Targets are resolved using the configuration snapshot associated with the processing cycle.

A grant may target explicit servers, tags or both.

The resulting server set is the union of the matching targets.

Resolution occurs once, at first acceptance.

GitGate stores the resolved server identities and access resources in the local ledger.

Later inventory changes, tag changes or policy changes must not retroactively modify accepted grants.

A newly registered server must not receive access from an earlier grant merely because it matches an existing tag.

## 6. Grant Acceptance

A grant is accepted only after all validation and target resolution steps succeed.

The server records:

- User event-file identity.
- Event ID.
- Event fingerprint.
- First acceptance timestamp.
- Expiration timestamp.
- Resolved target identities.
- Resolved access resources.
- Processing status.

The event fingerprint is calculated using SHA-256 over a deterministic representation of the validated event.

The acceptance timestamp is generated locally by the server.

GitHub commit timestamps must not be used to determine grant expiration.

### 6.1 Immutable Expiration

The expiration timestamp is calculated once:

`expires_at = first_seen_at + duration`

It must never be recalculated from a later polling time.

Repeated polling, service restarts, software upgrades and firewall reconciliation must not extend the grant.

### 6.2 Persistence Before Firewall Changes

The accepted grant must be persisted to the local ledger before the firewall is modified.

This ordering ensures that a crash or firewall failure cannot cause the event to be accepted again with a new TTL.

If firewall application fails, GitGate retains the original acceptance timestamp and expiration timestamp and retries reconciliation.

## 7. Active Access

After successful firewall reconciliation, the grant becomes active.

GitGate continuously derives desired firewall state from the local ledger.

For identical firewall resources, multiple active grants are combined.

The effective expiration is the maximum expiration among all active grants requiring that resource.

Expiration of one grant must not remove a permission still required by another active grant.

## 8. Expiration

When a grant expires:

1. It becomes inactive.
2. Its contribution to desired firewall state is removed.
3. The corresponding temporary firewall permission is removed if no other active grant requires it.
4. GitGate records the expiration and reconciliation result.

After expiration, new connections must not be permitted through that grant.

Existing established connections should remain operational where the operating system and firewall permit, but this behavior is not guaranteed.

GitGate must not extend expiration to preserve existing connections.

## 9. System Time Management

Time handling must be reliable because grant expiration is a security boundary.

GitGate uses UTC for persistent timestamps.

During normal operation, monotonic time should be used to measure elapsed durations wherever possible.

The service must monitor system time synchronization and detect significant clock changes.

### 9.1 Backward Clock Changes

A backward system clock adjustment must never extend an active grant.

While the service remains running, monotonic elapsed time must be used to preserve the previously calculated expiration deadline.

After restart, GitGate must use the persisted timestamps and available system time synchronization information to establish expiration safely.

If the service cannot establish reliable remaining lifetime, it must not grant additional time based on an assumption.

### 9.2 Forward Clock Changes

A significant forward clock adjustment may cause a grant to appear expired earlier than expected.

GitGate must not automatically extend the grant or restore access merely because the clock is corrected backward later.

Once a grant has been conclusively marked expired, that expiration decision must remain permanent.

### 9.3 Time Synchronization

The host should use a reliable time synchronization service.

GitGate should report:

- Loss of synchronization.
- Significant forward or backward clock changes.
- Unusually large discrepancies.
- Time-related conditions that affect expiration reliability.

A detected time anomaly must not silently increase access duration.

## 10. GitHub Outages

GitHub availability is not required to enforce already accepted grants or their expiration.

During an outage:

- Existing grants remain governed by their original expiration timestamps.
- Expired grants are removed locally.
- No new grants are accepted.
- Polling failures are logged.
- Normal polling resumes when GitHub becomes available.

GitHub outages must never extend access.

## 11. Event Modification or Deletion

Previously accepted events are immutable.

If a previously accepted event is modified or disappears from GitHub, GitGate records an integrity violation.

Modification or deletion does not create a revoke operation.

The local accepted grant remains governed by its original expiration timestamp.

GitGate can detect changes only after it has observed and recorded the original event.

The initial repository snapshot is trusted as the starting point of the event history.

## 12. Restart and Recovery

After a service or operating-system restart, GitGate must:

1. Load and validate the local ledger.
2. Restore accepted grant information.
3. Preserve original acceptance and expiration timestamps.
4. Retrieve a consistent GitHub snapshot.
5. Compare the event history with the local ledger.
6. Identify previously unseen valid events.
7. Detect modifications or disappearance of accepted events.
8. Calculate desired firewall state.
9. Reconcile actual firewall state.

Previously accepted events must never be accepted again with a new timestamp.

Expired grants must never be restored.

If the ledger is missing or corrupted, GitGate must not reconstruct historical grants from GitHub events.

It must enter a safe state and require administrative recovery.

## 13. Firewall Reconciliation

Firewall reconciliation is based on the local ledger and current installation configuration.

It must be idempotent.

The process must:

- Add missing permissions for valid active grants.
- Remove expired permissions.
- Preserve permissions required by other active grants.
- Remove duplicate GitGate-owned rules.
- Avoid changing unrelated administrator rules in Preserve mode.
- Respect the controlled migration and restoration boundaries of Secure mode.
- Verify the effective firewall behavior where supported.

Firewall failures must not change accepted event timestamps or expiration values.

## 14. Lifecycle State

Each accepted grant should have an explicit processing state.

Suggested states:

- `accepted`
- `pending_firewall`
- `active`
- `expired`
- `firewall_error`

State transitions must be deterministic and recoverable.

A firewall error does not invalidate the original acceptance record or create a new grant.

An expired grant must never transition back to an active state.

## 15. Security Boundaries

The access lifecycle is designed for trusted users.

It provides temporary network access management, not continuous identity verification.

GitGate does not provide:

- Individual session revocation.
- Per-connection authorization.
- Protection against malicious authorized users.
- Cryptographic non-repudiation of GitHub event authorship.

These capabilities are outside the project scope.