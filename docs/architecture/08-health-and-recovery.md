# Health and Recovery

## 1. Purpose

GitGateHealth is an independent health-monitoring and software-recovery service.

Its purpose is to detect GitGate failures and restore normal application operation where safe.

GitGateHealth must monitor actual GitGate functionality, not merely whether the main process is running.

It must not become a second access-control engine.

## 2. Service Architecture

GitGate consists of two independent services:

- GitGate — processes GitHub configuration and events, manages access lifecycle and reconciles firewall state.
- GitGateHealth — monitors GitGate health and performs controlled software recovery.

Platform service managers:

- Linux: systemd.
- Windows: Windows Service Control Manager.

Both services start automatically with the operating system.

## 3. Health Monitoring

GitGateHealth must monitor meaningful health indicators.

These should include:

- Main service availability.
- Successful initialization.
- GitHub polling status.
- Configuration processing status.
- Event processing status.
- Local ledger accessibility and integrity.
- Firewall backend availability.
- Firewall reconciliation status.
- Critical internal errors.
- Unexpected service termination.

A running process alone does not indicate healthy operation.

## 4. Health States

Suggested health states:

### 4.1 Healthy

GitGate is operating normally.

- Local state is accessible.
- Configuration processing is functional.
- Firewall reconciliation is successful.
- No unresolved critical errors exist.

### 4.2 Degraded

GitGate is running but some functionality is impaired.

Examples:

- Temporary GitHub connectivity failure.
- Temporary firewall manager failure.
- Reconciliation retry in progress.
- Time synchronization warning.

Already accepted grants remain governed by their original expiration timestamps.

### 4.3 Unhealthy

GitGate cannot reliably perform essential operations.

Examples:

- Repeated critical processing failures.
- Persistent firewall integration failure.
- Invalid or inaccessible local state.
- Unrecoverable application error.

### 4.4 Recovering

GitGateHealth is performing an authorized recovery operation.

Recovery must be bounded and observable.

## 5. Controlled Recovery

GitGateHealth may:

- Restart the GitGate service.
- Restore a previously verified GitGate executable.
- Restore verified application files required for service operation.
- Report recovery failures.

Recovery attempts must use bounded retry intervals and backoff.

GitGateHealth must not enter an endless restart loop.

A single recovery owner must coordinate restart operations.

## 6. Strict Recovery Boundaries

GitGateHealth must never independently modify:

- Local accepted-event ledger.
- Event history.
- First acceptance timestamps.
- Grant expiration timestamps.
- Resolved access resources.
- GitHub configuration.
- Firewall access rules.
- Firewall migration backups.
- Original administrator firewall configuration.
- Permanent allowed ports.
- Selected installation mode.

GitGateHealth must not:

- Recreate accepted grants.
- Extend TTL.
- Reconstruct missing event history.
- Restore expired access.
- Change firewall policy to make health checks pass.
- Disable the operating system firewall.

All access lifecycle and firewall reconciliation operations remain the responsibility of GitGate.

## 7. GitGate Recovery

After a restart, GitGate must recover from its own local persistent state.

The recovery sequence:

1. Load the local ledger.
2. Validate its structure and integrity.
3. Restore original acceptance and expiration timestamps.
4. Retrieve a consistent GitHub snapshot.
5. Compare previously accepted events.
6. Identify new valid events.
7. Detect modifications or disappearance of accepted events.
8. Calculate desired firewall state.
9. Reconcile the firewall.
10. Report the resulting health state.

Previously accepted events must never be accepted again with a new TTL.

Expired grants must not be restored.

## 8. Local Ledger Failure

The local ledger is essential to correct access management.

If it is missing, corrupted or cannot be validated:

- GitGate must not reconstruct it from historical GitHub events.
- GitGate must not recreate previously accepted grants.
- GitGate must not assign new acceptance timestamps to old events.
- GitGate must report an unrecoverable state requiring administrative intervention.

The service must not silently reset its history.

Any administrative recovery procedure must be explicit and documented.

## 9. Firewall Failure

If firewall reconciliation fails:

- The accepted-event ledger remains unchanged.
- Original grant timestamps remain unchanged.
- No unrestricted fallback rule may be created.
- GitGate retries reconciliation using bounded backoff.
- GitGate reports degraded or unhealthy status as appropriate.

GitGateHealth must not attempt to repair firewall policy independently.

If the failure is caused by a persistent unsupported or conflicting configuration, administrative intervention may be required.

## 10. Firewall Backup Failure

Secure mode depends on preserved firewall configuration for safe restoration.

If the firewall backup is missing, corrupted or inconsistent:

- GitGateHealth must not recreate it.
- GitGateHealth must not attempt restoration.
- GitGate must report the problem.
- No blind restoration or overwrite of administrator configuration is permitted.

The backup must remain protected from ordinary software recovery operations.

## 11. Time-Related Recovery

Time anomalies must be handled by GitGate, not GitGateHealth.

GitGate must preserve immutable expiration timestamps.

A backward clock adjustment must never extend access.

A grant conclusively marked expired must never become active again because the system clock is corrected.

If expiration reliability cannot be established after restart, GitGate must not extend access based on assumptions.

## 12. Software Integrity

GitGateHealth may restore only verified application software.

Recovery sources must be trusted and integrity-checked.

GitGateHealth must not execute unverified binaries or scripts.

A software recovery operation must not replace or reset:

- Local configuration.
- Event ledger.
- Firewall backup.
- Installation mode.
- Permanent allowed ports.

## 13. Logging and Diagnostics

GitGateHealth must record:

- Health-state transitions.
- Detected failures.
- Recovery attempts.
- Restart operations.
- Software restoration operations.
- Recovery results.
- Unrecoverable conditions.

Logs must not expose credentials or secrets.

Linux uses journald.

Windows uses Windows Event Log.

## 14. Recovery Philosophy

GitGateHealth restores application availability, not access history or security policy.

GitGate owns the access lifecycle and firewall state.

GitGateHealth must never bypass those responsibilities or create access as a side effect of recovery.

When safe automatic recovery is impossible, the system must stop and clearly report the required administrative action.