package health

import (
	"fmt"
	"time"
)

// CheckGitGate checks heartbeat freshness, process existence,
// and the identity of the process recorded in the heartbeat.
//
// The state path is converted to its legacy heartbeat path.
func CheckGitGate(
	statePath string,
	now time.Time,
	maxAge time.Duration,
) (Report, error) {
	if statePath == "" {
		return Report{
			State:  StateUnhealthy,
			Reason: "state path is required",
		}, fmt.Errorf("state path is required")
	}

	return CheckGitGateAt(HeartbeatPath(statePath), now, maxAge)
}

// CheckGitGateAt checks GitGate using the exact heartbeat file path.
func CheckGitGateAt(
	heartbeatPath string,
	now time.Time,
	maxAge time.Duration,
) (Report, error) {
	heartbeat, err := ReadHeartbeatAt(heartbeatPath)
	if err != nil {
		return Report{
			State:  StateUnhealthy,
			Reason: fmt.Sprintf("heartbeat unavailable: %v", err),
		}, fmt.Errorf("read GitGate heartbeat: %w", err)
	}

	report, err := AssessHeartbeat(heartbeat, now, maxAge)
	if err != nil {
		return Report{
			State:     StateUnhealthy,
			Heartbeat: heartbeat,
			Reason:    err.Error(),
		}, fmt.Errorf("assess GitGate heartbeat: %w", err)
	}

	processExists, err := ProcessExists(heartbeat.PID)
	if err != nil {
		report.State = StateUnhealthy
		report.Reason = fmt.Sprintf("process check failed: %v", err)

		return report, fmt.Errorf("check GitGate process: %w", err)
	}

	report.ProcessChecked = true
	report.ProcessExists = processExists

	if !processExists {
		report.State = StateUnhealthy
		report.Reason = fmt.Sprintf(
			"process with heartbeat PID %d does not exist",
			heartbeat.PID,
		)
		return report, nil
	}

	if heartbeat.ProcessIdentity == "" {
		report.State = StateUnhealthy
		report.Reason = "heartbeat does not contain a process identity"
		return report, nil
	}

	currentIdentity, err := ProcessIdentity(heartbeat.PID)
	if err != nil {
		report.State = StateUnhealthy
		report.Reason = fmt.Sprintf(
			"cannot verify process identity: %v",
			err,
		)

		return report, fmt.Errorf("verify GitGate process identity: %w", err)
	}

	report.ProcessIdentityChecked = true
	report.ProcessIdentityMatches = currentIdentity == heartbeat.ProcessIdentity

	if !report.ProcessIdentityMatches {
		report.State = StateUnhealthy
		report.Reason = fmt.Sprintf(
			"process identity mismatch for PID %d",
			heartbeat.PID,
		)
		return report, nil
	}

	return report, nil
}
