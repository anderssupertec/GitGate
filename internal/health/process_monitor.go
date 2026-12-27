package health

import (
	"fmt"
	"time"
)

// CheckGitGate checks the heartbeat and the existence of its recorded process.
func CheckGitGate(
	statePath string,
	now time.Time,
	maxAge time.Duration,
) (Report, error) {
	heartbeat, err := ReadHeartbeat(statePath)
	if err != nil {
		return Report{
			State:  StateUnhealthy,
			Reason: fmt.Sprintf("heartbeat unavailable: %v", err),
		}, fmt.Errorf("read GitGate heartbeat: %w", err)
	}

	processExists, err := ProcessExists(heartbeat.PID)
	if err != nil {
		return Report{
			State:     StateUnhealthy,
			Heartbeat: heartbeat,
			Reason:    fmt.Sprintf("process check failed: %v", err),
		}, fmt.Errorf("check GitGate process: %w", err)
	}

	report, err := AssessHeartbeat(heartbeat, now, maxAge)
	if err != nil {
		return Report{
			State:     StateUnhealthy,
			Heartbeat: heartbeat,
			Reason:    err.Error(),
		}, fmt.Errorf("assess GitGate heartbeat: %w", err)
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

	if report.State == StateUnhealthy {
		report.Reason += "; the recorded PID exists, but process identity is not verified"
	}

	return report, nil
}
