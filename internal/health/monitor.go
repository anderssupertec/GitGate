package health

import (
	"errors"
	"fmt"
	"time"
)

// State represents the operational health state of GitGate.
type State string

const (
	StateHealthy    State = "healthy"
	StateDegraded   State = "degraded"
	StateUnhealthy  State = "unhealthy"
	StateRecovering State = "recovering"
)

// Report describes the result of a health assessment.
type Report struct {
	State                  State
	Heartbeat              Heartbeat
	Age                    time.Duration
	ProcessChecked         bool
	ProcessExists          bool
	ProcessIdentityChecked bool
	ProcessIdentityMatches bool
	Reason                 string
}

// AssessHeartbeat evaluates whether the last successful polling cycle
// is recent enough to consider GitGate operational.
func AssessHeartbeat(
	heartbeat Heartbeat,
	now time.Time,
	maxAge time.Duration,
) (Report, error) {
	if heartbeat.Timestamp.IsZero() {
		return Report{}, errors.New("heartbeat timestamp is required")
	}

	if heartbeat.PID <= 0 {
		return Report{}, errors.New("heartbeat process ID must be greater than zero")
	}

	if now.IsZero() {
		return Report{}, errors.New("current time is required")
	}

	if maxAge <= 0 {
		return Report{}, errors.New("maximum heartbeat age must be greater than zero")
	}

	now = now.UTC()
	timestamp := heartbeat.Timestamp.UTC()

	if timestamp.After(now) {
		return Report{
			State:     StateUnhealthy,
			Heartbeat: heartbeat,
			Reason:    "heartbeat timestamp is in the future",
		}, nil
	}

	age := now.Sub(timestamp)

	if age > maxAge {
		return Report{
			State:     StateUnhealthy,
			Heartbeat: heartbeat,
			Age:       age,
			Reason: fmt.Sprintf(
				"heartbeat is stale: age %s exceeds maximum %s",
				age,
				maxAge,
			),
		}, nil
	}

	return Report{
		State:     StateHealthy,
		Heartbeat: heartbeat,
		Age:       age,
		Reason:    "GitGate completed a polling cycle within the allowed interval",
	}, nil
}

// CheckHeartbeat reads the persisted heartbeat and evaluates its freshness.
func CheckHeartbeat(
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

	report, err := AssessHeartbeat(heartbeat, now, maxAge)
	if err != nil {
		return Report{
			State:     StateUnhealthy,
			Heartbeat: heartbeat,
			Reason:    err.Error(),
		}, fmt.Errorf("assess GitGate heartbeat: %w", err)
	}

	return report, nil
}
