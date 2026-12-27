package health

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssessHeartbeat(t *testing.T) {
	now := time.Date(
		2026, 12, 27, 12, 0, 0, 0, time.UTC,
	)

	tests := []struct {
		name          string
		heartbeatTime time.Time
		maxAge        time.Duration
		wantState     State
		wantReason    string
	}{
		{
			name:          "recent heartbeat",
			heartbeatTime: now.Add(-10 * time.Second),
			maxAge:        time.Minute,
			wantState:     StateHealthy,
		},
		{
			name:          "heartbeat at maximum age",
			heartbeatTime: now.Add(-time.Minute),
			maxAge:        time.Minute,
			wantState:     StateHealthy,
		},
		{
			name:          "stale heartbeat",
			heartbeatTime: now.Add(-2 * time.Minute),
			maxAge:        time.Minute,
			wantState:     StateUnhealthy,
			wantReason:    "heartbeat is stale",
		},
		{
			name:          "future heartbeat",
			heartbeatTime: now.Add(time.Second),
			maxAge:        time.Minute,
			wantState:     StateUnhealthy,
			wantReason:    "future",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report, err := AssessHeartbeat(
				Heartbeat{
					Timestamp: tt.heartbeatTime,
					PID:       1234,
				},
				now,
				tt.maxAge,
			)
			if err != nil {
				t.Fatalf("AssessHeartbeat() error = %v", err)
			}

			if report.State != tt.wantState {
				t.Errorf(
					"State = %q, want %q",
					report.State,
					tt.wantState,
				)
			}

			if tt.wantReason != "" &&
				!strings.Contains(report.Reason, tt.wantReason) {
				t.Errorf(
					"Reason = %q, want it to contain %q",
					report.Reason,
					tt.wantReason,
				)
			}
		})
	}
}

func TestAssessHeartbeatRejectsInvalidArguments(t *testing.T) {
	now := time.Now().UTC()

	tests := []struct {
		name      string
		heartbeat Heartbeat
		now       time.Time
		maxAge    time.Duration
	}{
		{
			name: "missing timestamp",
			heartbeat: Heartbeat{
				PID: 1234,
			},
			now:    now,
			maxAge: time.Minute,
		},
		{
			name: "invalid process ID",
			heartbeat: Heartbeat{
				Timestamp: now,
				PID:       0,
			},
			now:    now,
			maxAge: time.Minute,
		},
		{
			name: "missing current time",
			heartbeat: Heartbeat{
				Timestamp: now,
				PID:       1234,
			},
			maxAge: time.Minute,
		},
		{
			name: "zero maximum age",
			heartbeat: Heartbeat{
				Timestamp: now,
				PID:       1234,
			},
			now: now,
		},
		{
			name: "negative maximum age",
			heartbeat: Heartbeat{
				Timestamp: now,
				PID:       1234,
			},
			now:    now,
			maxAge: -time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := AssessHeartbeat(
				tt.heartbeat,
				tt.now,
				tt.maxAge,
			); err == nil {
				t.Fatal("AssessHeartbeat() error = nil, want error")
			}
		})
	}
}

func TestCheckHeartbeat(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")
	now := time.Now().UTC()

	if err := WriteHeartbeat(
		statePath,
		now.Add(-5*time.Second),
		1234,
	); err != nil {
		t.Fatalf("WriteHeartbeat() error = %v", err)
	}

	report, err := CheckHeartbeat(
		statePath,
		now,
		time.Minute,
	)
	if err != nil {
		t.Fatalf("CheckHeartbeat() error = %v", err)
	}

	if report.State != StateHealthy {
		t.Errorf(
			"State = %q, want %q",
			report.State,
			StateHealthy,
		)
	}

	if report.Heartbeat.PID != 1234 {
		t.Errorf(
			"PID = %d, want 1234",
			report.Heartbeat.PID,
		)
	}
}

func TestCheckHeartbeatReportsMissingFile(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")

	report, err := CheckHeartbeat(
		statePath,
		time.Now(),
		time.Minute,
	)

	if err == nil {
		t.Fatal("CheckHeartbeat() error = nil, want error")
	}

	if report.State != StateUnhealthy {
		t.Errorf(
			"State = %q, want %q",
			report.State,
			StateUnhealthy,
		)
	}

	if !strings.Contains(report.Reason, "unavailable") {
		t.Errorf(
			"Reason = %q, want unavailable",
			report.Reason,
		)
	}
}

func TestCheckHeartbeatReportsCorruptedFile(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")

	if err := os.WriteFile(
		HeartbeatPath(statePath),
		[]byte("{invalid"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	report, err := CheckHeartbeat(
		statePath,
		time.Now(),
		time.Minute,
	)

	if err == nil {
		t.Fatal("CheckHeartbeat() error = nil, want error")
	}

	if report.State != StateUnhealthy {
		t.Errorf(
			"State = %q, want %q",
			report.State,
			StateUnhealthy,
		)
	}
}
