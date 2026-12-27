package health

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunMonitorPerformsImmediateCheck(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.jsonl")

	if err := WriteProcessHeartbeat(
		statePath,
		time.Now().UTC(),
		currentProcessID(),
	); err != nil {
		t.Fatalf("WriteProcessHeartbeat() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	var checks atomic.Int32

	err := RunMonitor(
		ctx,
		statePath,
		time.Minute,
		time.Hour,
		func(report Report, checkErr error) {
			checks.Add(1)

			if checkErr != nil {
				t.Errorf("monitor check error = %v", checkErr)
			}

			if report.State != StateHealthy {
				t.Errorf(
					"State = %q, want %q",
					report.State,
					StateHealthy,
				)
			}

			cancel()
		},
	)

	if err != nil {
		t.Fatalf("RunMonitor() error = %v", err)
	}

	if got := checks.Load(); got != 1 {
		t.Errorf("check count = %d, want 1", got)
	}
}

func TestRunMonitorContinuesAfterCheckFailure(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "missing-state.jsonl")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var checks atomic.Int32

	err := RunMonitor(
		ctx,
		statePath,
		time.Minute,
		10*time.Millisecond,
		func(report Report, checkErr error) {
			count := checks.Add(1)

			if checkErr == nil {
				t.Error("check error = nil, want missing heartbeat error")
			}

			if report.State != StateUnhealthy {
				t.Errorf(
					"State = %q, want %q",
					report.State,
					StateUnhealthy,
				)
			}

			if count >= 2 {
				cancel()
			}
		},
	)

	if err != nil {
		t.Fatalf("RunMonitor() error = %v", err)
	}

	if got := checks.Load(); got < 2 {
		t.Errorf("check count = %d, want at least 2", got)
	}
}

func TestRunMonitorStopsWhenContextIsCancelled(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "missing-state.jsonl")

	ctx, cancel := context.WithCancel(context.Background())

	var checks atomic.Int32

	err := RunMonitor(
		ctx,
		statePath,
		time.Minute,
		time.Hour,
		func(report Report, checkErr error) {
			checks.Add(1)
			cancel()
		},
	)

	if err != nil {
		t.Fatalf("RunMonitor() error = %v, want nil", err)
	}

	if got := checks.Load(); got != 1 {
		t.Errorf("check count = %d, want 1", got)
	}
}

func TestRunMonitorRejectsInvalidArguments(t *testing.T) {
	validContext := context.Background()
	validCallback := func(Report, error) {}

	tests := []struct {
		name      string
		ctx       context.Context
		statePath string
		maxAge    time.Duration
		interval  time.Duration
		callback  func(Report, error)
		wantError string
	}{
		{
			name:      "missing context",
			ctx:       nil,
			statePath: "state.jsonl",
			maxAge:    time.Minute,
			interval:  time.Second,
			callback:  validCallback,
			wantError: "context",
		},
		{
			name:      "missing state path",
			ctx:       validContext,
			maxAge:    time.Minute,
			interval:  time.Second,
			callback:  validCallback,
			wantError: "state path",
		},
		{
			name:      "zero maximum age",
			ctx:       validContext,
			statePath: "state.jsonl",
			interval:  time.Second,
			callback:  validCallback,
			wantError: "maximum heartbeat age",
		},
		{
			name:      "negative maximum age",
			ctx:       validContext,
			statePath: "state.jsonl",
			maxAge:    -time.Second,
			interval:  time.Second,
			callback:  validCallback,
			wantError: "maximum heartbeat age",
		},
		{
			name:      "zero interval",
			ctx:       validContext,
			statePath: "state.jsonl",
			maxAge:    time.Minute,
			callback:  validCallback,
			wantError: "monitor interval",
		},
		{
			name:      "negative interval",
			ctx:       validContext,
			statePath: "state.jsonl",
			maxAge:    time.Minute,
			interval:  -time.Second,
			callback:  validCallback,
			wantError: "monitor interval",
		},
		{
			name:      "missing callback",
			ctx:       validContext,
			statePath: "state.jsonl",
			maxAge:    time.Minute,
			interval:  time.Second,
			wantError: "callback",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := RunMonitor(
				tt.ctx,
				tt.statePath,
				tt.maxAge,
				tt.interval,
				tt.callback,
			)

			if err == nil {
				t.Fatal("RunMonitor() error = nil, want error")
			}

			if !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf(
					"RunMonitor() error = %q, want it to contain %q",
					err,
					tt.wantError,
				)
			}
		})
	}
}
