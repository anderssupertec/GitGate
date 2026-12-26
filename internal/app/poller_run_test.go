package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPollerRunReportsErrorsAndContinues(t *testing.T) {
	poller, _, client := newPollerTest(t)

	expectedErr := errors.New("simulated GitHub failure")
	client.serversErr = expectedErr

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var reportedErrors []error

	err := poller.Run(
		ctx,
		10*time.Millisecond,
		func(err error) {
			reportedErrors = append(reportedErrors, err)

			if len(reportedErrors) == 2 {
				cancel()
			}
		},
	)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if len(reportedErrors) != 2 {
		t.Fatalf(
			"reported errors = %d, want 2",
			len(reportedErrors),
		)
	}

	for i, reportedErr := range reportedErrors {
		if !errors.Is(reportedErr, expectedErr) {
			t.Errorf(
				"reported error %d = %v, want wrapped expected error",
				i,
				reportedErr,
			)
		}
	}
}

func TestPollerRunReturnsWhenContextIsCancelled(t *testing.T) {
	poller, _, _ := newPollerTest(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := poller.Run(
		ctx,
		time.Hour,
		func(error) {
			t.Error("error handler must not be called")
		},
	)
	if err != nil {
		t.Fatalf("Run() error = %v, want nil", err)
	}
}

func TestPollerRunValidatesArguments(t *testing.T) {
	poller, _, _ := newPollerTest(t)

	tests := []struct {
		name     string
		poller   *Poller
		ctx      context.Context
		interval time.Duration
		handler  func(error)
		wantErr  string
	}{
		{
			name:     "missing poller",
			poller:   nil,
			ctx:      context.Background(),
			interval: time.Minute,
			handler:  func(error) {},
			wantErr:  "poller is required",
		},
		{
			name:     "missing context",
			poller:   poller,
			ctx:      nil,
			interval: time.Minute,
			handler:  func(error) {},
			wantErr:  "context is required",
		},
		{
			name:     "zero interval",
			poller:   poller,
			ctx:      context.Background(),
			interval: 0,
			handler:  func(error) {},
			wantErr:  "poll interval must be positive",
		},
		{
			name:     "negative interval",
			poller:   poller,
			ctx:      context.Background(),
			interval: -time.Second,
			handler:  func(error) {},
			wantErr:  "poll interval must be positive",
		},
		{
			name:     "missing error handler",
			poller:   poller,
			ctx:      context.Background(),
			interval: time.Minute,
			handler:  nil,
			wantErr:  "error handler is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.poller.Run(
				tt.ctx,
				tt.interval,
				tt.handler,
			)

			if err == nil {
				t.Fatal("Run() error = nil, want validation error")
			}

			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf(
					"Run() error = %q, want it to contain %q",
					err.Error(),
					tt.wantErr,
				)
			}
		})
	}
}
