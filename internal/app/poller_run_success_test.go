package app

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPollerRunWithSuccessCallsCallbackAfterSuccessfulCycle(t *testing.T) {
	poller, _, _ := newPollerTest(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		successCalls int
		errorCalls   int
	)

	err := poller.RunWithSuccess(
		ctx,
		time.Hour,
		func(error) {
			errorCalls++
		},
		func(completedAt time.Time) error {
			successCalls++

			if completedAt.IsZero() {
				t.Error("completion timestamp must not be zero")
			}

			cancel()
			return nil
		},
	)
	if err != nil {
		t.Fatalf("RunWithSuccess() error = %v", err)
	}

	if successCalls != 1 {
		t.Errorf("success callback calls = %d, want 1", successCalls)
	}

	if errorCalls != 0 {
		t.Errorf("error callback calls = %d, want 0", errorCalls)
	}
}

func TestPollerRunWithSuccessDoesNotCallCallbackAfterFailedCycle(t *testing.T) {
	poller, _, client := newPollerTest(t)

	client.serversErr = errors.New("simulated GitHub failure")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		successCalls int
		errorCalls   int
	)

	err := poller.RunWithSuccess(
		ctx,
		10*time.Millisecond,
		func(error) {
			errorCalls++

			if errorCalls == 2 {
				cancel()
			}
		},
		func(time.Time) error {
			successCalls++
			return nil
		},
	)
	if err != nil {
		t.Fatalf("RunWithSuccess() error = %v", err)
	}

	if successCalls != 0 {
		t.Errorf("success callback calls = %d, want 0", successCalls)
	}

	if errorCalls != 2 {
		t.Errorf("error callback calls = %d, want 2", errorCalls)
	}
}

func TestPollerRunWithSuccessReportsCallbackError(t *testing.T) {
	poller, _, _ := newPollerTest(t)

	expectedErr := errors.New("simulated heartbeat write failure")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var reported error

	err := poller.RunWithSuccess(
		ctx,
		time.Hour,
		func(err error) {
			reported = err
			cancel()
		},
		func(time.Time) error {
			return expectedErr
		},
	)
	if err != nil {
		t.Fatalf("RunWithSuccess() error = %v", err)
	}

	if !errors.Is(reported, expectedErr) {
		t.Fatalf(
			"reported error = %v, want wrapped %v",
			reported,
			expectedErr,
		)
	}
}
