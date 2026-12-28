package app

import (
	"context"
	"testing"
	"time"
)

func TestPollerValidatesDependencies(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*Poller)
		wantError string
	}{
		{
			name: "missing repository reader",
			configure: func(p *Poller) {
				p.Client = nil
			},
			wantError: "repository reader is required",
		},
		{
			name: "missing state store",
			configure: func(p *Poller) {
				p.Store = nil
			},
			wantError: "state store is required",
		},
		{
			name: "missing firewall",
			configure: func(p *Poller) {
				p.Firewall = nil
			},
			wantError: "firewall is required",
		},
	}

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			poller, _, _ := newPollerTest(t)
			tt.configure(poller)

			err := poller.PollOnce(context.Background(), now)
			if err == nil {
				t.Fatal("PollOnce() error = nil, want validation error")
			}

			if got := err.Error(); got != tt.wantError {
				t.Errorf(
					"PollOnce() error = %q, want %q",
					got,
					tt.wantError,
				)
			}
		})
	}
}

func TestPollerRejectsNilReceiver(t *testing.T) {
	var poller *Poller

	err := poller.PollOnce(
		context.Background(),
		time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	)

	if err == nil {
		t.Fatal("PollOnce() error = nil, want error")
	}

	if got, want := err.Error(), "poller is required"; got != want {
		t.Errorf("PollOnce() error = %q, want %q", got, want)
	}
}

func TestPollerRejectsZeroPollTime(t *testing.T) {
	poller, _, _ := newPollerTest(t)

	err := poller.PollOnce(context.Background(), time.Time{})
	if err == nil {
		t.Fatal("PollOnce() error = nil, want validation error")
	}

	if got, want := err.Error(), "poll time is required"; got != want {
		t.Errorf("PollOnce() error = %q, want %q", got, want)
	}
}
