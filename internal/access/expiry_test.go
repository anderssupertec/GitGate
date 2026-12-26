package access

import (
	"testing"
	"time"
)

func TestCalculateExpiry(t *testing.T) {
	firstSeen := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	duration := 30 * time.Minute

	got, err := CalculateExpiry(firstSeen, duration)
	if err != nil {
		t.Fatalf("CalculateExpiry() error = %v", err)
	}

	want := firstSeen.Add(duration)
	if !got.Equal(want) {
		t.Errorf("CalculateExpiry() = %v, want %v", got, want)
	}
}

func TestCalculateExpiryRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name        string
		firstSeenAt time.Time
		duration    time.Duration
	}{
		{
			name:        "zero first seen time",
			firstSeenAt: time.Time{},
			duration:    time.Minute,
		},
		{
			name:        "zero duration",
			firstSeenAt: time.Now(),
			duration:    0,
		},
		{
			name:        "negative duration",
			firstSeenAt: time.Now(),
			duration:    -time.Minute,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := CalculateExpiry(tt.firstSeenAt, tt.duration)
			if err == nil {
				t.Fatal("CalculateExpiry() expected an error")
			}
		})
	}
}
