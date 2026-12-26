package access

import (
	"testing"
	"time"
)

func TestIsExpired(t *testing.T) {
	expiresAt := time.Date(2026, 12, 26, 12, 30, 0, 0, time.UTC)

	tests := []struct {
		name string
		now  time.Time
		want bool
	}{
		{
			name: "before expiration",
			now:  expiresAt.Add(-time.Second),
			want: false,
		},
		{
			name: "at expiration",
			now:  expiresAt,
			want: true,
		},
		{
			name: "after expiration",
			now:  expiresAt.Add(time.Second),
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsExpired(expiresAt, tt.now)
			if got != tt.want {
				t.Errorf("IsExpired() = %v, want %v", got, tt.want)
			}
		})
	}
}
