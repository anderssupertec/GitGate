package firewall

import (
	"reflect"
	"testing"
)

func TestWindowsSecurePortRanges(t *testing.T) {
	tests := []struct {
		name        string
		allowed     []uint16
		wantBlocked []string
	}{
		{
			name:        "no allowed ports",
			allowed:     nil,
			wantBlocked: []string{"1-65535"},
		},
		{
			name:        "one allowed port",
			allowed:     []uint16{443},
			wantBlocked: []string{"1-442", "444-65535"},
		},
		{
			name:        "allowed first port",
			allowed:     []uint16{1},
			wantBlocked: []string{"2-65535"},
		},
		{
			name:        "allowed last port",
			allowed:     []uint16{65535},
			wantBlocked: []string{"1-65534"},
		},
		{
			name:        "allowed adjacent ports",
			allowed:     []uint16{443, 444, 445},
			wantBlocked: []string{"1-442", "446-65535"},
		},
		{
			name:    "allowed separated ports",
			allowed: []uint16{443, 80, 8080},
			wantBlocked: []string{
				"1-79",
				"81-442",
				"444-8079",
				"8081-65535",
			},
		},
		{
			name:    "duplicate ports",
			allowed: []uint16{443, 443, 80, 80},
			wantBlocked: []string{
				"1-79",
				"81-442",
				"444-65535",
			},
		},
		{
			name:    "unsorted ports",
			allowed: []uint16{8080, 443, 80},
			wantBlocked: []string{
				"1-79",
				"81-442",
				"444-8079",
				"8081-65535",
			},
		},
		{
			name:        "zero port is ignored",
			allowed:     []uint16{0, 443},
			wantBlocked: []string{"1-442", "444-65535"},
		},
		{
			name:        "all ports allowed",
			allowed:     makeAllWindowsPorts(),
			wantBlocked: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := windowsSecurePortRanges(test.allowed)

			if !reflect.DeepEqual(got, test.wantBlocked) {
				t.Fatalf(
					"windowsSecurePortRanges() = %v, want %v",
					got,
					test.wantBlocked,
				)
			}
		})
	}
}

func TestFormatWindowsFirewallPortRange(t *testing.T) {
	tests := []struct {
		name  string
		start uint32
		end   uint32
		want  string
	}{
		{
			name:  "single port",
			start: 443,
			end:   443,
			want:  "443",
		},
		{
			name:  "port range",
			start: 1,
			end:   65535,
			want:  "1-65535",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := formatWindowsFirewallPortRange(test.start, test.end)
			if got != test.want {
				t.Fatalf("got %q, want %q", got, test.want)
			}
		})
	}
}

func makeAllWindowsPorts() []uint16 {
	ports := make([]uint16, 0, windowsFirewallMaxPort)

	for port := uint32(1); port <= windowsFirewallMaxPort; port++ {
		ports = append(ports, uint16(port))
	}

	return ports
}
