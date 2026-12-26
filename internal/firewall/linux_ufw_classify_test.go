package firewall

import (
	"net/netip"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestUFWRuleClassifyResource(t *testing.T) {
	resource := domain.Resource{
		ServerID:        "server-1",
		SourceIP:        netip.MustParseAddr("192.0.2.10"),
		Protocol:        domain.ProtocolTCP,
		DestinationPort: 443,
	}

	tests := []struct {
		name string
		rule string
		want UFWResourceMatch
	}{
		{
			name: "exact allow",
			rule: "ufw allow proto tcp from 192.0.2.10 to any port 443",
			want: UFWResourceExactAllow,
		},
		{
			name: "unrestricted source",
			rule: "ufw allow proto tcp from any to any port 443",
			want: UFWResourceBroaderAllow,
		},
		{
			name: "source network",
			rule: "ufw allow proto tcp from 192.0.2.0/24 to any port 443",
			want: UFWResourceBroaderAllow,
		},
		{
			name: "all protocols",
			rule: "ufw allow from 192.0.2.10 to any port 443",
			want: UFWResourceBroaderAllow,
		},
		{
			name: "all ports",
			rule: "ufw allow proto tcp from 192.0.2.10",
			want: UFWResourceBroaderAllow,
		},
		{
			name: "port range",
			rule: "ufw allow proto tcp from 192.0.2.10 to any port 400:500",
			want: UFWResourceBroaderAllow,
		},
		{
			name: "deny exact resource",
			rule: "ufw deny proto tcp from 192.0.2.10 to any port 443",
			want: UFWResourceRestrictive,
		},
		{
			name: "reject exact resource",
			rule: "ufw reject proto tcp from 192.0.2.10 to any port 443",
			want: UFWResourceRestrictive,
		},
		{
			name: "limit exact resource",
			rule: "ufw limit proto tcp from 192.0.2.10 to any port 443",
			want: UFWResourceRestrictive,
		},
		{
			name: "different source",
			rule: "ufw allow proto tcp from 192.0.2.11 to any port 443",
			want: UFWResourceNoMatch,
		},
		{
			name: "different network",
			rule: "ufw allow proto tcp from 198.51.100.0/24 to any port 443",
			want: UFWResourceNoMatch,
		},
		{
			name: "different protocol",
			rule: "ufw allow proto udp from 192.0.2.10 to any port 443",
			want: UFWResourceNoMatch,
		},
		{
			name: "different port",
			rule: "ufw allow proto tcp from 192.0.2.10 to any port 8443",
			want: UFWResourceNoMatch,
		},
		{
			name: "outbound",
			rule: "ufw allow out proto tcp from 192.0.2.10 to any port 443",
			want: UFWResourceNoMatch,
		},
		{
			name: "route",
			rule: "ufw route allow proto tcp from 192.0.2.10 to any port 443",
			want: UFWResourceNoMatch,
		},
		{
			name: "interface-specific",
			rule: "ufw allow in on eth0 proto tcp from 192.0.2.10 to any port 443",
			want: UFWResourceAmbiguous,
		},
		{
			name: "destination-specific",
			rule: "ufw allow proto tcp from 192.0.2.10 to 192.0.2.20 port 443",
			want: UFWResourceAmbiguous,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inventory, err := ParseUFWInventory(tt.rule)
			if err != nil {
				t.Fatalf("ParseUFWInventory() error = %v", err)
			}

			got := inventory.Rules[0].ClassifyResource(resource)
			if got != tt.want {
				t.Errorf(
					"ClassifyResource() = %q, want %q",
					got,
					tt.want,
				)
			}
		})
	}
}

func TestUFWRuleClassifyResourceIPv6(t *testing.T) {
	resource := domain.Resource{
		ServerID:        "server-1",
		SourceIP:        netip.MustParseAddr("2001:db8::10"),
		Protocol:        domain.ProtocolUDP,
		DestinationPort: 5353,
	}

	tests := []struct {
		name string
		rule string
		want UFWResourceMatch
	}{
		{
			name: "exact IPv6 source",
			rule: "ufw allow proto udp from 2001:db8::10 to any port 5353",
			want: UFWResourceExactAllow,
		},
		{
			name: "IPv6 network",
			rule: "ufw allow proto udp from 2001:db8::/64 to any port 5353",
			want: UFWResourceBroaderAllow,
		},
		{
			name: "different IPv6 network",
			rule: "ufw allow proto udp from 2001:db9::/64 to any port 5353",
			want: UFWResourceNoMatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inventory, err := ParseUFWInventory(tt.rule)
			if err != nil {
				t.Fatalf("ParseUFWInventory() error = %v", err)
			}

			got := inventory.Rules[0].ClassifyResource(resource)
			if got != tt.want {
				t.Errorf(
					"ClassifyResource() = %q, want %q",
					got,
					tt.want,
				)
			}
		})
	}
}

func TestUFWRuleClassifyResourceRejectsInvalidResource(t *testing.T) {
	inventory, err := ParseUFWInventory(
		"ufw allow proto tcp from any to any port 443",
	)
	if err != nil {
		t.Fatalf("ParseUFWInventory() error = %v", err)
	}

	invalidResources := []domain.Resource{
		{},
		{
			SourceIP:        netip.MustParseAddr("0.0.0.0"),
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 443,
		},
		{
			SourceIP:        netip.MustParseAddr("224.0.0.1"),
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 443,
		},
		{
			SourceIP:        netip.MustParseAddr("192.0.2.10"),
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 0,
		},
		{
			SourceIP:        netip.MustParseAddr("192.0.2.10"),
			Protocol:        "icmp",
			DestinationPort: 443,
		},
	}

	for i, resource := range invalidResources {
		if got := inventory.Rules[0].ClassifyResource(resource); got != UFWResourceAmbiguous {
			t.Errorf(
				"resource %d: ClassifyResource() = %q, want %q",
				i,
				got,
				UFWResourceAmbiguous,
			)
		}
	}
}
