package firewall

import (
	"strings"
	"testing"
)

func validWindowsNetworkTopology() (
	[]WindowsFirewallRouteAudit,
	[]WindowsFirewallInterfaceAudit,
	[]WindowsFirewallNetworkProfileAudit,
) {
	routes := []WindowsFirewallRouteAudit{
		{
			AddressFamily:     "IPv4",
			DestinationPrefix: "0.0.0.0/0",
			InterfaceIndex:    7,
			InterfaceAlias:    "Ethernet 2",
			NextHop:           "172.19.80.1",
			State:             "Alive",
		},
	}

	interfaces := []WindowsFirewallInterfaceAudit{
		{
			InterfaceIndex: 3,
			InterfaceAlias: "Ethernet",
			Connected:      true,
		},
		{
			InterfaceIndex: 7,
			InterfaceAlias: "Ethernet 2",
			Connected:      true,
		},
	}

	profiles := []WindowsFirewallNetworkProfileAudit{
		{
			InterfaceIndex:  3,
			InterfaceAlias:  "Ethernet",
			NetworkCategory: "Private",
		},
		{
			InterfaceIndex:  7,
			InterfaceAlias:  "Ethernet 2",
			NetworkCategory: "Public",
		},
	}

	return routes, interfaces, profiles
}

func TestDiscoverWindowsExternalInterfaces(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()

	got, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err != nil {
		t.Fatalf("discoverWindowsExternalInterfaces() error = %v", err)
	}

	if len(got) != 1 {
		t.Fatalf("external interfaces = %d, want 1", len(got))
	}

	if got[0].InterfaceIndex != 7 {
		t.Errorf("interface index = %d, want 7", got[0].InterfaceIndex)
	}

	if got[0].InterfaceAlias != "Ethernet 2" {
		t.Errorf("interface alias = %q, want %q", got[0].InterfaceAlias, "Ethernet 2")
	}

	if got[0].NetworkCategory != "public" {
		t.Errorf("network category = %q, want public", got[0].NetworkCategory)
	}
}

func TestDiscoverWindowsExternalInterfacesAcceptsPublicWithoutDefaultRoute(t *testing.T) {
	_, interfaces, profiles := validWindowsNetworkTopology()

	got, err := discoverWindowsExternalInterfaces(nil, interfaces, profiles)
	if err != nil {
		t.Fatalf("discoverWindowsExternalInterfaces() error = %v", err)
	}

	if len(got) != 1 || got[0].InterfaceIndex != 7 {
		t.Fatalf("external interfaces = %+v, want only interface 7", got)
	}
}

func TestDiscoverWindowsExternalInterfacesFindsAllPublicInterfaces(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()

	interfaces = append(interfaces, WindowsFirewallInterfaceAudit{
		InterfaceIndex: 9,
		InterfaceAlias: "Ethernet 3",
		Connected:      true,
	})
	profiles = append(profiles, WindowsFirewallNetworkProfileAudit{
		InterfaceIndex:  9,
		InterfaceAlias:  "Ethernet 3",
		NetworkCategory: "Public",
	})
	routes = append(routes, WindowsFirewallRouteAudit{
		AddressFamily:     "IPv6",
		DestinationPrefix: "::/0",
		InterfaceIndex:    9,
		InterfaceAlias:    "Ethernet 3",
		State:             "Alive",
	})

	got, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err != nil {
		t.Fatalf("discoverWindowsExternalInterfaces() error = %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("external interfaces = %d, want 2", len(got))
	}

	if got[0].InterfaceIndex != 7 || got[1].InterfaceIndex != 9 {
		t.Errorf("external interface indexes = [%d %d], want [7 9]",
			got[0].InterfaceIndex,
			got[1].InterfaceIndex,
		)
	}
}

func TestDiscoverWindowsExternalInterfacesIgnoresNonDefaultRoutes(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()

	routes = append(routes, WindowsFirewallRouteAudit{
		AddressFamily:     "IPv4",
		DestinationPrefix: "192.168.100.0/24",
		InterfaceIndex:    3,
		InterfaceAlias:    "Ethernet",
		State:             "Alive",
	})

	got, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err != nil {
		t.Fatalf("discoverWindowsExternalInterfaces() error = %v", err)
	}

	if len(got) != 1 || got[0].InterfaceIndex != 7 {
		t.Fatalf("external interfaces = %+v, want only interface 7", got)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsDefaultRouteOnPrivateInterface(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()

	routes = append(routes, WindowsFirewallRouteAudit{
		AddressFamily:     "IPv4",
		DestinationPrefix: "0.0.0.0/0",
		InterfaceIndex:    3,
		InterfaceAlias:    "Ethernet",
		State:             "Alive",
	})

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "refusing to guess") {
		t.Fatalf("error = %v, want ambiguous default route error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsDisconnectedDefaultRoute(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	interfaces[1].Connected = false

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "disconnected interface") {
		t.Fatalf("error = %v, want disconnected interface error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsMissingRouteProfile(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	profiles = profiles[:1]

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "no network profile") {
		t.Fatalf("error = %v, want missing profile error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsMissingConnectedProfile(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	profiles = profiles[1:]

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "no Windows network profile") {
		t.Fatalf("error = %v, want missing connected profile error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsMismatchedRouteAlias(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	routes[0].InterfaceAlias = "Wrong alias"

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("error = %v, want alias mismatch error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsMismatchedProfileAlias(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	profiles[1].InterfaceAlias = "Wrong alias"

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("error = %v, want profile alias mismatch error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsDuplicateInterface(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	interfaces = append(interfaces, interfaces[0])

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "duplicate interface index") {
		t.Fatalf("error = %v, want duplicate interface error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsDuplicateProfile(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	profiles = append(profiles, profiles[0])

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "duplicate profile") {
		t.Fatalf("error = %v, want duplicate profile error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsUnknownCategory(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	profiles[1].NetworkCategory = "Unknown"

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "unsupported category") {
		t.Fatalf("error = %v, want unsupported category error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesRejectsNoPublicInterface(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	profiles[1].NetworkCategory = "Private"
	routes = nil

	_, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err == nil || !strings.Contains(err.Error(), "no connected Public") {
		t.Fatalf("error = %v, want no external interface error", err)
	}
}

func TestDiscoverWindowsExternalInterfacesKeepsPublicInterfaceWithDeadDefaultRoute(t *testing.T) {
	routes, interfaces, profiles := validWindowsNetworkTopology()
	routes[0].State = "Dead"

	got, err := discoverWindowsExternalInterfaces(routes, interfaces, profiles)
	if err != nil {
		t.Fatalf("discoverWindowsExternalInterfaces() error = %v", err)
	}

	if len(got) != 1 || got[0].InterfaceIndex != 7 {
		t.Fatalf("external interfaces = %+v, want Public interface 7", got)
	}
}
