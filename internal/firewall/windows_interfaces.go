package firewall

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// WindowsFirewallRouteAudit describes a route relevant to interface discovery.
type WindowsFirewallRouteAudit struct {
	AddressFamily     string `json:"address_family"`
	DestinationPrefix string `json:"destination_prefix"`
	InterfaceIndex    int    `json:"interface_index"`
	InterfaceAlias    string `json:"interface_alias"`
	NextHop           string `json:"next_hop"`
	State             string `json:"state"`
}

// WindowsFirewallInterfaceAudit describes a network interface.
type WindowsFirewallInterfaceAudit struct {
	InterfaceIndex int    `json:"interface_index"`
	InterfaceAlias string `json:"interface_alias"`
	Connected      bool   `json:"connected"`
}

// WindowsFirewallNetworkProfileAudit describes an interface network profile.
type WindowsFirewallNetworkProfileAudit struct {
	InterfaceIndex  int    `json:"interface_index"`
	InterfaceAlias  string `json:"interface_alias"`
	NetworkCategory string `json:"network_category"`
}

// WindowsExternalInterface describes an interface GitGate must protect.
type WindowsExternalInterface struct {
	InterfaceIndex  int
	InterfaceAlias  string
	NetworkCategory string
}

// discoverWindowsExternalInterfaces identifies interfaces that must receive
// the Secure Mode inbound blocking rules.
//
// Public interfaces are considered external even without a default route.
// A default route on a Private or Domain interface is ambiguous and rejected.
func discoverWindowsExternalInterfaces(
	routes []WindowsFirewallRouteAudit,
	interfaces []WindowsFirewallInterfaceAudit,
	profiles []WindowsFirewallNetworkProfileAudit,
) ([]WindowsExternalInterface, error) {
	interfaceByIndex := make(map[int]WindowsFirewallInterfaceAudit)
	for _, networkInterface := range interfaces {
		if networkInterface.InterfaceIndex <= 0 {
			return nil, errors.New(
				"Windows network audit returned an invalid interface index",
			)
		}

		alias := strings.TrimSpace(networkInterface.InterfaceAlias)
		if alias == "" {
			return nil, fmt.Errorf(
				"Windows network interface %d has an empty alias",
				networkInterface.InterfaceIndex,
			)
		}

		if _, exists := interfaceByIndex[networkInterface.InterfaceIndex]; exists {
			return nil, fmt.Errorf(
				"Windows network audit returned duplicate interface index %d",
				networkInterface.InterfaceIndex,
			)
		}

		networkInterface.InterfaceAlias = alias
		interfaceByIndex[networkInterface.InterfaceIndex] = networkInterface
	}

	profileByIndex := make(map[int]WindowsFirewallNetworkProfileAudit)
	for _, profile := range profiles {
		if profile.InterfaceIndex <= 0 {
			return nil, errors.New(
				"Windows network audit returned a profile with an invalid interface index",
			)
		}

		alias := strings.TrimSpace(profile.InterfaceAlias)
		category := strings.ToLower(strings.TrimSpace(profile.NetworkCategory))

		if alias == "" {
			return nil, fmt.Errorf(
				"Windows network profile for interface %d has an empty alias",
				profile.InterfaceIndex,
			)
		}

		switch category {
		case "public", "private", "domainauthenticated":
		default:
			return nil, fmt.Errorf(
				"Windows network profile for interface %q has unsupported category %q",
				alias,
				profile.NetworkCategory,
			)
		}

		if _, exists := profileByIndex[profile.InterfaceIndex]; exists {
			return nil, fmt.Errorf(
				"Windows network audit returned duplicate profile for interface %d",
				profile.InterfaceIndex,
			)
		}

		profile.InterfaceAlias = alias
		profile.NetworkCategory = category
		profileByIndex[profile.InterfaceIndex] = profile
	}

	defaultRoutes := make(map[int]struct{})

	for _, route := range routes {
		prefix := strings.TrimSpace(route.DestinationPrefix)
		if prefix != "0.0.0.0/0" && prefix != "::/0" {
			continue
		}

		state := strings.TrimSpace(route.State)
		if state != "" && !strings.EqualFold(state, "Alive") {
			continue
		}

		if route.InterfaceIndex <= 0 {
			return nil, fmt.Errorf(
				"default route %q has an invalid interface index",
				prefix,
			)
		}

		networkInterface, exists := interfaceByIndex[route.InterfaceIndex]
		if !exists || !networkInterface.Connected {
			return nil, fmt.Errorf(
				"default route %q references missing or disconnected interface %d",
				prefix,
				route.InterfaceIndex,
			)
		}

		if !strings.EqualFold(
			strings.TrimSpace(route.InterfaceAlias),
			networkInterface.InterfaceAlias,
		) {
			return nil, fmt.Errorf(
				"default route interface alias %q does not match interface %q",
				route.InterfaceAlias,
				networkInterface.InterfaceAlias,
			)
		}

		profile, exists := profileByIndex[route.InterfaceIndex]
		if !exists {
			return nil, fmt.Errorf(
				"default route interface %q has no network profile",
				networkInterface.InterfaceAlias,
			)
		}

		if !strings.EqualFold(profile.InterfaceAlias, networkInterface.InterfaceAlias) {
			return nil, fmt.Errorf(
				"network profile alias %q does not match interface %q",
				profile.InterfaceAlias,
				networkInterface.InterfaceAlias,
			)
		}

		if profile.NetworkCategory != "public" {
			return nil, fmt.Errorf(
				"default route uses interface %q with network category %q; refusing to guess whether it is external",
				networkInterface.InterfaceAlias,
				profile.NetworkCategory,
			)
		}

		defaultRoutes[route.InterfaceIndex] = struct{}{}
	}

	var external []WindowsExternalInterface

	for index, networkInterface := range interfaceByIndex {
		if !networkInterface.Connected {
			continue
		}

		profile, exists := profileByIndex[index]
		if !exists {
			return nil, fmt.Errorf(
				"connected interface %q has no Windows network profile",
				networkInterface.InterfaceAlias,
			)
		}

		if !strings.EqualFold(profile.InterfaceAlias, networkInterface.InterfaceAlias) {
			return nil, fmt.Errorf(
				"network profile alias %q does not match connected interface %q",
				profile.InterfaceAlias,
				networkInterface.InterfaceAlias,
			)
		}

		switch profile.NetworkCategory {
		case "public":
			external = append(external, WindowsExternalInterface{
				InterfaceIndex:  index,
				InterfaceAlias:  networkInterface.InterfaceAlias,
				NetworkCategory: profile.NetworkCategory,
			})
		case "private", "domainauthenticated":
			if _, hasDefaultRoute := defaultRoutes[index]; hasDefaultRoute {
				return nil, fmt.Errorf(
					"internal interface %q unexpectedly has a default route",
					networkInterface.InterfaceAlias,
				)
			}
		default:
			return nil, fmt.Errorf(
				"connected interface %q has unsupported network category %q",
				networkInterface.InterfaceAlias,
				profile.NetworkCategory,
			)
		}
	}

	if len(external) == 0 {
		return nil, errors.New(
			"no connected Public network interface was found; refusing to apply Windows Secure Mode",
		)
	}

	sort.Slice(external, func(i, j int) bool {
		return external[i].InterfaceIndex < external[j].InterfaceIndex
	})

	return external, nil
}
