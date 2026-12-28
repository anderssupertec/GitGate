package firewall

import (
	"fmt"
	"sort"
)

const windowsFirewallMaxPort uint32 = 65535

// windowsSecurePortRanges returns the complement of allowed ports
// as Windows Firewall port ranges.
func windowsSecurePortRanges(allowedPorts []uint16) []string {
	if len(allowedPorts) == 0 {
		return []string{"1-65535"}
	}

	ports := make([]uint16, 0, len(allowedPorts))
	seen := make(map[uint16]struct{}, len(allowedPorts))

	for _, port := range allowedPorts {
		if port == 0 {
			continue
		}
		if _, exists := seen[port]; exists {
			continue
		}

		seen[port] = struct{}{}
		ports = append(ports, port)
	}

	sort.Slice(ports, func(i, j int) bool {
		return ports[i] < ports[j]
	})

	ranges := make([]string, 0, len(ports)+1)
	next := uint32(1)

	for _, port := range ports {
		current := uint32(port)

		if current > next {
			ranges = append(
				ranges,
				formatWindowsFirewallPortRange(next, current-1),
			)
		}

		next = current + 1
	}

	if next <= windowsFirewallMaxPort {
		ranges = append(
			ranges,
			formatWindowsFirewallPortRange(next, windowsFirewallMaxPort),
		)
	}

	if len(ranges) == 0 {
		return nil
	}

	return ranges
}

func formatWindowsFirewallPortRange(start, end uint32) string {
	if start == end {
		return fmt.Sprintf("%d", start)
	}

	return fmt.Sprintf("%d-%d", start, end)
}
