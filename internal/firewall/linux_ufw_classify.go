package firewall

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type UFWResourceMatch string

const (
	UFWResourceNoMatch      UFWResourceMatch = "no_match"
	UFWResourceExactAllow   UFWResourceMatch = "exact_allow"
	UFWResourceBroaderAllow UFWResourceMatch = "broader_allow"
	UFWResourceRestrictive  UFWResourceMatch = "restrictive_match"
	UFWResourceAmbiguous    UFWResourceMatch = "ambiguous_match"
)

// ClassifyResource determines whether a UFW rule can affect a GitGate resource.
//
// This method analyzes rule fields only. It does not determine effective
// packet-filter behavior, rule ordering, or ownership.
func (r UFWRule) ClassifyResource(
	resource domain.Resource,
) UFWResourceMatch {
	if !validUFWResource(resource) {
		return UFWResourceAmbiguous
	}

	if r.Route || r.Direction != "in" {
		return UFWResourceNoMatch
	}

	if !ufwProtocolMatches(r.Protocol, resource.Protocol) {
		return UFWResourceNoMatch
	}

	if !ufwSourceMatches(r.From, resource.SourceIP) {
		return UFWResourceNoMatch
	}

	if !ufwPortMatches(r.ToPort, resource.DestinationPort) {
		return UFWResourceNoMatch
	}

	// A rule tied to an interface cannot be classified precisely without
	// knowing the interface through which the resource is reached.
	if r.Interface != "" {
		return UFWResourceAmbiguous
	}

	// The destination address of the GitGate server is not part of Resource.
	// A rule targeting a specific address therefore requires further analysis.
	if r.To != "" && r.To != "any" {
		return UFWResourceAmbiguous
	}

	switch r.Action {
	case "deny", "reject", "limit":
		return UFWResourceRestrictive

	case "allow":
		if r.isExactResourceAllow(resource) {
			return UFWResourceExactAllow
		}

		return UFWResourceBroaderAllow

	default:
		return UFWResourceAmbiguous
	}
}

func validUFWResource(resource domain.Resource) bool {
	if !resource.SourceIP.IsValid() ||
		resource.SourceIP.Zone() != "" ||
		resource.SourceIP.IsUnspecified() ||
		resource.SourceIP.IsMulticast() ||
		resource.DestinationPort == 0 {
		return false
	}

	switch resource.Protocol {
	case domain.ProtocolTCP, domain.ProtocolUDP:
		return true
	default:
		return false
	}
}

func ufwProtocolMatches(
	ruleProtocol string,
	resourceProtocol domain.Protocol,
) bool {
	if ruleProtocol == "" {
		return true
	}

	return strings.EqualFold(ruleProtocol, string(resourceProtocol))
}

func ufwSourceMatches(
	ruleSource string,
	resourceSource netip.Addr,
) bool {
	if ruleSource == "" || ruleSource == "any" {
		return true
	}

	source := resourceSource.Unmap()

	if address, err := netip.ParseAddr(ruleSource); err == nil {
		return address.Unmap() == source
	}

	prefix, err := netip.ParsePrefix(ruleSource)
	if err != nil {
		return false
	}

	prefix = prefix.Masked()

	if prefix.Addr().Is4In6() {
		prefix = netip.PrefixFrom(
			prefix.Addr().Unmap(),
			prefix.Bits()-96,
		)
	}

	return prefix.Contains(source)
}

func ufwPortMatches(
	rulePort string,
	resourcePort uint16,
) bool {
	if rulePort == "" {
		return true
	}

	parts := strings.Split(rulePort, ":")
	if len(parts) == 0 || len(parts) > 2 {
		return false
	}

	first, err := strconv.ParseUint(parts[0], 10, 16)
	if err != nil || first == 0 {
		return false
	}

	last := first

	if len(parts) == 2 {
		last, err = strconv.ParseUint(parts[1], 10, 16)
		if err != nil || last == 0 || first > last {
			return false
		}
	}

	port := uint64(resourcePort)
	return port >= first && port <= last
}

func (r UFWRule) isExactResourceAllow(
	resource domain.Resource,
) bool {
	if r.Action != "allow" ||
		r.Route ||
		r.Direction != "in" ||
		r.Interface != "" ||
		r.Protocol != string(resource.Protocol) ||
		r.FromPort != "" ||
		r.To != "any" {
		return false
	}

	source := resource.SourceIP.Unmap()

	if r.From != source.String() {
		return false
	}

	return r.ToPort == strconv.Itoa(int(resource.DestinationPort))
}
