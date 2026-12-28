package firewall

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type PolicyAction string

const (
	PolicyActionAllow PolicyAction = "allow"
	PolicyActionBlock PolicyAction = "block"
)

type PolicyDirection string

const (
	PolicyDirectionInbound  PolicyDirection = "inbound"
	PolicyDirectionOutbound PolicyDirection = "outbound"
)

type PolicyOrigin string

const (
	PolicyOriginLocal    PolicyOrigin = "local"
	PolicyOriginExternal PolicyOrigin = "external"
)

var (
	ErrIncompletePolicySnapshot = errors.New(
		"firewall policy snapshot is incomplete",
	)
	ErrUnmanageablePolicy = errors.New(
		"firewall policy cannot be safely managed",
	)
)

type PermanentPort struct {
	Protocol domain.Protocol
	Port     uint16
}

// PolicyRuleRef identifies a rule within a specific firewall profile or chain.
type PolicyRuleRef struct {
	ProfileName string
	RuleID      string
}

type PolicyRule struct {
	ID           string
	Name         string
	Direction    PolicyDirection
	Action       PolicyAction
	Enabled      bool
	Origin       PolicyOrigin
	CanDisable   bool
	Protocol     domain.Protocol
	AnyProtocol  bool
	LocalPorts   []uint16
	AnyLocalPort bool
}

type PolicyProfile struct {
	Name                    string
	Enabled                 bool
	InboundDefault          PolicyAction
	DefaultOrigin           PolicyOrigin
	CanChangeInboundDefault bool
	Rules                   []PolicyRule
}

type PolicySnapshot struct {
	Backend                string
	CapturedAt             time.Time
	Complete               bool
	ExternalPolicyDetected bool
	Profiles               []PolicyProfile
}

type SecurePolicyPlan struct {
	Backend                   string
	SnapshotCapturedAt        time.Time
	DisableRules              []PolicyRuleRef
	SetInboundDefaultBlockFor []string
	PermanentPorts            []PermanentPort
}

func (s PolicySnapshot) Validate() error {
	if strings.TrimSpace(s.Backend) == "" {
		return fmt.Errorf("%w: backend is missing", ErrIncompletePolicySnapshot)
	}

	if s.CapturedAt.IsZero() {
		return fmt.Errorf("%w: capture time is missing", ErrIncompletePolicySnapshot)
	}

	if !s.Complete {
		return ErrIncompletePolicySnapshot
	}

	if len(s.Profiles) == 0 {
		return fmt.Errorf("%w: no firewall profiles were discovered", ErrIncompletePolicySnapshot)
	}

	profileNames := make(map[string]struct{}, len(s.Profiles))

	for _, profile := range s.Profiles {
		name := strings.TrimSpace(profile.Name)
		if name == "" {
			return fmt.Errorf("%w: profile name is missing", ErrIncompletePolicySnapshot)
		}

		if _, exists := profileNames[name]; exists {
			return fmt.Errorf(
				"%w: duplicate profile %q",
				ErrIncompletePolicySnapshot,
				name,
			)
		}
		profileNames[name] = struct{}{}

		if !profile.Enabled {
			continue
		}

		if !validPolicyAction(profile.InboundDefault) {
			return fmt.Errorf(
				"%w: profile %q has an unknown inbound default action %q",
				ErrIncompletePolicySnapshot,
				name,
				profile.InboundDefault,
			)
		}

		if !validPolicyOrigin(profile.DefaultOrigin) {
			return fmt.Errorf(
				"%w: profile %q has an unknown default policy origin %q",
				ErrIncompletePolicySnapshot,
				name,
				profile.DefaultOrigin,
			)
		}

		ruleIDs := make(map[string]struct{}, len(profile.Rules))

		for _, rule := range profile.Rules {
			if strings.TrimSpace(rule.ID) == "" {
				return fmt.Errorf(
					"%w: profile %q contains a rule without an ID",
					ErrIncompletePolicySnapshot,
					name,
				)
			}

			if _, exists := ruleIDs[rule.ID]; exists {
				return fmt.Errorf(
					"%w: profile %q contains duplicate rule ID %q",
					ErrIncompletePolicySnapshot,
					name,
					rule.ID,
				)
			}
			ruleIDs[rule.ID] = struct{}{}

			if rule.Direction != PolicyDirectionInbound &&
				rule.Direction != PolicyDirectionOutbound {
				return fmt.Errorf(
					"%w: rule %q has unknown direction %q",
					ErrIncompletePolicySnapshot,
					rule.ID,
					rule.Direction,
				)
			}

			if !validPolicyAction(rule.Action) {
				return fmt.Errorf(
					"%w: rule %q has unknown action %q",
					ErrIncompletePolicySnapshot,
					rule.ID,
					rule.Action,
				)
			}

			if !validPolicyOrigin(rule.Origin) {
				return fmt.Errorf(
					"%w: rule %q has unknown origin %q",
					ErrIncompletePolicySnapshot,
					rule.ID,
					rule.Origin,
				)
			}

			if err := validatePolicyRulePorts(rule); err != nil {
				return fmt.Errorf(
					"%w: rule %q: %v",
					ErrIncompletePolicySnapshot,
					rule.ID,
					err,
				)
			}
		}
	}

	return nil
}

func PlanSecurePolicy(
	snapshot PolicySnapshot,
	permanentPorts []PermanentPort,
) (SecurePolicyPlan, error) {
	if err := snapshot.Validate(); err != nil {
		return SecurePolicyPlan{}, err
	}

	allowedPorts, normalizedPorts, err := normalizePermanentPorts(permanentPorts)
	if err != nil {
		return SecurePolicyPlan{}, err
	}

	plan := SecurePolicyPlan{
		Backend:            snapshot.Backend,
		SnapshotCapturedAt: snapshot.CapturedAt,
		PermanentPorts:     normalizedPorts,
	}

	for _, profile := range snapshot.Profiles {
		if !profile.Enabled {
			continue
		}

		if profile.InboundDefault != PolicyActionBlock {
			if profile.DefaultOrigin == PolicyOriginExternal ||
				!profile.CanChangeInboundDefault {
				return SecurePolicyPlan{}, fmt.Errorf(
					"%w: inbound default for profile %q cannot be changed to block",
					ErrUnmanageablePolicy,
					profile.Name,
				)
			}

			plan.SetInboundDefaultBlockFor = append(
				plan.SetInboundDefaultBlockFor,
				profile.Name,
			)
		}

		for _, rule := range profile.Rules {
			if !rule.Enabled ||
				rule.Direction != PolicyDirectionInbound ||
				rule.Action != PolicyActionAllow {
				continue
			}

			if ruleIsCoveredByPermanentPorts(rule, allowedPorts) {
				continue
			}

			if rule.Origin == PolicyOriginExternal || !rule.CanDisable {
				return SecurePolicyPlan{}, fmt.Errorf(
					"%w: inbound allow rule %q in profile %q cannot be safely disabled",
					ErrUnmanageablePolicy,
					rule.ID,
					profile.Name,
				)
			}

			plan.DisableRules = append(
				plan.DisableRules,
				PolicyRuleRef{
					ProfileName: profile.Name,
					RuleID:      rule.ID,
				},
			)
		}
	}

	sort.Slice(plan.DisableRules, func(i, j int) bool {
		if plan.DisableRules[i].ProfileName != plan.DisableRules[j].ProfileName {
			return plan.DisableRules[i].ProfileName < plan.DisableRules[j].ProfileName
		}
		return plan.DisableRules[i].RuleID < plan.DisableRules[j].RuleID
	})

	sort.Strings(plan.SetInboundDefaultBlockFor)

	return plan, nil
}

func normalizePermanentPorts(
	ports []PermanentPort,
) (map[PermanentPort]struct{}, []PermanentPort, error) {
	allowed := make(map[PermanentPort]struct{}, len(ports))

	for _, entry := range ports {
		switch entry.Protocol {
		case domain.ProtocolTCP, domain.ProtocolUDP:
		default:
			return nil, nil, fmt.Errorf(
				"unsupported permanent port protocol %q",
				entry.Protocol,
			)
		}

		if entry.Port == 0 {
			return nil, nil, errors.New(
				"permanent port must be between 1 and 65535",
			)
		}

		if _, exists := allowed[entry]; exists {
			return nil, nil, fmt.Errorf(
				"duplicate permanent port %s/%d",
				entry.Protocol,
				entry.Port,
			)
		}

		allowed[entry] = struct{}{}
	}

	normalized := make([]PermanentPort, 0, len(allowed))
	for entry := range allowed {
		normalized = append(normalized, entry)
	}

	sort.Slice(normalized, func(i, j int) bool {
		if normalized[i].Protocol != normalized[j].Protocol {
			return normalized[i].Protocol < normalized[j].Protocol
		}
		return normalized[i].Port < normalized[j].Port
	})

	return allowed, normalized, nil
}

func ruleIsCoveredByPermanentPorts(
	rule PolicyRule,
	allowed map[PermanentPort]struct{},
) bool {
	if len(allowed) == 0 ||
		rule.AnyProtocol ||
		rule.AnyLocalPort ||
		rule.Protocol != domain.ProtocolTCP &&
			rule.Protocol != domain.ProtocolUDP ||
		len(rule.LocalPorts) == 0 {
		return false
	}

	for _, port := range rule.LocalPorts {
		if port == 0 {
			return false
		}

		if _, exists := allowed[PermanentPort{
			Protocol: rule.Protocol,
			Port:     port,
		}]; !exists {
			return false
		}
	}

	return true
}

func validatePolicyRulePorts(rule PolicyRule) error {
	if rule.AnyLocalPort && len(rule.LocalPorts) > 0 {
		return errors.New(
			"rule cannot specify both any local port and explicit ports",
		)
	}

	if rule.AnyProtocol && rule.Protocol != "" {
		return errors.New(
			"rule cannot specify both any protocol and an explicit protocol",
		)
	}

	if !rule.AnyProtocol &&
		rule.Protocol != "" &&
		rule.Protocol != domain.ProtocolTCP &&
		rule.Protocol != domain.ProtocolUDP {
		return fmt.Errorf(
			"unsupported protocol %q",
			rule.Protocol,
		)
	}

	seen := make(map[uint16]struct{}, len(rule.LocalPorts))

	for _, port := range rule.LocalPorts {
		if port == 0 {
			return errors.New("local port must be between 1 and 65535")
		}

		if _, exists := seen[port]; exists {
			return fmt.Errorf("duplicate local port %d", port)
		}

		seen[port] = struct{}{}
	}

	return nil
}

func validPolicyAction(action PolicyAction) bool {
	return action == PolicyActionAllow ||
		action == PolicyActionBlock
}

func validPolicyOrigin(origin PolicyOrigin) bool {
	return origin == PolicyOriginLocal ||
		origin == PolicyOriginExternal
}
