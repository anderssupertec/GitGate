package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

var ErrUnsupportedNFTablesPolicySnapshot = errors.New(
	"nftables policy collection is supported only on Linux",
)

func CollectNFTablesPolicySnapshot(ctx context.Context) (PolicySnapshot, error) {
	if runtime.GOOS != "linux" {
		return PolicySnapshot{}, ErrUnsupportedNFTablesPolicySnapshot
	}
	return collectNFTablesPolicySnapshot(ctx, SystemLinuxCommandRunner{})
}

func collectNFTablesPolicySnapshot(
	ctx context.Context,
	runner LinuxCommandRunner,
) (PolicySnapshot, error) {
	if ctx == nil {
		return PolicySnapshot{}, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return PolicySnapshot{}, err
	}
	if runner == nil {
		return PolicySnapshot{}, errors.New("Linux command runner is required")
	}
	if _, err := runner.LookPath("nft"); err != nil {
		return PolicySnapshot{}, fmt.Errorf(
			"required firewall command nft is unavailable: %w", err,
		)
	}

	output, err := runner.Run(ctx, "nft", "-j", "list", "ruleset")
	if err != nil {
		return PolicySnapshot{}, fmt.Errorf("collect nftables ruleset: %w", err)
	}
	return parseNFTablesPolicySnapshot(output, time.Now().UTC())
}

type nftablesPolicyChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Hook   string `json:"hook"`
	Type   string `json:"type"`
	Policy string `json:"policy"`
}

func (c nftablesPolicyChain) key() string {
	return c.Family + "/" + c.Table + "/" + c.Name
}

type nftablesPolicyRuleObject struct {
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Chain  string            `json:"chain"`
	Handle json.RawMessage   `json:"handle"`
	Expr   []json.RawMessage `json:"expr"`
}

func parseNFTablesPolicySnapshot(
	output string,
	capturedAt time.Time,
) (PolicySnapshot, error) {
	snapshot := PolicySnapshot{
		Backend:    string(LinuxFirewallNFTables),
		CapturedAt: capturedAt.UTC(),
		Complete:   false,
	}
	if capturedAt.IsZero() {
		return snapshot, errors.New("nftables snapshot capture time is required")
	}

	var document struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	decoder := json.NewDecoder(strings.NewReader(output))
	if err := decoder.Decode(&document); err != nil {
		return snapshot, fmt.Errorf("decode nftables JSON ruleset: %w", err)
	}
	if len(document.NFTables) == 0 {
		return snapshot, nil
	}

	chains := make(map[string]nftablesPolicyChain)
	profiles := make(map[string]*PolicyProfile)
	profileOrder := make([]string, 0)
	complete := true

	for _, item := range document.NFTables {
		raw, exists := item["chain"]
		if !exists {
			continue
		}

		var chain nftablesPolicyChain
		if err := json.Unmarshal(raw, &chain); err != nil {
			complete = false
			continue
		}

		chain.Family = strings.TrimSpace(chain.Family)
		chain.Table = strings.TrimSpace(chain.Table)
		chain.Name = strings.TrimSpace(chain.Name)
		chain.Hook = strings.TrimSpace(chain.Hook)
		chain.Type = strings.TrimSpace(chain.Type)
		chain.Policy = strings.TrimSpace(chain.Policy)

		if chain.Family == "" || chain.Table == "" || chain.Name == "" {
			complete = false
			continue
		}

		key := chain.key()
		if _, exists := chains[key]; exists {
			complete = false
			continue
		}
		chains[key] = chain

		if chain.Hook == "" {
			continue
		}

		switch chain.Hook {
		case "output", "forward":
			continue
		case "input":
		default:
			complete = false
			continue
		}

		if chain.Family != "ip" &&
			chain.Family != "ip6" &&
			chain.Family != "inet" {
			complete = false
			continue
		}
		if chain.Type != "filter" {
			complete = false
			continue
		}

		var defaultAction PolicyAction
		switch chain.Policy {
		case "accept":
			defaultAction = PolicyActionAllow
		case "drop":
			defaultAction = PolicyActionBlock
		default:
			complete = false
			continue
		}

		profiles[key] = &PolicyProfile{
			Name:                    key,
			Enabled:                 true,
			InboundDefault:          defaultAction,
			DefaultOrigin:           PolicyOriginLocal,
			CanChangeInboundDefault: true,
		}
		profileOrder = append(profileOrder, key)
	}

	for _, item := range document.NFTables {
		raw, exists := item["rule"]
		if !exists {
			continue
		}

		var ruleObject nftablesPolicyRuleObject
		if err := json.Unmarshal(raw, &ruleObject); err != nil {
			complete = false
			continue
		}

		key := strings.TrimSpace(ruleObject.Family) +
			"/" + strings.TrimSpace(ruleObject.Table) +
			"/" + strings.TrimSpace(ruleObject.Chain)
		profile, isInputProfile := profiles[key]
		if !isInputProfile {
			continue
		}

		handle, err := parseNFTablesJSONHandle(ruleObject.Handle)
		if err != nil {
			complete = false
			continue
		}

		parsedRule, err := parseNFTablesPolicyRule(ruleObject.Expr, handle)
		if err != nil {
			complete = false
			continue
		}
		profile.Rules = append(profile.Rules, parsedRule)
	}

	for _, key := range profileOrder {
		snapshot.Profiles = append(snapshot.Profiles, *profiles[key])
	}
	snapshot.Complete = complete && len(snapshot.Profiles) > 0
	return snapshot, nil
}

func parseNFTablesJSONHandle(raw json.RawMessage) (uint64, error) {
	if len(raw) == 0 {
		return 0, errors.New("nftables rule has no handle")
	}

	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var number json.Number
	if err := decoder.Decode(&number); err != nil {
		return 0, fmt.Errorf("decode nftables rule handle: %w", err)
	}

	handle, err := strconv.ParseUint(number.String(), 10, 64)
	if err != nil || handle == 0 {
		return 0, fmt.Errorf("invalid nftables rule handle %q", number.String())
	}
	return handle, nil
}

func parseNFTablesPolicyRule(
	expressions []json.RawMessage,
	handle uint64,
) (PolicyRule, error) {
	if handle == 0 {
		return PolicyRule{}, errors.New("nftables rule handle must be positive")
	}

	rule := PolicyRule{
		ID:         "handle:" + strconv.FormatUint(handle, 10),
		Name:       "nftables rule " + strconv.FormatUint(handle, 10),
		Direction:  PolicyDirectionInbound,
		Enabled:    true,
		Origin:     PolicyOriginLocal,
		CanDisable: true,
	}

	var protocolSet, portsSet, verdictSet bool

	for _, rawExpression := range expressions {
		var expression map[string]json.RawMessage
		if err := json.Unmarshal(rawExpression, &expression); err != nil {
			return PolicyRule{}, fmt.Errorf("decode nftables expression: %w", err)
		}
		if len(expression) != 1 {
			return PolicyRule{}, errors.New("unsupported nftables expression structure")
		}

		for name, rawValue := range expression {
			switch name {
			case "counter", "comment":
				continue
			case "match":
				var match struct {
					Op    string          `json:"op"`
					Left  json.RawMessage `json:"left"`
					Right json.RawMessage `json:"right"`
				}
				if err := json.Unmarshal(rawValue, &match); err != nil {
					return PolicyRule{}, fmt.Errorf("decode nftables match: %w", err)
				}
				if match.Op != "==" {
					return PolicyRule{}, fmt.Errorf(
						"unsupported nftables match operator %q", match.Op,
					)
				}
				if err := applyNFTablesPolicyMatch(
					&rule, match.Left, match.Right, &protocolSet, &portsSet,
				); err != nil {
					return PolicyRule{}, err
				}
			case "accept":
				if verdictSet {
					return PolicyRule{}, errors.New("multiple nftables verdicts")
				}
				rule.Action = PolicyActionAllow
				verdictSet = true
			case "drop", "reject":
				if verdictSet {
					return PolicyRule{}, errors.New("multiple nftables verdicts")
				}
				rule.Action = PolicyActionBlock
				verdictSet = true
			default:
				return PolicyRule{}, fmt.Errorf(
					"unsupported nftables expression %q", name,
				)
			}
		}
	}

	if !verdictSet {
		return PolicyRule{}, errors.New("nftables rule has no supported terminal verdict")
	}
	if !protocolSet {
		rule.AnyProtocol = true
	}
	if !portsSet {
		rule.AnyLocalPort = true
	}
	return rule, nil
}

func applyNFTablesPolicyMatch(
	rule *PolicyRule,
	rawLeft, rawRight json.RawMessage,
	protocolSet, portsSet *bool,
) error {
	var left map[string]json.RawMessage
	if err := json.Unmarshal(rawLeft, &left); err != nil {
		return fmt.Errorf("decode nftables match left operand: %w", err)
	}
	if len(left) != 1 {
		return errors.New("unsupported nftables match left operand")
	}

	for operand, rawOperand := range left {
		switch operand {
		case "meta":
			var meta struct {
				Key string `json:"key"`
			}
			if err := json.Unmarshal(rawOperand, &meta); err != nil {
				return fmt.Errorf("decode nftables meta operand: %w", err)
			}
			if meta.Key != "l4proto" {
				return fmt.Errorf("unsupported nftables meta match %q", meta.Key)
			}
			value, err := decodeNFTablesJSONValue(rawRight)
			if err != nil {
				return err
			}
			protocol, ok := value.(string)
			if !ok {
				return errors.New("nftables layer-4 protocol match is not a string")
			}
			return setNFTablesPolicyProtocol(rule, protocol, protocolSet)

		case "payload":
			var payload struct {
				Protocol string `json:"protocol"`
				Field    string `json:"field"`
			}
			if err := json.Unmarshal(rawOperand, &payload); err != nil {
				return fmt.Errorf("decode nftables payload operand: %w", err)
			}
			if payload.Field != "dport" ||
				(payload.Protocol != "tcp" && payload.Protocol != "udp") {
				return fmt.Errorf(
					"unsupported nftables payload match %q/%q",
					payload.Protocol, payload.Field,
				)
			}
			if err := setNFTablesPolicyProtocol(
				rule, payload.Protocol, protocolSet,
			); err != nil {
				return err
			}
			if *portsSet {
				return errors.New(
					"multiple nftables destination-port matches are unsupported",
				)
			}
			ports, err := decodeNFTablesPorts(rawRight)
			if err != nil {
				return err
			}
			rule.LocalPorts = ports
			rule.AnyLocalPort = false
			*portsSet = true
			return nil
		default:
			return fmt.Errorf("unsupported nftables match operand %q", operand)
		}
	}
	return errors.New("unsupported nftables match")
}

func setNFTablesPolicyProtocol(
	rule *PolicyRule,
	value string,
	protocolSet *bool,
) error {
	var protocol domain.Protocol
	switch value {
	case "tcp":
		protocol = domain.ProtocolTCP
	case "udp":
		protocol = domain.ProtocolUDP
	default:
		return fmt.Errorf("unsupported nftables layer-4 protocol %q", value)
	}

	if *protocolSet && rule.Protocol != protocol {
		return errors.New("nftables rule contains conflicting protocol matches")
	}
	rule.Protocol = protocol
	rule.AnyProtocol = false
	*protocolSet = true
	return nil
}

func decodeNFTablesPorts(raw json.RawMessage) ([]uint16, error) {
	value, err := decodeNFTablesJSONValue(raw)
	if err != nil {
		return nil, err
	}

	var values []any
	switch typed := value.(type) {
	case json.Number:
		values = []any{typed}
	case []any:
		values = typed
	default:
		return nil, errors.New("unsupported nftables destination-port value")
	}
	if len(values) == 0 {
		return nil, errors.New("nftables destination-port list is empty")
	}

	ports := make([]uint16, 0, len(values))
	seen := make(map[uint16]struct{}, len(values))
	for _, item := range values {
		number, ok := item.(json.Number)
		if !ok {
			return nil, errors.New("nftables destination-port entry is not an integer")
		}
		value, err := strconv.ParseUint(number.String(), 10, 16)
		if err != nil || value == 0 {
			return nil, fmt.Errorf(
				"invalid nftables destination port %q", number.String(),
			)
		}
		port := uint16(value)
		if _, exists := seen[port]; exists {
			return nil, fmt.Errorf("duplicate nftables destination port %d", port)
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	return ports, nil
}

func decodeNFTablesJSONValue(raw json.RawMessage) (any, error) {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode nftables JSON value: %w", err)
	}
	return value, nil
}
