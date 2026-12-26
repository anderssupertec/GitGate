package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type UFWRule struct {
	Raw       string
	Action    string
	Direction string
	Interface string
	Protocol  string
	From      string
	FromPort  string
	To        string
	ToPort    string
	Comment   string
	Route     bool
}

type UFWInventory struct {
	Rules []UFWRule
}

type ufwInventoryRunner interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

type systemUFWInventoryRunner struct{}

func (systemUFWInventoryRunner) Run(
	ctx context.Context,
	args ...string,
) ([]byte, error) {
	return exec.CommandContext(ctx, "ufw", args...).CombinedOutput()
}

type UFWFirewall struct {
	runner ufwInventoryRunner
}

func NewUFWFirewall() (*UFWFirewall, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}

	return &UFWFirewall{
		runner: systemUFWInventoryRunner{},
	}, nil
}

// Inspect reads UFW rules without changing firewall configuration.
func (f *UFWFirewall) Inspect(ctx context.Context) (UFWInventory, error) {
	if f == nil || f.runner == nil {
		return UFWInventory{}, errors.New(
			"UFW firewall backend is not initialized",
		)
	}

	if ctx == nil {
		return UFWInventory{}, errors.New("context is required")
	}

	output, err := f.runner.Run(ctx, "show", "added")
	if err != nil {
		details := strings.TrimSpace(string(output))
		if details == "" {
			return UFWInventory{}, fmt.Errorf(
				"inspect UFW rules: %w",
				err,
			)
		}

		return UFWInventory{}, fmt.Errorf(
			"inspect UFW rules: %w: %s",
			err,
			details,
		)
	}

	return ParseUFWInventory(string(output))
}

// ParseUFWInventory parses the output of "ufw show added".
func ParseUFWInventory(output string) (UFWInventory, error) {
	inventory := UFWInventory{}

	for lineNumber, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		tokens, err := splitUFWCommand(line)
		if err != nil {
			return UFWInventory{}, fmt.Errorf(
				"parse UFW line %d: %w",
				lineNumber+1,
				err,
			)
		}

		if len(tokens) == 0 {
			continue
		}

		rule, err := parseUFWRule(line, tokens)
		if err != nil {
			return UFWInventory{}, fmt.Errorf(
				"parse UFW line %d: %w",
				lineNumber+1,
				err,
			)
		}

		inventory.Rules = append(inventory.Rules, rule)
	}

	return inventory, nil
}

func splitUFWCommand(line string) ([]string, error) {
	var tokens []string
	var current strings.Builder

	var quote rune
	escaped := false
	tokenStarted := false

	for _, char := range line {
		if escaped {
			current.WriteRune(char)
			escaped = false
			tokenStarted = true
			continue
		}

		if char == '\\' && quote != '\'' {
			escaped = true
			tokenStarted = true
			continue
		}

		if quote != 0 {
			if char == quote {
				quote = 0
			} else {
				current.WriteRune(char)
			}
			tokenStarted = true
			continue
		}

		switch char {
		case '\'', '"':
			quote = char
			tokenStarted = true

		case ' ', '\t', '\r':
			if tokenStarted {
				tokens = append(tokens, current.String())
				current.Reset()
				tokenStarted = false
			}

		default:
			current.WriteRune(char)
			tokenStarted = true
		}
	}

	if escaped {
		return nil, errors.New("unfinished escape sequence")
	}

	if quote != 0 {
		return nil, errors.New("unterminated quoted string")
	}

	if tokenStarted {
		tokens = append(tokens, current.String())
	}

	return tokens, nil
}

func parseUFWRule(raw string, tokens []string) (UFWRule, error) {
	if len(tokens) < 2 || tokens[0] != "ufw" {
		return UFWRule{}, errors.New(
			"expected a command beginning with 'ufw'",
		)
	}

	rule := UFWRule{
		Raw:       raw,
		Direction: "in",
		From:      "any",
		To:        "any",
	}

	index := 1

	if tokens[index] == "route" {
		rule.Route = true
		index++

		if index >= len(tokens) {
			return UFWRule{}, errors.New("missing route action")
		}
	}

	switch tokens[index] {
	case "allow", "deny", "reject", "limit":
		rule.Action = tokens[index]
	default:
		return UFWRule{}, fmt.Errorf(
			"unsupported UFW action %q",
			tokens[index],
		)
	}

	index++

	if index < len(tokens) &&
		(tokens[index] == "in" || tokens[index] == "out") {
		rule.Direction = tokens[index]
		index++
	}

	for index < len(tokens) {
		token := tokens[index]

		switch token {
		case "comment":
			if index+1 >= len(tokens) {
				return UFWRule{}, errors.New(
					"missing UFW rule comment",
				)
			}

			rule.Comment = strings.Join(tokens[index+1:], " ")
			index = len(tokens)

		case "log", "log-all":
			index++

		case "on":
			if index+1 >= len(tokens) {
				return UFWRule{}, errors.New(
					"missing interface after 'on'",
				)
			}

			rule.Interface = tokens[index+1]
			index += 2

		case "proto":
			if index+1 >= len(tokens) {
				return UFWRule{}, errors.New(
					"missing protocol after 'proto'",
				)
			}

			protocol := strings.ToLower(tokens[index+1])
			if protocol != "tcp" && protocol != "udp" {
				return UFWRule{}, fmt.Errorf(
					"unsupported protocol %q",
					protocol,
				)
			}

			rule.Protocol = protocol
			index += 2

		case "from":
			if index+1 >= len(tokens) {
				return UFWRule{}, errors.New(
					"missing source address",
				)
			}

			rule.From = tokens[index+1]
			if err := validateUFWAddress(rule.From); err != nil {
				return UFWRule{}, fmt.Errorf(
					"invalid source address: %w",
					err,
				)
			}

			index += 2

			if index < len(tokens) && tokens[index] == "port" {
				if index+1 >= len(tokens) {
					return UFWRule{}, errors.New(
						"missing source port",
					)
				}

				rule.FromPort = tokens[index+1]
				if err := validateUFWPort(rule.FromPort); err != nil {
					return UFWRule{}, fmt.Errorf(
						"invalid source port: %w",
						err,
					)
				}

				index += 2
			}

		case "to":
			if index+1 >= len(tokens) {
				return UFWRule{}, errors.New(
					"missing destination address",
				)
			}

			rule.To = tokens[index+1]
			if err := validateUFWAddress(rule.To); err != nil {
				return UFWRule{}, fmt.Errorf(
					"invalid destination address: %w",
					err,
				)
			}

			index += 2

			if index < len(tokens) && tokens[index] == "port" {
				if index+1 >= len(tokens) {
					return UFWRule{}, errors.New(
						"missing destination port",
					)
				}

				rule.ToPort = tokens[index+1]
				if err := validateUFWPort(rule.ToPort); err != nil {
					return UFWRule{}, fmt.Errorf(
						"invalid destination port: %w",
						err,
					)
				}

				index += 2
			}

		default:
			if rule.ToPort != "" {
				return UFWRule{}, fmt.Errorf(
					"unexpected token %q",
					token,
				)
			}

			port, protocol, err := parseUFWSimplePort(token)
			if err != nil {
				return UFWRule{}, fmt.Errorf(
					"unsupported token %q: %w",
					token,
					err,
				)
			}

			rule.ToPort = port

			if protocol != "" {
				if rule.Protocol != "" &&
					rule.Protocol != protocol {
					return UFWRule{}, errors.New(
						"conflicting protocol definitions",
					)
				}

				rule.Protocol = protocol
			}

			index++
		}
	}

	return rule, nil
}

func validateUFWAddress(value string) error {
	if value == "any" {
		return nil
	}

	if _, err := netip.ParseAddr(value); err == nil {
		return nil
	}

	if _, err := netip.ParsePrefix(value); err == nil {
		return nil
	}

	return fmt.Errorf("unsupported address %q", value)
}

func validateUFWPort(value string) error {
	parts := strings.Split(value, ":")

	if len(parts) > 2 {
		return errors.New("invalid port or port range")
	}

	for _, part := range parts {
		port, err := strconv.ParseUint(part, 10, 16)
		if err != nil || port == 0 {
			return fmt.Errorf("invalid port %q", part)
		}
	}

	if len(parts) == 2 {
		first, _ := strconv.ParseUint(parts[0], 10, 16)
		second, _ := strconv.ParseUint(parts[1], 10, 16)

		if first > second {
			return errors.New("invalid port range")
		}
	}

	return nil
}

func parseUFWSimplePort(value string) (string, string, error) {
	parts := strings.Split(value, "/")
	if len(parts) > 2 {
		return "", "", errors.New("invalid port syntax")
	}

	if err := validateUFWPort(parts[0]); err != nil {
		return "", "", err
	}

	protocol := ""
	if len(parts) == 2 {
		protocol = strings.ToLower(parts[1])

		if protocol != "tcp" && protocol != "udp" {
			return "", "", fmt.Errorf(
				"unsupported protocol %q",
				protocol,
			)
		}
	}

	return parts[0], protocol, nil
}

// MatchesResource reports whether a parsed rule has exactly the same
// source address, protocol and destination port as a GitGate resource.
// It does not establish rule ownership or effective packet-filter behavior.
func (r UFWRule) MatchesResource(resource domain.Resource) bool {
	if r.Route ||
		r.Action != "allow" ||
		r.Direction != "in" ||
		r.FromPort != "" ||
		r.To != "any" {
		return false
	}

	if !resource.SourceIP.IsValid() ||
		resource.SourceIP.Zone() != "" ||
		resource.DestinationPort == 0 {
		return false
	}

	source := resource.SourceIP.Unmap().String()

	if r.From != source {
		return false
	}

	if r.ToPort != strconv.Itoa(int(resource.DestinationPort)) {
		return false
	}

	if r.Protocol != "" &&
		r.Protocol != string(resource.Protocol) {
		return false
	}

	return true
}
