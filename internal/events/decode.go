package events

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
	"gopkg.in/yaml.v3"
)

type targetSelectorYAML struct {
	Servers []string `yaml:"servers"`
	Tags    []string `yaml:"tags"`
}

type accessFieldsYAML struct {
	SourceIP string   `yaml:"source_ip"`
	Protocol string   `yaml:"protocol"`
	Ports    []uint16 `yaml:"ports"`
	Duration string   `yaml:"duration"`
}

// accessEventYAML represents an individual event.
type accessEventYAML struct {
	ID      string             `yaml:"id"`
	Targets targetSelectorYAML `yaml:"targets"`

	SourceIP string   `yaml:"source_ip"`
	Protocol string   `yaml:"protocol"`
	Ports    []uint16 `yaml:"ports"`
	Duration string   `yaml:"duration"`
}

// accessEventEntryYAML represents an event in a user's access file.
type accessEventEntryYAML struct {
	ID      string             `yaml:"id"`
	Targets targetSelectorYAML `yaml:"targets"`
	Access  accessFieldsYAML   `yaml:"access"`
}

// accessEventFileYAML represents the complete user access file.
type accessEventFileYAML struct {
	Events []accessEventEntryYAML `yaml:"events"`
}

// parseEventDuration parses a duration expressed in minutes, hours, or days.
func parseEventDuration(value string) (time.Duration, error) {
	if len(value) < 2 {
		return 0, fmt.Errorf("invalid duration %q", value)
	}

	unit := value[len(value)-1]
	number := value[:len(value)-1]

	n, err := strconv.ParseInt(number, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid duration %q", value)
	}

	var multiplier time.Duration

	switch unit {
	case 'm':
		multiplier = time.Minute
	case 'h':
		multiplier = time.Hour
	case 'd':
		multiplier = 24 * time.Hour
	default:
		return 0, fmt.Errorf(
			"unsupported duration unit in %q: use m, h, or d",
			value,
		)
	}

	if n > int64((1<<63-1)/multiplier) {
		return 0, fmt.Errorf("duration %q is too large", value)
	}

	return time.Duration(n) * multiplier, nil
}

// decodeAccessEventFields converts YAML event fields into a domain event.
func decodeAccessEventFields(
	id string,
	targets targetSelectorYAML,
	access accessFieldsYAML,
) (domain.AccessEvent, error) {
	sourceIP, err := netip.ParseAddr(access.SourceIP)
	if err != nil {
		return domain.AccessEvent{}, fmt.Errorf("decode source IP: %w", err)
	}

	duration, err := parseEventDuration(strings.TrimSpace(access.Duration))
	if err != nil {
		return domain.AccessEvent{}, err
	}

	return domain.AccessEvent{
		ID: id,
		Targets: domain.TargetSelector{
			Servers: targets.Servers,
			Tags:    targets.Tags,
		},
		SourceIP: sourceIP,
		Protocol: domain.Protocol(access.Protocol),
		Ports:    access.Ports,
		Duration: duration,
	}, nil
}

// DecodeAccessEvent decodes an individual YAML access event.
// This form is useful for decoding and testing a single event.
func DecodeAccessEvent(data []byte) (domain.AccessEvent, error) {
	var decoded accessEventYAML

	if err := yaml.Unmarshal(data, &decoded); err != nil {
		return domain.AccessEvent{}, fmt.Errorf("decode access event: %w", err)
	}

	access := accessFieldsYAML{
		SourceIP: decoded.SourceIP,
		Protocol: decoded.Protocol,
		Ports:    decoded.Ports,
		Duration: decoded.Duration,
	}

	return decodeAccessEventFields(decoded.ID, decoded.Targets, access)
}

// DecodeAccessEvents decodes all events from a user's YAML access file.
func DecodeAccessEvents(data []byte) ([]domain.AccessEvent, error) {
	var decoded accessEventFileYAML

	if err := yaml.Unmarshal(data, &decoded); err != nil {
		return nil, fmt.Errorf("decode access events: %w", err)
	}

	if decoded.Events == nil {
		return nil, fmt.Errorf("decode access events: events list is required")
	}

	events := make([]domain.AccessEvent, 0, len(decoded.Events))

	for i, entry := range decoded.Events {
		event, err := decodeAccessEventFields(
			entry.ID,
			entry.Targets,
			entry.Access,
		)
		if err != nil {
			return nil, fmt.Errorf("decode event %d: %w", i+1, err)
		}

		events = append(events, event)
	}

	return events, nil
}
