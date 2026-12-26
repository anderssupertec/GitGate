package events

import (
	"crypto/sha256"
	"encoding/json"
	"sort"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// fingerprintData defines the canonical representation of an access event.
type fingerprintData struct {
	ID       string   `json:"id"`
	Servers  []string `json:"servers"`
	Tags     []string `json:"tags"`
	SourceIP string   `json:"source_ip"`
	Protocol string   `json:"protocol"`
	Ports    []uint16 `json:"ports"`
	Duration int64    `json:"duration"`
}

// CalculateFingerprint returns a SHA-256 fingerprint of an access event.
func CalculateFingerprint(event domain.AccessEvent) ([32]byte, error) {
	servers := append([]string(nil), event.Targets.Servers...)
	tags := append([]string(nil), event.Targets.Tags...)
	ports := append([]uint16(nil), event.Ports...)

	sort.Strings(servers)
	sort.Strings(tags)
	sort.Slice(ports, func(i, j int) bool {
		return ports[i] < ports[j]
	})

	data := fingerprintData{
		ID:       event.ID,
		Servers:  servers,
		Tags:     tags,
		SourceIP: event.SourceIP.String(),
		Protocol: string(event.Protocol),
		Ports:    ports,
		Duration: int64(event.Duration),
	}

	encoded, err := json.Marshal(data)
	if err != nil {
		return [32]byte{}, err
	}

	return sha256.Sum256(encoded), nil
}
