package domain

import (
	"net/netip"
	"time"
)

// FirewallMode defines how GitGate manages inbound firewall policy.
type FirewallMode string

const (
	FirewallModePreserve FirewallMode = "preserve"
	FirewallModeSecure   FirewallMode = "secure"
)

// ServerStatus defines whether a server accepts new grants.
type ServerStatus string

const (
	ServerStatusActive   ServerStatus = "active"
	ServerStatusDisabled ServerStatus = "disabled"
)

// Protocol defines a supported network protocol.
type Protocol string

const (
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

// GrantStatus defines the processing state of an accepted grant.
type GrantStatus string

const (
	GrantStatusAccepted          GrantStatus = "accepted"
	GrantStatusPendingFirewall   GrantStatus = "pending_firewall"
	GrantStatusActive            GrantStatus = "active"
	GrantStatusExpired           GrantStatus = "expired"
	GrantStatusFirewallError     GrantStatus = "firewall_error"
	GrantStatusRevocationPending GrantStatus = "revocation_pending"
	GrantStatusRevoked           GrantStatus = "revoked"
)

// Server represents a registered GitGate server.
type Server struct {
	Name   string
	ID     string
	Status ServerStatus
	Tags   []string
}

// TargetSelector identifies servers selected by inventory name or tags.
type TargetSelector struct {
	Servers []string
	Tags    []string
}

// AccessEvent represents a grant request retrieved from GitHub.
type AccessEvent struct {
	ID       string
	Targets  TargetSelector
	SourceIP netip.Addr
	Protocol Protocol
	Ports    []uint16
	Duration time.Duration
}

// EventIdentity uniquely identifies an event in a user's event history.
type EventIdentity struct {
	UserFile string
	EventID  string
}

// Resource represents one specific network access permission.
type Resource struct {
	ServerID        string
	SourceIP        netip.Addr
	Protocol        Protocol
	DestinationPort uint16
}

// Grant represents an accepted access request stored in the local ledger.
type Grant struct {
	Identity    EventIdentity
	Fingerprint [32]byte

	FirstSeenAt time.Time
	ExpiresAt   time.Time

	Resources []Resource
	Status    GrantStatus
}
