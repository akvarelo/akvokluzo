package firewall

import "context"

// Settings are what a plugin needs to reach the vendor's API.
type Settings struct {
	APIKey string
}

// Firewall is one firewall the settings reach (for Meraki: a network with
// an MX).
type Firewall struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Group string `json:"group,omitempty"` // organisation name
	Org   string `json:"org,omitempty"`   // organisation id, for objects shared across networks
}

// Event is a logged firewall decision.
type Event struct {
	Direction string // Outbound or Inbound
	Action    string
	Pattern   string // the vendor's rule text in the line
	Conn      Conn   // one connection that produced the line
}

// A Plugin connects one firewall vendor; it is the only code that knows
// the vendor.
type Plugin interface {
	Vendor() string

	// Check validates the settings and returns the firewalls they reach.
	Check(ctx context.Context, s Settings) ([]Firewall, error)

	// Rules fetches the current rule set of one firewall, normalised.
	Rules(ctx context.Context, s Settings, fw Firewall) (RuleSet, error)

	// RuleFor ties a logged line to a rule of the rule set. exact is false
	// when the line's text fit no rule and the rule was found by replaying
	// the line's connection instead.
	RuleFor(ev Event, rs RuleSet) (ref string, exact bool)

	// VectorConfig returns the Vector configuration that turns this
	// vendor's syslog lines into fw_events rows, written to ClickHouse at
	// the given HTTP base URL.
	VectorConfig(clickhouse string) string
}
