// Package meraki is the firewall plugin for Cisco Meraki MX: rules from the
// Dashboard API (read-only key), log lines from syslog role "Flows".
package meraki

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/akvarelo/akvokluzo/internal/firewall"
)

// BaseURL is the Dashboard API.
const BaseURL = "https://api.meraki.com/api/v1"

// Plugin talks to the Meraki Dashboard.
type Plugin struct {
	Base string // BaseURL unless testing
	HTTP *http.Client
}

// New returns the plugin for the public Dashboard API.
func New() *Plugin {
	p := &Plugin{Base: BaseURL}
	p.HTTP = &http.Client{
		Timeout: 30 * time.Second,
		// The API redirects to a shard (n123.meraki.com); Go drops the
		// Authorization header on a different host, so put it back there.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if h := req.URL.Hostname(); h == "meraki.com" || strings.HasSuffix(h, ".meraki.com") {
				req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
			}
			return nil
		},
	}
	return p
}

func (p *Plugin) Vendor() string { return "meraki" }

// APIError is an answer of the Dashboard other than 200.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	switch e.Status {
	case http.StatusUnauthorized:
		return "meraki: the API key was not accepted"
	case http.StatusForbidden:
		return "meraki: the API key has no access to this"
	}
	return fmt.Sprintf("meraki: HTTP %d: %s", e.Status, e.Body)
}

// get fetches one API path into out, waiting out rate limits.
func (p *Plugin) get(ctx context.Context, key, path string, out any) error {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Base+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Accept", "application/json")
		resp, err := p.HTTP.Do(req)
		if err != nil {
			return fmt.Errorf("meraki: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("meraki: %w", err)
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 4 {
			wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			wait = min(max(wait, 1), 10)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(wait) * time.Second):
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			msg := strings.TrimSpace(string(body))
			if len(msg) > 300 {
				msg = msg[:300]
			}
			return &APIError{Status: resp.StatusCode, Body: msg}
		}
		return json.Unmarshal(body, out)
	}
}

// Check lists the networks with an MX the key can read.
func (p *Plugin) Check(ctx context.Context, s firewall.Settings) ([]firewall.Firewall, error) {
	if s.APIKey == "" {
		return nil, errors.New("meraki: no API key")
	}
	var orgs []struct{ ID, Name string }
	if err := p.get(ctx, s.APIKey, "/organizations", &orgs); err != nil {
		return nil, err
	}
	var out []firewall.Firewall
	for _, o := range orgs {
		var nets []struct {
			ID, Name     string
			ProductTypes []string `json:"productTypes"`
		}
		if err := p.get(ctx, s.APIKey, "/organizations/"+o.ID+"/networks?perPage=1000", &nets); err != nil {
			var ae *APIError
			if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
				continue // an organisation the key may list but not read
			}
			return nil, err
		}
		for _, n := range nets {
			if slices.Contains(n.ProductTypes, "appliance") {
				out = append(out, firewall.Firewall{ID: n.ID, Name: n.Name, Group: o.Name, Org: o.ID})
			}
		}
	}
	return out, nil
}

// Rules fetches and normalises the rule set of one network.
func (p *Plugin) Rules(ctx context.Context, s firewall.Settings, fw firewall.Firewall) (firewall.RuleSet, error) {
	var in input
	base := "/networks/" + fw.ID + "/appliance"
	for _, f := range []struct {
		path     string
		out      any
		optional bool // missing feature or no access: leave empty
	}{
		{base + "/firewall/l3FirewallRules", &in.l3, false},
		{base + "/firewall/inboundFirewallRules", &in.inbound, true},
		{base + "/firewall/portForwardingRules", &in.forwards, true},
		{base + "/firewall/oneToOneNatRules", &in.oneToOne, true},
		{base + "/firewall/oneToManyNatRules", &in.oneToMany, true},
		{base + "/firewall/firewalledServices", &in.services, true},
		{base + "/vlans", &in.vlans, true},
		{base + "/warmSpare", &in.warmSpare, true},
		{"/organizations/" + fw.Org + "/appliance/uplink/statuses?networkIds[]=" + fw.ID, &in.uplinks, true},
		{"/organizations/" + fw.Org + "/policyObjects?perPage=5000", &in.objects, true},
		{"/organizations/" + fw.Org + "/policyObjects/groups?perPage=1000", &in.groups, true},
	} {
		if f.optional && strings.Contains(f.path, "/organizations//") {
			continue
		}
		if err := p.get(ctx, s.APIKey, f.path, f.out); err != nil {
			var ae *APIError
			if f.optional && errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 {
				continue
			}
			return firewall.RuleSet{}, err
		}
	}
	rs := in.normalise()
	rs.Firewall = fw.Name
	rs.Vendor = p.Vendor()
	rs.Fetched = time.Now().UTC()
	rs.SetHash()
	return rs, nil
}
