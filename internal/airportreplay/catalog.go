package airportreplay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"proxy-sentinel/internal/appdomain"
)

const (
	RoleWebsite      = "website"
	RoleSubscription = "subscription"
	RoleNode         = "node"

	maxCatalogBytes        = 16 * 1024 * 1024
	maxIndicatorsPerTarget = 64
)

var catalogID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Catalog records versioned provider leads and exact observations that can be
// matched in an offline replay. A public directory may supply providers alone.
type Catalog struct {
	Version    string      `json:"version"`
	Providers  []Provider  `json:"providers"`
	Indicators []Indicator `json:"indicators"`
}

type Provider struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"`
}

// Indicator is an exact hostname or an IP/port/transport tuple. For a node,
// Host adds a required same-connection hostname. Dedicated marks a source's
// explicit verification of exclusive node use. Validity is [from, until).
type Indicator struct {
	ID         string    `json:"id"`
	ProviderID string    `json:"provider_id"`
	Role       string    `json:"role"`
	Host       string    `json:"host,omitempty"`
	IP         string    `json:"ip,omitempty"`
	Port       int       `json:"port,omitempty"`
	Transport  string    `json:"transport,omitempty"`
	Source     string    `json:"source"`
	ValidFrom  time.Time `json:"valid_from,omitzero"`
	ValidUntil time.Time `json:"valid_until,omitzero"`
	Dedicated  bool      `json:"dedicated,omitempty"`
}

// LoadCatalog validates the whole input and canonicalizes indicator keys.
// Overlapping indicators are kept so replay can expose attribution conflicts.
func LoadCatalog(r io.Reader) (Catalog, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxCatalogBytes+1))
	if err != nil {
		return Catalog{}, fmt.Errorf("read airport catalog: %w", err)
	}
	if len(data) > maxCatalogBytes {
		return Catalog{}, fmt.Errorf("airport catalog exceeds %d bytes", maxCatalogBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var catalog Catalog
	if err := decoder.Decode(&catalog); err != nil {
		return Catalog{}, fmt.Errorf("decode airport catalog: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return Catalog{}, fmt.Errorf("airport catalog must contain one JSON document")
	}
	if err := catalog.validate(); err != nil {
		return Catalog{}, err
	}
	return catalog, nil
}

func (c *Catalog) validate() error {
	if !catalogID.MatchString(c.Version) {
		return fmt.Errorf("airport catalog version is missing or invalid")
	}
	providers := make(map[string]struct{}, len(c.Providers))
	for i := range c.Providers {
		provider := &c.Providers[i]
		provider.Name = strings.TrimSpace(provider.Name)
		provider.Source = strings.TrimSpace(provider.Source)
		if !catalogID.MatchString(provider.ID) || provider.Name == "" || provider.Source == "" {
			return fmt.Errorf("airport provider %d requires a valid ID, name and source", i+1)
		}
		if _, exists := providers[provider.ID]; exists {
			return fmt.Errorf("duplicate airport provider ID %q", provider.ID)
		}
		providers[provider.ID] = struct{}{}
	}

	indicators := make(map[string]struct{}, len(c.Indicators))
	hostCounts := map[string]int{}
	nodeCounts := map[endpoint]int{}
	for i := range c.Indicators {
		indicator := &c.Indicators[i]
		if !catalogID.MatchString(indicator.ID) {
			return fmt.Errorf("airport indicator %d requires a valid ID", i+1)
		}
		if _, exists := indicators[indicator.ID]; exists {
			return fmt.Errorf("duplicate airport indicator ID %q", indicator.ID)
		}
		indicators[indicator.ID] = struct{}{}
		if _, exists := providers[indicator.ProviderID]; !exists {
			return fmt.Errorf("airport indicator %q references an unknown provider", indicator.ID)
		}
		if err := indicator.validate(); err != nil {
			return fmt.Errorf("airport indicator %q: %w", indicator.ID, err)
		}
		var overlapping int
		if indicator.Role == RoleNode {
			key := endpoint{indicator.IP, indicator.Port, indicator.Transport}
			nodeCounts[key]++
			overlapping = nodeCounts[key]
		} else {
			hostCounts[indicator.Host]++
			overlapping = hostCounts[indicator.Host]
		}
		if overlapping > maxIndicatorsPerTarget {
			return fmt.Errorf("airport indicator %q exceeds %d indicators for one target", indicator.ID, maxIndicatorsPerTarget)
		}
	}
	return nil
}

func (i *Indicator) validate() error {
	i.Source = strings.TrimSpace(i.Source)
	if i.Source == "" {
		return fmt.Errorf("source is required")
	}
	if i.Host != "" {
		i.Host = normalizeHost(i.Host)
		if i.Host == "" {
			return fmt.Errorf("host must be an exact DNS name")
		}
	}
	validityOmitted := i.ValidFrom.IsZero() && i.ValidUntil.IsZero()
	if !validityOmitted && (i.ValidFrom.IsZero() || i.ValidUntil.IsZero() || !i.ValidFrom.Before(i.ValidUntil)) {
		return fmt.Errorf("validity requires an ordered start and end")
	}

	switch i.Role {
	case RoleWebsite, RoleSubscription:
		if i.Host == "" || i.IP != "" || i.Port != 0 || i.Transport != "" || i.Dedicated {
			return fmt.Errorf("contact requires an exact DNS name and only accepts contact fields")
		}
	case RoleNode:
		i.IP = normalizeIP(i.IP)
		i.Transport = strings.ToLower(strings.TrimSpace(i.Transport))
		if validityOmitted || i.IP == "" || i.Port < 1 || i.Port > 65535 || (i.Transport != "tcp" && i.Transport != "udp") {
			return fmt.Errorf("node requires an exact IP, port, TCP or UDP transport and validity")
		}
	default:
		return fmt.Errorf("invalid indicator role")
	}
	return nil
}

func normalizeHost(raw string) string {
	host, err := appdomain.NormalizeDomain(raw)
	if err != nil {
		return ""
	}
	return host
}

func normalizeIP(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.Unmap().String()
}
