// Package airportreplay attributes offline connection observations to verified
// provider endpoints. Public website and subscription records remain contacts.
package airportreplay

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/proxyprotocol"
)

const (
	maxReplayBytes = 128 << 20
	maxEventBytes  = 1 << 20
	maxEvents      = 200_000

	statusNode    = "node_connection"
	statusProxy   = "proxy_confirmed"
	statusContact = "contact_only"
	statusUnknown = "unattributed"
)

// Connection identifies a flow in one collection scope and collector epoch.
type Connection struct {
	SensorID   string `json:"sensor_id"`
	CampusID   string `json:"campus_id"`
	Access     string `json:"access_domain"`
	Source     string `json:"source"`
	InstanceID string `json:"collector_instance_id"`
	ID         string `json:"connection_id"`
}

func (c Connection) complete() bool {
	return c.SensorID != "" && c.CampusID != "" && c.Access != "" && c.Source != "" && c.InstanceID != "" && c.ID != ""
}

func (c Connection) fields() []string {
	return []string{c.SensorID, c.CampusID, c.Access, c.Source, c.InstanceID, c.ID}
}

type Contact struct {
	Connection  Connection `json:"connection"`
	ProviderID  string     `json:"provider_id"`
	Role        string     `json:"role"`
	Observation string     `json:"observation"`
	IndicatorID string     `json:"indicator_id"`
	EventID     string     `json:"event_id"`
	ObservedAt  time.Time  `json:"observed_at"`
}

type Finding struct {
	Connection   Connection `json:"connection"`
	FirstSeen    time.Time  `json:"first_seen"`
	LastSeen     time.Time  `json:"last_seen"`
	Status       string     `json:"status"`
	Reason       string     `json:"reason,omitempty"`
	ProviderID   string     `json:"provider_id,omitempty"`
	ProviderName string     `json:"provider_name,omitempty"`
	Protocol     string     `json:"protocol,omitempty"`
	IndicatorID  string     `json:"indicator_id,omitempty"`
	EvidenceIDs  []string   `json:"evidence_ids,omitempty"`
}

type Report struct {
	CatalogVersion  string      `json:"catalog_version"`
	ProviderCount   int         `json:"catalog_provider_count"`
	NodeCount       int         `json:"catalog_node_count"`
	Read            int         `json:"events_read"`
	Duplicates      int         `json:"duplicate_events"`
	MissingScope    int         `json:"events_missing_scope"`
	ContactsDropped int         `json:"contact_observations_omitted"`
	MissingTuple    int         `json:"events_missing_tuple"`
	Findings        []Finding   `json:"connections"`
	Contacts        []Contact   `json:"contacts"`
	Validation      *Validation `json:"validation,omitempty"`
}

type endpoint struct {
	ip        string
	port      int
	transport string
}

type tuple struct {
	clientIP   string
	clientPort int
	endpoint
}

type observedTransaction struct {
	result   proxyprotocol.Result
	peer     endpoint
	conflict bool
}

type connectionEvents struct {
	tuple        tuple
	conflict     bool
	contact      bool
	first        time.Time
	last         time.Time
	flow         string
	hosts        map[string]string
	transactions map[string]observedTransaction
}

// Analyze runs without ground-truth labels. Validate compares its completed
// findings with independent labels after matching.
func Analyze(input io.Reader, catalog Catalog, proxyConfig proxyprotocol.Config) (Report, error) {
	report := Report{CatalogVersion: catalog.Version, ProviderCount: len(catalog.Providers), Findings: []Finding{}, Contacts: []Contact{}}
	providers := make(map[string]string, len(catalog.Providers))
	for _, provider := range catalog.Providers {
		providers[provider.ID] = provider.Name
	}
	nodes := map[endpoint][]Indicator{}
	contactHosts := map[string][]Indicator{}
	for _, indicator := range catalog.Indicators {
		if indicator.Role == RoleNode {
			key := endpoint{indicator.IP, indicator.Port, indicator.Transport}
			nodes[key] = append(nodes[key], indicator)
			report.NodeCount++
			continue
		}
		contactHosts[indicator.Host] = append(contactHosts[indicator.Host], indicator)
	}

	groups := map[Connection]*connectionEvents{}
	seen := map[[4]string][32]byte{}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64<<10), maxEventBytes)
	var size int
	for scanner.Scan() {
		line := scanner.Bytes()
		report.Read++
		size += len(line) + 1
		if size > maxReplayBytes || report.Read > maxEvents {
			return Report{}, fmt.Errorf("replay input exceeds %d bytes or %d lines; use a smaller capture", maxReplayBytes, maxEvents)
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event normalized.Event
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.UseNumber()
		var trailing any
		if err := decoder.Decode(&event); err != nil || decoder.Decode(&trailing) != io.EOF {
			return Report{}, fmt.Errorf("invalid normalized JSONL at line %d", report.Read)
		}
		switch event.Type {
		case "dns", "tls", "quic", "http", "flow", "proxy_transaction":
		default:
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, event.Timestamp)
		if err != nil || at.IsZero() || event.EventID == "" {
			return Report{}, fmt.Errorf("missing event ID or valid timestamp at line %d", report.Read)
		}
		key := scopeOf(event)
		dedup := [4]string{key.SensorID, key.Source, key.InstanceID, event.EventID}
		canonical, err := json.Marshal(event)
		if err != nil {
			return Report{}, fmt.Errorf("encode normalized event at line %d: %w", report.Read, err)
		}
		digest := sha256.Sum256(canonical)
		if previous, exists := seen[dedup]; exists {
			if previous != digest {
				return Report{}, fmt.Errorf("conflicting duplicate normalized event at line %d", report.Read)
			}
			report.Duplicates++
			continue
		}
		seen[dedup] = digest
		if field(event.Observer, "capture_scope_issue") != "" {
			report.MissingScope++
			continue
		}

		if event.Type == "proxy_transaction" {
			result := proxyprotocol.Evaluate(event, proxyConfig)
			if !result.Trusted {
				continue
			}
			if (key.CampusID != "" && key.CampusID != result.CampusID) || (key.Access != "" && key.Access != result.AccessDomain) {
				continue
			}
			key.CampusID, key.Access = result.CampusID, result.AccessDomain
			if key.complete() {
				group := groupFor(groups, key)
				group.addTransaction(event, result)
			}
			continue
		}
		if key.SensorID == "" || key.CampusID == "" || key.Access == "" || key.Source == "" || key.InstanceID == "" || (event.Type != "dns" && !key.complete()) {
			report.MissingScope++
			continue
		}
		if event.Type == "dns" {
			report.addContacts(contactHosts, key, event, at, normalizeHost(field(event.Payload, "query")), "dns_query")
			continue
		}
		// In the standard adapters an origin-aligned event places the observed
		// client in both subject and flow.src_ip. Never use a response's dst as the relay.
		client := normalizeIP(field(event.Flow, "src_ip"))
		if client == "" || client != normalizeIP(field(event.Subject, "ip")) || field(event.Flow, "direction") == "inbound" {
			report.MissingTuple++
			continue
		}
		peer := endpoint{normalizeIP(field(event.Flow, "dst_ip")), port(event.Flow, "dst_port"), strings.ToLower(field(event.Flow, "proto"))}
		clientPort := port(event.Flow, "src_port")
		if peer.ip == "" || peer.port == 0 || clientPort == 0 || (peer.transport != "tcp" && peer.transport != "udp") {
			report.MissingTuple++
			continue
		}
		group := groupFor(groups, key)
		group.add(event, at, tuple{client, clientPort, peer})
		host, observation := observableHost(event)
		if report.addContacts(contactHosts, key, event, at, host, observation) {
			group.contact = true
		}
	}
	if err := scanner.Err(); err != nil {
		return Report{}, fmt.Errorf("read replay events: %w", err)
	}
	for key, group := range groups {
		if group.first.IsZero() {
			// A transaction without its independent connection metadata has no tuple.
			report.MissingTuple++
			continue
		}
		report.Findings = append(report.Findings, group.find(key, nodes[group.tuple.endpoint], providers))
	}
	slices.SortFunc(report.Findings, func(a, b Finding) int { return slices.Compare(a.Connection.fields(), b.Connection.fields()) })
	slices.SortFunc(report.Contacts, func(a, b Contact) int {
		if order := a.ObservedAt.Compare(b.ObservedAt); order != 0 {
			return order
		}
		if order := slices.Compare(a.Connection.fields(), b.Connection.fields()); order != 0 {
			return order
		}
		return slices.Compare([]string{a.EventID, a.IndicatorID}, []string{b.EventID, b.IndicatorID})
	})
	return report, nil
}

func scopeOf(event normalized.Event) Connection {
	key := Connection{
		SensorID: field(event.Observer, "sensor_id"), CampusID: field(event.Subject, "campus_id"),
		Access: field(event.Payload, "access_domain"), Source: event.Source,
		InstanceID: field(event.Observer, "collector_instance_id"), ID: field(event.Flow, "connection_id"),
	}
	// Zeek conn and SSL records keep the raw UID. The signed Zeek transaction
	// uses its producer-scoped hash. Normalize that UID inside this offline path.
	if key.Source == "zeek" && event.Type != "proxy_transaction" {
		key.ID = normalized.ConnectionID(key.SensorID, key.Source, key.InstanceID, key.ID)
	}
	return key
}

func field(values map[string]any, name string) string {
	value, _ := values[name].(string)
	return value
}

func integer(values map[string]any, name string) int64 {
	value, err := strconv.ParseInt(proxyprotocol.Text(values, name), 10, 64)
	if err != nil {
		return 0
	}
	return value
}

func port(values map[string]any, name string) int {
	value := integer(values, name)
	if value < 1 || value > 65535 {
		return 0
	}
	return int(value)
}

func groupFor(groups map[Connection]*connectionEvents, key Connection) *connectionEvents {
	group := groups[key]
	if group == nil {
		group = &connectionEvents{hosts: map[string]string{}, transactions: map[string]observedTransaction{}}
		groups[key] = group
	}
	return group
}

func observableHost(event normalized.Event) (host, observation string) {
	switch event.Type {
	case "tls", "quic":
		host := field(event.Payload, "sni")
		if host == "" {
			host = field(event.Payload, "server_name")
		}
		return normalizeHost(host), "tls_server_name"
	case "http":
		// CONNECT's authority names the tunnel target, not the observed peer.
		if !strings.EqualFold(field(event.Payload, "method"), "CONNECT") {
			return normalizeHost(field(event.Payload, "host")), "http_host"
		}
	}
	return "", ""
}

func (r *Report) addContacts(index map[string][]Indicator, key Connection, event normalized.Event, at time.Time, host, observation string) bool {
	found := false
	for _, indicator := range index[host] {
		if validDuring(indicator, at, at) {
			if len(r.Contacts) < maxEvents {
				r.Contacts = append(r.Contacts, Contact{key, indicator.ProviderID, indicator.Role, observation, indicator.ID, event.EventID, at.UTC()})
			} else {
				r.ContactsDropped++
			}
			found = true
		}
	}
	return found
}

func (g *connectionEvents) add(event normalized.Event, at time.Time, key tuple) {
	if g.first.IsZero() {
		g.tuple = key
	} else if g.tuple != key {
		g.conflict = true
	}
	start := flowTime(event.Flow, "start", at)
	end := flowTime(event.Flow, "end", at)
	if start.IsZero() || end.IsZero() || start.After(at) || end.After(at) || end.Before(start) {
		g.conflict = true
	}
	if start.IsZero() {
		start = at
	}
	if g.first.IsZero() || start.Before(g.first) {
		g.first = start
	}
	if latest := maxTime(at, end); latest.After(g.last) {
		g.last = latest
	}
	if event.Type == "tls" || event.Type == "quic" {
		if host, _ := observableHost(event); host != "" && (g.hosts[host] == "" || event.EventID < g.hosts[host]) {
			g.hosts[host] = event.EventID
		}
	}
	if event.Type == "flow" && bidirectional(event, key.transport) && (g.flow == "" || event.EventID < g.flow) {
		g.flow = event.EventID
	}
}

func flowTime(values map[string]any, name string, fallback time.Time) time.Time {
	if value := field(values, name); value != "" {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700"} {
			if result, err := time.Parse(layout, value); err == nil {
				return result
			}
		}
		return time.Time{}
	}
	return fallback
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func bidirectional(event normalized.Event, transport string) bool {
	if integer(event.Flow, "bytes_toserver") <= 0 || integer(event.Flow, "bytes_toclient") <= 0 {
		return false
	}
	if transport == "udp" || event.Source == "zeek" {
		return true
	}
	state := field(event.Payload, "state")
	return state == "established" || (state == "closed" && integer(event.Flow, "pkts_toserver") > 1 && integer(event.Flow, "pkts_toclient") > 1)
}

func validDuring(indicator Indicator, first, last time.Time) bool {
	return (indicator.ValidFrom.IsZero() || !first.Before(indicator.ValidFrom)) && (indicator.ValidUntil.IsZero() || last.Before(indicator.ValidUntil))
}

func overlaps(indicator Indicator, first, last time.Time) bool {
	return !last.Before(indicator.ValidFrom) && first.Before(indicator.ValidUntil)
}

func (g *connectionEvents) find(key Connection, indicators []Indicator, providers map[string]string) Finding {
	finding := Finding{Connection: key, FirstSeen: g.first.UTC(), LastSeen: g.last.UTC(), Status: statusUnknown, Reason: "no_node_mapping"}
	if g.conflict {
		finding.Reason = "connection_tuple_or_time_conflict"
		return finding
	}
	if len(indicators) == 0 {
		if g.contact {
			finding.Status, finding.Reason = statusContact, "provider_domain_observation"
		}
		return finding
	}
	var candidate *Indicator
	activeProvider := ""
	finding.Reason = "outside_node_validity"
	for i := range indicators {
		indicator := &indicators[i]
		if !overlaps(*indicator, g.first, g.last) {
			continue
		}
		if activeProvider != "" && activeProvider != indicator.ProviderID {
			finding.Reason = "conflicting_node_providers"
			return finding
		}
		activeProvider = indicator.ProviderID
		if !validDuring(*indicator, g.first, g.last) {
			continue
		}
		if !indicator.Dedicated {
			if finding.Reason == "outside_node_validity" {
				finding.Reason = "missing_dedicated_node_proof"
			}
			continue
		}
		finding.Reason = "node_hostname_mismatch_or_missing"
		if (indicator.Host == "" || (len(g.hosts) == 1 && g.hosts[indicator.Host] != "")) &&
			(candidate == nil || (candidate.Host == "" && indicator.Host != "") || (candidate.Host == indicator.Host && indicator.ID < candidate.ID)) {
			candidate = indicator
		}
	}
	if candidate == nil {
		return finding
	}

	finding.Reason = "missing_bidirectional_connection"
	confirmed := g.confirmedTransaction(*candidate)
	if g.contact && confirmed == nil {
		finding.Status, finding.Reason = statusContact, "provider_domain_observation"
		return finding
	}
	if g.flow == "" && confirmed == nil {
		return finding
	}
	finding.Status, finding.Reason = statusNode, ""
	finding.ProviderID, finding.ProviderName, finding.IndicatorID = candidate.ProviderID, providers[candidate.ProviderID], candidate.ID
	if g.flow != "" {
		finding.EvidenceIDs = append(finding.EvidenceIDs, g.flow)
	}
	if candidate.Host != "" {
		finding.EvidenceIDs = append(finding.EvidenceIDs, g.hosts[candidate.Host])
	}
	if confirmed != nil {
		finding.Status, finding.Protocol = statusProxy, confirmed.Protocol
		finding.EvidenceIDs = append(finding.EvidenceIDs, confirmed.EventIDs...)
	}
	slices.Sort(finding.EvidenceIDs)
	finding.EvidenceIDs = slices.Compact(finding.EvidenceIDs)
	return finding
}

func (g *connectionEvents) addTransaction(event normalized.Event, result proxyprotocol.Result) {
	peer := endpoint{normalizeIP(field(event.Flow, "dst_ip")), port(event.Flow, "dst_port"), strings.ToLower(field(event.Flow, "proto"))}
	if peer.ip == "" || (result.Source != "zeek" && (peer.port == 0 || peer.transport != "tcp")) ||
		normalizeIP(field(event.Flow, "src_ip")) != normalizeIP(result.IP) {
		return
	}
	previous := g.transactions[result.ID]
	g.transactions[result.ID] = observedTransaction{
		result: proxyprotocol.Merge(previous.result, result), peer: peer,
		conflict: previous.conflict || (previous.result.ID != "" && previous.peer != peer),
	}
}

func (g *connectionEvents) confirmedTransaction(indicator Indicator) *proxyprotocol.Result {
	if g.tuple.transport != "tcp" {
		return nil
	}
	var best *proxyprotocol.Result
	for _, observed := range g.transactions {
		transaction := observed.result
		if observed.conflict || observed.peer.ip != g.tuple.ip ||
			(observed.peer.port != 0 && observed.peer.port != g.tuple.port) ||
			(observed.peer.transport != "" && observed.peer.transport != g.tuple.transport) ||
			transaction.Outcome != "success" || normalizeIP(transaction.IP) != g.tuple.clientIP ||
			transaction.ObservedAt.Before(g.first) || (transaction.Source == "suricata" && transaction.ObservedAt.After(g.last)) ||
			!validDuring(indicator, transaction.ObservedAt, transaction.ObservedAt) ||
			(!transaction.RequestAt.IsZero() && !validDuring(indicator, transaction.RequestAt, transaction.ObservedAt)) {
			continue
		}
		if best == nil || transaction.ID < best.ID {
			best = &transaction
		}
	}
	return best
}
