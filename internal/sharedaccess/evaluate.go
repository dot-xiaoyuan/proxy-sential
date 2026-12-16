// Package sharedaccess evaluates scoped shared-access observations independently
// from packet parsers, total risk scores, application names, and device quotas.
package sharedaccess

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"time"

	"proxy-sentinel/internal/policy"
)

const RuleVersion = "shared-access/v5"

type Source struct {
	SensorID     string `json:"sensor_id"`
	Source       string `json:"source"`
	CampusID     string `json:"campus_id"`
	AccessDomain string `json:"access_domain"`
}
type Config struct {
	IdentityMappings        []IdentityMapping `json:"identity_mappings,omitempty"`
	SchemaVersion           string            `json:"schema_version,omitempty"`
	FreshnessSeconds        int               `json:"freshness_seconds"`
	Version                 string            `json:"version"`
	Sources                 []Source          `json:"sources"`
	SkipCaptureVerification bool              `json:"skip_capture_verification,omitempty"`
	MinDeviceBound          int               `json:"min_device_bound,omitempty"`
}

func (c Config) DeviceBound() int {
	if c.MinDeviceBound >= 1 {
		return c.MinDeviceBound
	}
	return 2
}

func (c Config) ID() string {
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

type RecordRef struct {
	EventID    string `json:"event_id"`
	Source     string `json:"source"`
	InstanceID string `json:"collector_instance_id,omitempty"`
}

type Window struct {
	Activity          *OutletActivity     `json:"outlet_activity,omitempty"`
	RouterProof       *RouterProof        `json:"authenticated_router,omitempty"`
	PersistentProof   *PersistentNATProof `json:"persistent_nat_proof,omitempty"`
	ClientOuterVLAN   uint16            `json:"client_outer_vlan,omitempty"`
	ClientVLAN        uint16            `json:"client_vlan,omitempty"`
	MixedClientVLAN   bool              `json:"mixed_client_vlan,omitempty"`
	SourceEpochs      map[string]string `json:"source_epochs,omitempty"`
	SourceScopes      map[string]string `json:"source_scopes,omitempty"`
	GatewayMAC        string            `json:"gateway_mac,omitempty"`
	GatewayLease      json.RawMessage   `json:"gateway_lease,omitempty"`
	CoverageFacts     []CoverageFact    `json:"coverage_facts,omitempty"`
	StrongAnchor      string            `json:"strong_anchor,omitempty"`
	DeviceLowerBound  int               `json:"device_lower_bound,omitempty"`
	AssociatedClients []string          `json:"associated_clients,omitempty"`

	CoverageVerified bool                                `json:"coverage_verified,omitempty"`
	Samples          map[string]map[string]FeatureSample `json:"feature_samples,omitempty"`
	Records          []RecordRef                         `json:"records,omitempty"`
	ID               string                              `json:"id"`
	RuleVersion      string                              `json:"rule_version"`
	IP               string                              `json:"ip"`
	SensorID         string                              `json:"sensor_id"`
	CampusID         string                              `json:"campus_id,omitempty"`
	AccessDomain     string                              `json:"access_domain,omitempty"`
	Sources          []string                            `json:"sources"`
	From             time.Time                           `json:"from"`
	To               time.Time                           `json:"to"`
	LastObservedAt   time.Time                           `json:"last_observed_at"`
	Complete         bool                                `json:"complete"`
	EventIDs         []string                            `json:"event_ids"`
	UAOS             []string                            `json:"ua_os"`
	TTLPaths         []string                            `json:"ttl_paths"`
	TLSStacks        []string                            `json:"tls_stacks"`
	TCPStacks        []string                            `json:"tcp_stacks"`
	DHCPProfiles     []string                            `json:"dhcp_profiles"`
	Conflicts        []string                            `json:"conflicts"`
}
type Result struct {
	ConfirmationBasis string      `json:"confirmation_basis,omitempty"`
	SessionGeneration string      `json:"session_generation,omitempty"`
	Records           []RecordRef `json:"records,omitempty"`
	ID                string      `json:"id"`
	State             string      `json:"state"`
	AccountID         string      `json:"account_id,omitempty"`
	IP                string      `json:"ip"`
	SensorID          string      `json:"sensor_id"`
	CampusID          string      `json:"campus_id,omitempty"`
	AccessDomain      string      `json:"access_domain,omitempty"`
	RuleVersion       string      `json:"rule_version"`
	ConfigVersion     string      `json:"config_version"`
	From              time.Time   `json:"from"`
	To                time.Time   `json:"to"`
	ObservedAt        time.Time   `json:"observed_at"`
	DeviceLowerBound  int         `json:"device_lower_bound"`
	QuantityKnown     bool        `json:"quantity_known"`
	Confidence        float64     `json:"confidence"`
	SignalGroups      []string    `json:"signal_groups"`
	Reasons           []string    `json:"reasons"`
	EvidenceIDs       []string    `json:"evidence_ids"`
	EventIDs          []string    `json:"event_ids"`
}

func Evaluate(w Window, cfg Config, ss []policy.Session, now time.Time, lookback time.Duration) Result {
	r := Result{Records: append([]RecordRef{}, w.Records...), ID: w.ID, State: "insufficient", IP: w.IP, SensorID: w.SensorID, RuleVersion: RuleVersion, ConfigVersion: cfg.ID(), From: w.From, To: w.To, ObservedAt: w.LastObservedAt, SignalGroups: []string{}, Reasons: []string{}, EvidenceIDs: []string{w.ID}, EventIDs: append([]string{}, w.EventIDs...)}
	fail := func(reason string) Result { r.Reasons = append(r.Reasons, reason); return r }
	if w.ID == "" || w.RuleVersion != RuleVersion || len(w.EventIDs) == 0 {
		return fail("invalid_shared_evidence")
	}
	if lookback <= 0 || w.From.IsZero() || w.To.Before(w.From) || w.To.After(now) || w.To.Sub(w.From) > lookback || w.LastObservedAt.Before(w.From) || w.LastObservedAt.After(w.To) || w.LastObservedAt.Before(now.Add(-lookback)) {
		return fail("stale_or_invalid_shared_window")
	}
	freshness := time.Duration(cfg.FreshnessSeconds) * time.Second
	if freshness <= 0 {
		freshness = 15 * time.Minute
	}
	if now.Sub(w.LastObservedAt) > freshness {
		return fail("stale_or_invalid_shared_window")
	}
	router := w.HasRouterProof()
	persistentNAT := !router && w.HasPersistentNATProof()
	if !router && !persistentNAT && !cfg.SkipCaptureVerification && len(w.Conflicts) > 0 {
		r.Reasons = append(r.Reasons, w.Conflicts...)
		return fail("shared_observation_conflict")
	}
	if ip, err := netip.ParseAddr(w.IP); err != nil || ip.IsUnspecified() || ip.IsMulticast() {
		return fail("invalid_shared_ip")
	}
	if w.CampusID == "" || w.AccessDomain == "" {
		return fail("missing_access_scope")
	}
	if cfg.Version == "" || w.SensorID == "" || len(w.Sources) == 0 {
		return fail("unregistered_shared_source")
	}
	for _, observed := range w.Sources {
		found := false
		for _, source := range cfg.Sources {
			if source.SensorID != w.SensorID || source.Source != observed {
				continue
			}
			if source.CampusID == "" || source.AccessDomain == "" {
				return fail("missing_access_scope")
			}
			if found || r.CampusID != "" && (r.CampusID != source.CampusID || r.AccessDomain != source.AccessDomain) {
				return fail("ambiguous_shared_source_scope")
			}
			found = true
			r.CampusID = source.CampusID
			r.AccessDomain = source.AccessDomain
		}
		if !found {
			return fail("unregistered_shared_source")
		}
	}
	if w.CampusID != "" && w.CampusID != r.CampusID || w.AccessDomain != "" && w.AccessDomain != r.AccessDomain {
		return fail("shared_source_scope_mismatch")
	}
	identityWindow := w
	identityWindow.CampusID, identityWindow.AccessDomain = r.CampusID, r.AccessDomain
	if router || persistentNAT {
		identityWindow.From, identityWindow.To, identityWindow.LastObservedAt = w.Activity.At, w.Activity.At, w.Activity.At
	}
	account, generation, identityIssue := attributeObservationWindow(identityWindow, ss)
	if identityIssue != "" {
		return fail(identityIssue)
	}
	r.AccountID, r.SessionGeneration = account, generation
	if router {
		if account != w.RouterProof.Account || !routerSessionMatches(identityWindow, ss) || !now.Before(w.Activity.At.Add(cfg.Freshness())) {
			return fail("router_outlet_session_changed_or_expired")
		}
		r.State, r.ConfirmationBasis, r.Confidence = "basis_present", AuthenticatedRouter, 0.95
		r.Reasons = []string{"authenticated_router_access"}
		r.SignalGroups = []string{"router_identity"}
		r.EvidenceIDs = append(r.EvidenceIDs, w.RouterProof.RoleEvidenceID, w.Activity.EventID)
		return r
	}
	if persistentNAT {
		if account != w.PersistentProof.Account || !persistentNATSessionMatches(identityWindow, ss) || !now.Before(w.Activity.At.Add(cfg.Freshness())) {
			return fail("persistent_nat_session_changed_or_expired")
		}
		r.State = "basis_present"
		r.ConfirmationBasis = w.PersistentProof.Basis
		if w.PersistentProof.Basis == PersistentRouterOUINAT {
			r.Confidence = 0.90
			r.SignalGroups = []string{"router_identity", "tls_stack", "ttl_path"}
		} else {
			r.Confidence = 0.85
			r.SignalGroups = []string{"tls_stack", "ttl_path"}
		}
		r.Reasons = []string{w.PersistentProof.Basis}
		r.EvidenceIDs = append(r.EvidenceIDs, w.Activity.EventID)
		return r
	}
	// A login count describes authentication, not devices behind an exit.
	// Re-evaluate the immutable physical evidence rather than trusting a count
	// supplied by a producer or borrowing the account's session quota.
	if w.StrongAnchor != "" {
		if w.GatewayMAC != "" {
			gatewayMAC := normalizeMACForCompare(w.GatewayMAC)
			for _, s := range ss {
				if s.IP != w.IP || s.CampusID != w.CampusID || s.AccessDomain != w.AccessDomain {
					continue
				}
				if s.State(w.To) == "active" && normalizeMACForCompare(s.MAC) != gatewayMAC {
					return fail("gateway_authentication_mac_mismatch")
				}
			}
		}
		assessment, present := AssessBehavior(w.ID, "", w, BehaviorRouterContext{}, cfg.DeviceBound())
		if !present || assessment.CoverageState != "verified" || assessment.StrongAnchor != w.StrongAnchor || assessment.DeviceLowerBound != w.DeviceLowerBound {
			return fail("shared_anchor_not_verified")
		}
		r.State, r.DeviceLowerBound, r.QuantityKnown = "basis_present", assessment.DeviceLowerBound, true
		r.Confidence, r.SignalGroups = float64(assessment.Confidence)/100, assessment.SignalGroups
		r.Reasons = []string{"confirmed_shared_observation"}
		return r
	}
	ua := diversity(w.UAOS) > 1
	ttl := ttlHostDiversity(w.TTLPaths)
	tls := diversity(w.TLSStacks) > 1
	tcp := diversity(w.TCPStacks) > 1
	device := diversity(w.DHCPProfiles) > 1
	if ua {
		r.SignalGroups = append(r.SignalGroups, "ua_os")
	}
	if ttl {
		r.SignalGroups = append(r.SignalGroups, "ttl_path")
	}
	if tls {
		r.SignalGroups = append(r.SignalGroups, "tls_stack")
	}
	if tcp {
		r.SignalGroups = append(r.SignalGroups, "tcp_stack")
	}
	if device {
		r.SignalGroups = append(r.SignalGroups, "dhcp_stack")
	}
	deviceBound := cfg.DeviceBound()
	if r.DeviceLowerBound >= deviceBound {
		r.SignalGroups = append(r.SignalGroups, "confirmed_same_exit_endpoints")
	}
	if !w.Complete {
		return fail("incomplete_shared_observation_window")
	}
	if !r.QuantityKnown {
		r.Reasons = append(r.Reasons, "shared_device_quantity_unknown")
	}

	if cfg.SkipCaptureVerification && account != "" && len(r.SignalGroups) > 0 {
		r.State = "basis_present"
		r.Confidence = 0.30
		r.Reasons = append(r.Reasons, "capture_verification_bypassed")
		return r
	}
	if ua && ttl && (tls || tcp || device) || device && ttl && (tls || tcp) || r.DeviceLowerBound >= deviceBound && (ua || ttl || device || tcp) {
		for _, group := range []struct {
			family  string
			values  []string
			diverse bool
		}{
			{"ua_os", w.UAOS, ua}, {"ttl_path", w.TTLPaths, ttl}, {"tls_stack", w.TLSStacks, tls}, {"tcp_stack", w.TCPStacks, tcp}, {"dhcp_stack", w.DHCPProfiles, device},
		} {
			if group.diverse && !w.repeatedTogether(group.family, group.values) {
				return fail("shared_features_lack_repeated_coexistence")
			}
		}
		r.State = "basis_present"
		r.Confidence = 0.70
		if r.DeviceLowerBound >= deviceBound {
			r.Confidence = 0.90
		}
		r.Reasons = append(r.Reasons, "corroborated_shared_access_basis_requires_review")
		return r
	}
	if ua || ttl || device || diversity(w.TTLPaths) > 1 {
		return fail("insufficient_independent_shared_signals")
	}
	r.State = "not_matched"
	r.Confidence = 0.70
	r.Reasons = append(r.Reasons, "no_shared_basis_in_complete_window")
	return r
}
func attributeObservationWindow(w Window, ss []policy.Session) (accountID, sessionGeneration, reason string) {
	// Check all identity validity boundaries inside the observation window. Merely
	// comparing its endpoints would miss an IP that changed owners and changed back.
	selected := []policy.Session{}
	points := []time.Time{w.From, w.To, w.LastObservedAt}
	for _, s := range ss {
		if s.IP != w.IP || s.CampusID != w.CampusID || s.AccessDomain != w.AccessDomain {
			continue
		}
		selected = append(selected, s)
		points = append(points, s.StartedAt, s.EndedAt)
		period := s.HeartbeatSeconds
		if period <= 0 {
			period = s.ReconcileSeconds
		}
		for _, at := range append(append([]time.Time{}, s.Confirmations...), s.ConfirmedAt) {
			points = append(points, at, at.Add(time.Duration(3*period)*time.Second))
		}
		for _, coverage := range s.SourceCoverage {
			points = append(points, coverage.From, coverage.To)
		}
		for _, confirmed := range s.ConfirmedRanges {
			points = append(points, confirmed.From, confirmed.To)
		}
	}
	account := ""
	generation := ""
	for _, point := range points {
		if point.Before(w.From) || point.After(w.To) {
			continue
		}
		a := policy.Attribute(selected, w.CampusID, w.AccessDomain, w.IP, point)
		if a.State != "resolved" {
			return "", "", "shared_identity_unknown_or_conflicting"
		}
		if account != "" && a.AccountID != account {
			return "", "", "shared_identity_changed_within_window"
		}
		// Bind the window to an unchanged set of authentication generations.
		// Account equality alone cannot distinguish sequential device logins.
		keys := []string{}
		for _, session := range selected {
			if session.State(point) == "active" {
				if session.ID == "" {
					return "", "", "shared_session_generation_missing"
				}
				raw, _ := json.Marshal([]string{session.ID, session.Source, session.StartedAt.UTC().Format(time.RFC3339Nano)})
				keys = append(keys, string(raw))
			}
		}
		sort.Strings(keys)
		raw, _ := json.Marshal(keys)
		current := string(raw)
		if generation != "" && generation != current {
			return "", "", "shared_session_generation_changed_within_window"
		}
		generation = current
		account = a.AccountID
	}
	if account == "" {
		return "", "", "shared_identity_unknown_or_conflicting"
	}
	return account, stableObservationID(generation), ""
}

func diversity(values []string) int {
	set := map[string]bool{}
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" && value != "unknown" {
			set[value] = true
		}
	}
	return len(set)
}

// Results must cover the account's relevant access scopes. Callers add an
// insufficient result for every scope without a complete, fresh observation.
func Input(account string, results []Result, mode string) policy.Input {
	return InputWithRecordOnly(account, results, mode, false)
}

// InputWithRecordOnly aligns shared-access policy evaluation with
// policy.Definition.Validate: observe, manual, and automatic+RecordOnly are allowed.
func InputWithRecordOnly(account string, results []Result, mode string, recordOnly bool) policy.Input {
	in := policy.Input{AccountID: account, Reasons: []string{}, EvidenceIDs: []string{}}
	if mode != "observe" && mode != "manual" && !(mode == "automatic" && recordOnly) {
		in.Reasons = []string{"shared_access_automatic_forbidden"}
		return in
	}
	negative, unknown := false, false
	seen := map[string]bool{}
	for _, r := range results {
		if r.State == "insufficient" && (r.AccountID == "" || r.AccountID == account) {
			unknown = true
		}
		if r.AccountID != account {
			continue
		}
		if r.State == "basis_present" {
			in.Known = true
			in.Violated = true
			for _, id := range r.EvidenceIDs {
				if !seen[id] {
					in.EvidenceIDs = append(in.EvidenceIDs, id)
					seen[id] = true
				}
			}
		}
		if r.State == "not_matched" {
			negative = true
		}
	}
	sort.Strings(in.EvidenceIDs)
	if in.Violated {
		in.Reasons = []string{"corroborated_shared_access_basis_requires_review"}
		return in
	}
	if negative && !unknown {
		in.Known = true
		in.Reasons = []string{"no_shared_basis_in_complete_window"}
	} else {
		in.Reasons = []string{"shared_evidence_insufficient_or_expired"}
	}
	return in
}
