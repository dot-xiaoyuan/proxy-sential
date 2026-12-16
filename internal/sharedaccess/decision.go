package sharedaccess

import (
	"encoding/json"
	"proxy-sentinel/internal/policy"
	"strconv"
	"time"
)

type ObservationDecision struct {
	CaseID            string                 `json:"case_id,omitempty"`
	Exemption         *policy.WhitelistEntry `json:"whitelist_match,omitempty"`
	IdentityEvidence  []policy.Session       `json:"identity_evidence,omitempty"`
	DecisionID        string                 `json:"decision_id"`
	ExecutionID       string                 `json:"execution_id"`
	PolicyID          string                 `json:"policy_id"`
	PolicyRevision    int                    `json:"policy_revision"`
	Trigger           string                 `json:"trigger"`
	ObservationID     string                 `json:"observation_id"`
	EvidenceVersion   string                 `json:"evidence_version"`
	AccountID         string                 `json:"account_id"`
	IP                string                 `json:"ip"`
	CampusID          string                 `json:"campus_id"`
	AccessDomain      string                 `json:"access_domain"`
	SessionGeneration string                 `json:"session_generation"`
	Mode              string                 `json:"mode"`
	PlannedAction     string                 `json:"planned_action"`
	DeliveryStatus    string                 `json:"delivery_status"`
	Result            string                 `json:"result"`
	Known             bool                   `json:"known"`
	Violated          bool                   `json:"violated"`
	EvaluatedAt       time.Time              `json:"evaluated_at"`
	EvidenceExpiresAt time.Time              `json:"evidence_expires_at"`
	CooldownSeconds   int                    `json:"cooldown_seconds"`
	Reasons           []string               `json:"reasons"`
	Evidence          Window                 `json:"evidence"`
	Attribution       Result                 `json:"attribution"`
}

// ObservationExpiresAt anchors a router or persistent NAT window to the packet proving outlet activity.
func (w Window) ObservationExpiresAt(cfg Config) time.Time {
	if w.HasRouterProof() || w.HasPersistentNATProof() {
		return w.Activity.At.Add(cfg.Freshness())
	}
	return w.LastObservedAt.Add(cfg.Freshness())
}

func NewObservationDecision(w Window, r Result, cfg Config, now time.Time) ObservationDecision {
	p := ObservationPolicy()
	state := "insufficient"
	// Keep the persisted policy decision safe even if an old caller passes a
	// bypassed evaluation result. A record-only action is still a violation
	// record and therefore needs independently verified sharing evidence.
	router := r.ConfirmationBasis == AuthenticatedRouter && w.HasRouterProof() && r.AccountID == w.RouterProof.Account && r.SessionGeneration != ""
	persistent := IsPersistentNATBasis(r.ConfirmationBasis) && w.HasPersistentNATProof() && r.AccountID == w.PersistentProof.Account && r.SessionGeneration != ""
	multiple := w.StrongAnchor == "ieee1905_association" && w.Complete && w.CoverageVerified && w.DeviceLowerBound >= max(2, cfg.DeviceBound()) && len(w.Conflicts) == 0
	if r.State == "basis_present" && r.AccountID != "" && (router || persistent || multiple) {
		state = "matched"
	} else if r.State == "basis_present" {
		r.State = "insufficient"
		r.Reasons = append(r.Reasons, "confirmed_shared_observation_required")
	}
	expires := w.ObservationExpiresAt(cfg)
	if w.LastObservedAt.IsZero() || !now.Before(expires) {
		state = "expired"
		r.Reasons = []string{"shared_evidence_expired"}
	}
	version := policy.StableID(w.ID, cfg.ID(), w.RuleVersion, BehaviorRuleVersion)
	// Evidence version changes are audited. Retries and polls keep the same key.
	base := []string{p.ID, strconv.Itoa(p.Revision), r.AccountID, w.CampusID, w.AccessDomain, r.SessionGeneration, version}
	id := policy.StableID(base...)
	execution := ""
	if state == "matched" {
		execution = "shared-observe-" + id
	}
	detail, _ := json.Marshal(r.Reasons)
	id = policy.StableID(id, state, string(detail))
	deliveryStatus := "not_sent"
	if p.RecordOnly {
		deliveryStatus = "record_only"
	}
	return ObservationDecision{DecisionID: id, ExecutionID: execution, PolicyID: p.ID, PolicyRevision: p.Revision, Trigger: "shared_access", ObservationID: w.ID, EvidenceVersion: version, AccountID: r.AccountID, IP: w.IP, CampusID: w.CampusID, AccessDomain: w.AccessDomain, SessionGeneration: r.SessionGeneration, Mode: p.Mode, PlannedAction: "disconnect", DeliveryStatus: deliveryStatus, Result: state, Known: state == "matched", Violated: state == "matched", EvaluatedAt: now, EvidenceExpiresAt: expires, CooldownSeconds: cfg.FreshnessSeconds, Reasons: r.Reasons, Evidence: w, Attribution: r}
}
