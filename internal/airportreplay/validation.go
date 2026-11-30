package airportreplay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

type Truth struct {
	Version    string      `json:"version"`
	SampleKind string      `json:"sample_kind"`
	Cases      []TruthCase `json:"cases"`
}

type TruthCase struct {
	ID         string     `json:"id"`
	Connection Connection `json:"connection"`
	ProviderID string     `json:"expected_provider_id,omitempty"`
	ProxyUse   bool       `json:"expected_proxy_use,omitempty"`
}

type Counts struct {
	Examples          int `json:"examples"`
	Correct           int `json:"correct"`
	Wrong             int `json:"wrong"`
	Unattributed      int `json:"unattributed"`
	Missing           int `json:"missing_connections"`
	FalseAttributions int `json:"false_attributions"`
	ProxyUseConfirmed int `json:"proxy_use_confirmed"`
	FalseProxyUse     int `json:"false_proxy_use"`
}

type ProviderCounts struct {
	ProviderID string `json:"provider_id"`
	Counts
}

type Judgment struct {
	CaseID             string `json:"case_id"`
	ExpectedProviderID string `json:"expected_provider_id,omitempty"`
	ObservedProviderID string `json:"observed_provider_id,omitempty"`
	Result             string `json:"result"`
	EvidenceReason     string `json:"evidence_reason,omitempty"`
	ExpectedProxyUse   bool   `json:"expected_proxy_use"`
	ConfirmedProxyUse  bool   `json:"confirmed_proxy_use"`
}

type Validation struct {
	TruthVersion string           `json:"truth_version"`
	SampleKind   string           `json:"sample_kind"`
	Totals       Counts           `json:"totals"`
	ByProvider   []ProviderCounts `json:"by_provider"`
	Negatives    Counts           `json:"negative_cases"`
	Judgments    []Judgment       `json:"judgments"`
}

func LoadTruth(r io.Reader) (Truth, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxCatalogBytes+1))
	if err != nil {
		return Truth{}, fmt.Errorf("read replay truth: %w", err)
	}
	if len(data) > maxCatalogBytes {
		return Truth{}, fmt.Errorf("replay truth exceeds %d bytes", maxCatalogBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var truth Truth
	if err := decoder.Decode(&truth); err != nil {
		return Truth{}, fmt.Errorf("decode replay truth: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return Truth{}, fmt.Errorf("replay truth must contain one JSON document")
	}
	if !catalogID.MatchString(truth.Version) || (truth.SampleKind != "synthetic" && truth.SampleKind != "authorized") || len(truth.Cases) == 0 {
		return Truth{}, fmt.Errorf("replay truth requires version, sample_kind (synthetic or authorized) and cases")
	}
	seenIDs := make(map[string]bool, len(truth.Cases))
	seenConnections := make(map[Connection]bool, len(truth.Cases))
	for index, label := range truth.Cases {
		if !catalogID.MatchString(label.ID) || !label.Connection.complete() || (label.ProviderID != "" && !catalogID.MatchString(label.ProviderID)) {
			return Truth{}, fmt.Errorf("invalid replay truth case %d", index+1)
		}
		for _, field := range label.Connection.fields() {
			if field != strings.TrimSpace(field) || len(field) > 256 {
				return Truth{}, fmt.Errorf("invalid replay truth connection in case %d", index+1)
			}
		}
		if seenIDs[label.ID] || seenConnections[label.Connection] {
			return Truth{}, fmt.Errorf("duplicate replay truth case or connection at case %d", index+1)
		}
		seenIDs[label.ID], seenConnections[label.Connection] = true, true
	}
	return truth, nil
}

// Validate compares named-provider and confirmed-proxy results with labels
// after all traffic matching has completed. A missing flow cannot pass a test.
func Validate(report Report, truth Truth) Validation {
	validation := Validation{TruthVersion: truth.Version, SampleKind: truth.SampleKind, ByProvider: []ProviderCounts{}, Judgments: []Judgment{}}
	findings := make(map[Connection]Finding, len(report.Findings))
	for _, finding := range report.Findings {
		findings[finding.Connection] = finding
	}
	byProvider := map[string]*Counts{}
	for _, label := range truth.Cases {
		finding, found := findings[label.Connection]
		judgment := Judgment{
			CaseID: label.ID, ExpectedProviderID: label.ProviderID, ObservedProviderID: finding.ProviderID,
			EvidenceReason: finding.Reason, ExpectedProxyUse: label.ProxyUse, ConfirmedProxyUse: finding.Status == statusProxy,
		}
		switch {
		case !found:
			judgment.Result = "missing_connection"
		case finding.ProviderID == label.ProviderID:
			judgment.Result = "correct"
		case finding.ProviderID == "":
			judgment.Result = "unattributed"
		default:
			judgment.Result = "wrong"
		}
		validation.Totals.add(judgment)
		if label.ProviderID == "" {
			validation.Negatives.add(judgment)
		} else {
			if byProvider[label.ProviderID] == nil {
				byProvider[label.ProviderID] = &Counts{}
			}
			byProvider[label.ProviderID].add(judgment)
		}
		validation.Judgments = append(validation.Judgments, judgment)
	}
	for provider, counts := range byProvider {
		validation.ByProvider = append(validation.ByProvider, ProviderCounts{provider, *counts})
	}
	slices.SortFunc(validation.ByProvider, func(a, b ProviderCounts) int { return strings.Compare(a.ProviderID, b.ProviderID) })
	return validation
}

func (c *Counts) add(j Judgment) {
	c.Examples++
	switch j.Result {
	case "correct":
		c.Correct++
	case "wrong":
		c.Wrong++
		if j.ExpectedProviderID == "" {
			c.FalseAttributions++
		}
	case "unattributed":
		c.Unattributed++
	case "missing_connection":
		c.Missing++
	}
	if j.ConfirmedProxyUse {
		c.ProxyUseConfirmed++
		if !j.ExpectedProxyUse {
			c.FalseProxyUse++
		}
	}
}
