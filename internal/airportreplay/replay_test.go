package airportreplay

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"proxy-sentinel/internal/adapter/suricata"
	"proxy-sentinel/internal/adapter/zeek"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/proxyprotocol"
)

func TestAirportSyntheticReplay(t *testing.T) {
	catalog, events := example(t)
	truthFile, err := os.Open("../../examples/airport-replay/truth.json")
	if err != nil {
		t.Fatal(err)
	}
	defer truthFile.Close()
	truth, err := LoadTruth(truthFile)
	if err != nil {
		t.Fatal(err)
	}
	report := runEvents(t, catalog, proxyprotocol.Config{}, events...)
	validation := Validate(report, truth)
	if len(report.Findings) != 11 || len(report.Contacts) != 3 || validation.SampleKind != "synthetic" ||
		validation.Totals != (Counts{Examples: 11, Correct: 11}) || len(validation.ByProvider) != 2 {
		t.Fatalf("unexpected fixture result: %+v, contacts %d", validation, len(report.Contacts))
	}
	want := map[string]string{
		"shared-node": "conflicting_node_providers", "expired-node": "outside_node_validity",
		"one-way-node": "missing_bidirectional_connection", "website-only": "provider_domain_observation",
		"subscription-only": "provider_domain_observation",
	}
	for _, item := range report.Findings {
		if expected, ok := want[item.Connection.ID]; ok && item.Reason != expected {
			t.Errorf("%s reason = %q, want %q", item.Connection.ID, item.Reason, expected)
		}
	}
}

func TestAirportReplayRejectsPartialEvidence(t *testing.T) {
	catalog, events := example(t)
	sni, flow := events[0], events[1]
	t.Run("collector epochs never combine", func(t *testing.T) {
		other := flow
		other.Observer = maps.Clone(flow.Observer)
		other.Observer["collector_instance_id"] = "other-epoch"
		report := runEvents(t, catalog, proxyprotocol.Config{}, other, sni, sni)
		if len(report.Findings) != 2 || report.Duplicates != 1 {
			t.Fatalf("unexpected scope match: %+v", report)
		}
		for _, item := range report.Findings {
			if item.ProviderID != "" {
				t.Fatalf("cross-epoch attribution: %+v", item)
			}
		}
	})
	t.Run("shared for part of the connection", func(t *testing.T) {
		shared := catalog
		shared.Indicators = append([]Indicator{}, catalog.Indicators...)
		for _, entry := range catalog.Indicators {
			if entry.Host == "relay.a.example" {
				entry.ID, entry.ProviderID = "late-other-owner", "airport-b"
				entry.ValidFrom = time.Date(2026, 11, 26, 3, 0, 3, 0, time.UTC)
				shared.Indicators = append(shared.Indicators, entry)
				break
			}
		}
		report := runEvents(t, shared, proxyprotocol.Config{}, flow, sni)
		if got := report.Findings[0]; got.Reason != "conflicting_node_providers" || got.ProviderID != "" {
			t.Fatalf("overlap attributed to one provider: %+v", got)
		}
	})
	t.Run("one packet and reset", func(t *testing.T) {
		refused := flow
		refused.Flow = maps.Clone(flow.Flow)
		refused.Flow["pkts_toserver"], refused.Flow["pkts_toclient"] = 1, 1
		report := runEvents(t, catalog, proxyprotocol.Config{}, sni, refused)
		if got := report.Findings[0]; got.Reason != "missing_bidirectional_connection" || got.ProviderID != "" {
			t.Fatalf("refused TCP connection attributed: %+v", got)
		}
	})
	t.Run("conflicting event duplicates are errors", func(t *testing.T) {
		changed := sni
		changed.Payload = maps.Clone(sni.Payload)
		changed.Payload["sni"] = "elsewhere.example"
		var input bytes.Buffer
		en := json.NewEncoder(&input)
		if err := en.Encode(sni); err != nil {
			t.Fatal(err)
		}
		if err := en.Encode(changed); err != nil {
			t.Fatal(err)
		}
		if _, err := Analyze(&input, catalog, proxyprotocol.Config{}); err == nil || !strings.Contains(err.Error(), "conflicting duplicate") {
			t.Fatalf("got %v, want conflicting duplicate", err)
		}
	})
}

func TestAirportReplaySuricataTrustedTransaction(t *testing.T) {
	from, until := time.Unix(1700000000, 0).UTC(), time.Unix(1800000000, 0).UTC()
	producer := proxyprotocol.Producer{SensorID: "demo", Source: "suricata", InstanceID: "demo-boot", CampusID: "demo-campus", AccessDomain: "demo-access", ParserID: "sentinel-suricata-http", ParserVersion: "1", Key: strings.Repeat("x", 32), ValidFrom: from, ValidUntil: until}
	scope := &normalized.CaptureScope{SensorID: producer.SensorID, CollectorInstanceID: producer.InstanceID, CampusID: producer.CampusID, AccessDomain: producer.AccessDomain, ValidFrom: from, ValidUntil: until}
	config := proxyprotocol.Config{Version: "test", Producers: []proxyprotocol.Producer{producer}}
	catalog := Catalog{Version: "test", Providers: []Provider{{ID: "demo-provider", Name: "Demo"}}, Indicators: []Indicator{{ID: "demo-node", ProviderID: "demo-provider", Role: RoleNode, IP: "203.0.113.8", Port: 3128, Transport: "tcp", Dedicated: true, ValidFrom: from, ValidUntil: until}}}
	raw := `{"timestamp":"2026-11-26T03:00:00Z","flow_id":1,"tx_id":0,"event_type":"http","src_ip":"10.0.0.20","src_port":40500,"dest_ip":"203.0.113.8","dest_port":3128,"proto":"TCP","http":{"hostname":"www.target.example","http_method":"CONNECT","status":200}}
{"timestamp":"2026-11-26T03:00:02Z","flow_id":1,"event_type":"flow","src_ip":"10.0.0.20","src_port":40500,"dest_ip":"203.0.113.8","dest_port":3128,"proto":"TCP","flow":{"pkts_toserver":5,"pkts_toclient":4,"bytes_toserver":450,"bytes_toclient":560,"state":"closed"}}`
	var normalizedOutput bytes.Buffer
	stats, err := suricata.Convert(strings.NewReader(raw), &normalizedOutput, suricata.Options{SensorID: producer.SensorID, CollectorInstanceID: producer.InstanceID, CaptureScope: scope, ProxyProducer: &producer})
	if err != nil || stats.Emitted != 3 {
		t.Fatalf("adapter result: %+v, %v", stats, err)
	}
	var events []normalized.Event
	decoder := json.NewDecoder(&normalizedOutput)
	for range 3 {
		var event normalized.Event
		if err := decoder.Decode(&event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	if result := runEvents(t, catalog, config, events...); len(result.Findings) != 1 || result.Findings[0].Status != statusProxy || result.Findings[0].Protocol != "http_connect" {
		t.Fatalf("trusted transaction failed: %+v", result)
	}
	if result := runEvents(t, catalog, proxyprotocol.Config{}, events...); len(result.Findings) != 1 || result.Findings[0].Status != statusNode {
		t.Fatalf("unsigned transaction promoted: %+v", result)
	}
	transaction := &events[1]
	transaction.Flow["dst_ip"] = "203.0.113.19"
	if err := proxyprotocol.Sign(transaction, producer); err != nil {
		t.Fatal(err)
	}
	if result := runEvents(t, catalog, config, events...); len(result.Findings) != 1 || result.Findings[0].Status != statusNode {
		t.Fatalf("transaction on another peer promoted: %+v", result)
	}
}

func TestAirportReplayZeekTrustedTransaction(t *testing.T) {
	from, until := time.Unix(1700000000, 0).UTC(), time.Unix(1800000000, 0).UTC()
	producer := proxyprotocol.Producer{SensorID: "demo", Source: "zeek", InstanceID: "demo-boot", CampusID: "demo-campus", AccessDomain: "demo-access", ParserID: "sentinel-zeek-proxy", ParserVersion: "1", Key: strings.Repeat("y", 32), ValidFrom: from, ValidUntil: until}
	scope := &normalized.CaptureScope{SensorID: producer.SensorID, CollectorInstanceID: producer.InstanceID, CampusID: producer.CampusID, AccessDomain: producer.AccessDomain, ValidFrom: from, ValidUntil: until}
	config := proxyprotocol.Config{Version: "test", Producers: []proxyprotocol.Producer{producer}}
	catalog := Catalog{Version: "test", Providers: []Provider{{ID: "demo-provider", Name: "Demo"}}, Indicators: []Indicator{{ID: "demo-node", ProviderID: "demo-provider", Role: RoleNode, IP: "203.0.113.8", Port: 1080, Transport: "tcp", Dedicated: true, ValidFrom: from, ValidUntil: until}}}
	connections := `{"ts":"2026-11-26T03:00:00Z","uid":"conn1","id.orig_h":"10.0.0.20","id.orig_p":40500,"id.resp_h":"203.0.113.8","id.resp_p":1080,"proto":"tcp","orig_bytes":50,"resp_bytes":80,"conn_state":"SF"}`
	transaction := `{"ts":"2026-11-26T03:00:01Z","uid":"conn1","id.orig_h":"10.0.0.20","id.resp_h":"203.0.113.8","protocol":"socks5","transaction_id":"1","request_at":"2026-11-26T03:00:00.1Z","response_at":"2026-11-26T03:00:00.9Z","version":5,"command":1,"reply":0}`
	var stream bytes.Buffer
	stats, err := zeek.Convert(strings.NewReader(connections), &stream, zeek.Options{SensorID: producer.SensorID, CollectorInstanceID: producer.InstanceID, LogKind: "conn", CaptureScope: scope})
	if err != nil || stats.Emitted != 1 {
		t.Fatalf("conn adapter result: %+v, %v", stats, err)
	}
	stats, err = zeek.Convert(strings.NewReader(transaction), &stream, zeek.Options{SensorID: producer.SensorID, CollectorInstanceID: producer.InstanceID, LogKind: "proxy", ProxyProducer: &producer})
	if err != nil || stats.Emitted != 1 {
		t.Fatalf("proxy adapter result: %+v, %v", stats, err)
	}
	report, err := Analyze(&stream, catalog, config)
	if err != nil || len(report.Findings) != 1 || report.Findings[0].Status != statusProxy || report.Findings[0].Protocol != "socks5" {
		t.Fatalf("Zeek connection and transaction failed to link: %+v, %v", report, err)
	}
}

func example(t *testing.T) (Catalog, []normalized.Event) {
	t.Helper()
	file, err := os.Open("../../examples/airport-replay/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	catalog, err := LoadCatalog(file)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../examples/airport-replay/events.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	var events []normalized.Event
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var event normalized.Event
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	return catalog, events
}

func runEvents(t *testing.T, catalog Catalog, config proxyprotocol.Config, events ...normalized.Event) Report {
	t.Helper()
	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			t.Fatal(err)
		}
	}
	report, err := Analyze(&data, catalog, config)
	if err != nil {
		t.Fatal(err)
	}
	return report
}
