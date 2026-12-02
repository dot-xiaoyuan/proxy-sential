package discovery

import (
	"errors"
	"testing"
	"time"

	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/streamlog"
)

func streamDiscoveryEvent(id, at string, ttl int) normalized.Event {
	return normalized.Event{
		SchemaVersion: "v1", EventID: id, Source: "passive", SourceEventType: "dns_sd", Type: "discovery", Timestamp: at,
		Observer: map[string]any{"sensor_id": "sensor-a", "source_id": "passive-a", "capture_scope_id": "scope-a"},
		Subject:  map[string]any{"site": "site-a", "domain": "domain-a", "ip": "10.2.3.4"},
		Payload:  map[string]any{"origin": "dns_sd", "service_type": "_ipp._tcp", "service_instance": "printer-a", "is_response": true, "ttl": ttl, "txt": "ty=HP LaserJet Pro"},
	}
}

func TestPrepareStreamDiscoveryKeepsBothReceiptsAndOneFactForRepeat(t *testing.T) {
	events := []normalized.Event{
		streamDiscoveryEvent("stream-one", "2026-10-24T10:00:00Z", 600),
		streamDiscoveryEvent("stream-two", "2026-10-24T10:00:02Z", 600),
	}
	segment := streamlog.Segment{Epoch: "fresh-1", Source: "dns-sd", Events: events, AcceptedAt: time.Date(2026, 10, 24, 10, 0, 3, 0, time.UTC)}
	prepared, err := prepareStreamDiscovery(segment)
	if err != nil || len(prepared) != 2 {
		t.Fatalf("prepare repeated observations: %+v %v", prepared, err)
	}
	if prepared[0].Receipt.Key == prepared[1].Receipt.Key || prepared[0].Fact.Device != prepared[1].Fact.Device || prepared[0].Fact.Key != prepared[1].Fact.Key || prepared[0].Fact.SemanticHash != prepared[1].Fact.SemanticHash {
		t.Fatalf("repeated observations lost distinct receipts or shared fact: %+v", prepared)
	}
	decision := mergeStreamDiscoveryFact(&prepared[0].Fact, prepared[1].Fact)
	if decision.Result != "repeat_observation" || decision.VisibleChanged || !decision.WriteFact {
		t.Fatalf("same fact caused a full visible change: %+v", decision)
	}
	if decision.EvidenceEvent != prepared[0].Fact.Event {
		t.Fatalf("first visible evidence reference missing: %+v", prepared[0].Fact)
	}
	prepared[1].Fact.EvidenceEvent = decision.EvidenceEvent
	at := time.Date(2026, 10, 24, 10, 0, 3, 0, time.UTC)
	firstState, err := buildStreamDiscoveryState("fresh-1", prepared[0].Fact.Device, []streamDiscoveryFact{prepared[0].Fact}, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	secondState, err := buildStreamDiscoveryState("fresh-1", prepared[1].Fact.Device, []streamDiscoveryFact{prepared[1].Fact}, &firstState, at)
	if err != nil {
		t.Fatal(err)
	}
	firstEvidence := streamClassificationEvidence(firstState.Document)
	secondEvidence := streamClassificationEvidence(secondState.Document)
	if len(firstEvidence) != 1 || len(secondEvidence) != 1 || firstEvidence[0] != secondEvidence[0] {
		t.Fatalf("repeat changed visible evidence: %v -> %v", firstEvidence, secondEvidence)
	}
}

func TestARPRequestFactCannotReplaceReplyBinding(t *testing.T) {
	now := time.Date(2026, 11, 2, 10, 0, 4, 0, time.UTC)
	events := []normalized.Event{
		arpCaptureEvent("request-1", "2026-11-02T10:00:00Z", "10.2.3.4", "02:00:00:00:00:04", "request", 600),
		arpCaptureEvent("reply", "2026-11-02T10:00:01Z", "10.2.3.4", "02:00:00:00:00:04", "reply", 600),
		arpCaptureEvent("request-2", "2026-11-02T10:00:02Z", "10.2.3.4", "02:00:00:00:00:04", "request", 600),
		arpCaptureEvent("conflict", "2026-11-02T10:00:03Z", "10.2.3.4", "02:00:00:00:00:05", "reply", 600),
	}
	prepared, err := prepareStreamDiscovery(streamlog.Segment{Epoch: "fresh", Source: "passive-discovery", AcceptedAt: now, Events: events})
	if err != nil || len(prepared) != len(events) {
		t.Fatalf("prepare ARP: %+v %v", prepared, err)
	}
	request, reply, repeat, conflict := prepared[0].Fact, prepared[1].Fact, prepared[2].Fact, prepared[3].Fact
	legacyReplyKey := contentHash([]string{reply.Source, reply.Protocol, "", reply.IP, ""})
	if request.Key == reply.Key || reply.Key != legacyReplyKey || repeat.Key != request.Key || conflict.Key != reply.Key {
		t.Fatalf("request/reply fact keys: %s %s %s %s", request.Key, reply.Key, repeat.Key, conflict.Key)
	}
	if decision := mergeStreamDiscoveryFact(&request, repeat); decision.Result != "repeat_observation" || decision.VisibleChanged {
		t.Fatalf("request repeat became a change: %+v", decision)
	}
	if decision := mergeStreamDiscoveryFact(&reply, conflict); decision.Result != "corrected" || !decision.VisibleChanged {
		t.Fatalf("reply MAC conflict disappeared: %+v", decision)
	}
	state, err := buildStreamDiscoveryState("fresh", reply.Device, []streamDiscoveryFact{reply, repeat}, nil, now)
	if err != nil || state.Document["mac"] != reply.MAC || state.Document["primary_ip"] != reply.IP {
		t.Fatalf("request displaced reply binding: %+v %v", state.Document, err)
	}
}

func TestDHCPRequestProjectsMACCluesWithoutLeaseOrStrongClassification(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	event := normalized.Event{
		SchemaVersion: "v1", EventID: "request-only", Source: "zeek", SourceEventType: "dhcp", Type: "device", Timestamp: now.Format(time.RFC3339),
		Observer: map[string]any{"sensor_id": "sensor-a", "capture_scope_id": "scope-a"},
		Subject:  map[string]any{"site": "site-a", "domain": "domain-a", "vlan": "120", "mac": "02:00:00:00:00:10"},
		Payload:  map[string]any{"msg_types": "REQUEST", "request_only": true, "requested_addr": "192.168.1.12", "hostname": "DESKTOP-LAB", "vendor_class": "MSFT 5.0", "requested_options": "1,3,6,15"},
	}
	prepared, err := prepareStreamDiscovery(streamlog.Segment{Epoch: "fresh", Source: "zeek-dhcp-binding", AcceptedAt: now, Events: []normalized.Event{event}})
	if err != nil || len(prepared) != 1 || !prepared[0].Parsed {
		t.Fatalf("request did not project: %+v, %v", prepared, err)
	}
	fact := prepared[0].Fact
	if fact.IP != "" || fact.AddressBinding || fact.MAC != "02:00:00:00:00:10" || fact.RecognitionFields["dhcp_vendor_class"] != "MSFT 5.0" || fact.RecognitionFields["dhcp_requested_options"] != "1,3,6,15" || fact.CandidateType != "" || !fact.ValidUntil.Equal(fact.Observed.Add(24*time.Hour)) {
		t.Fatalf("request gained a lease or lost clues: %+v", fact)
	}
}

func TestStreamDiscoveryFactHandlesLateCorrectionAndWithdrawal(t *testing.T) {
	base := streamDiscoveryEvent("base", "2026-10-24T10:00:00Z", 600)
	newer := streamDiscoveryEvent("newer", "2026-10-24T10:00:10Z", 600)
	withdrawn := streamDiscoveryEvent("withdrawn", "2026-10-24T10:00:11Z", 0)
	prepared, err := prepareStreamDiscovery(streamlog.Segment{Epoch: "fresh", Source: "dns-sd", AcceptedAt: time.Now().UTC(), Events: []normalized.Event{base, newer, withdrawn}})
	if err != nil {
		t.Fatal(err)
	}
	if decision := mergeStreamDiscoveryFact(&prepared[1].Fact, prepared[0].Fact); decision.Result != "late_history" || decision.WriteFact {
		t.Fatalf("late fact overwrote current: %+v", decision)
	}
	if decision := mergeStreamDiscoveryFact(&prepared[1].Fact, prepared[2].Fact); decision.Result != "withdrawn" || !decision.VisibleChanged {
		t.Fatalf("newer withdrawal did not retract: %+v", decision)
	}
	corrected := newer
	corrected.EventID = "newer-correction"
	corrected.Timestamp = "2026-10-24T10:00:12Z"
	corrected.Payload["txt"] = "ty=HP Color LaserJet"
	more, err := prepareStreamDiscovery(streamlog.Segment{Epoch: "fresh", Source: "dns-sd", AcceptedAt: time.Now().UTC(), Events: []normalized.Event{corrected}})
	if err != nil {
		t.Fatal(err)
	}
	if decision := mergeStreamDiscoveryFact(&prepared[1].Fact, more[0].Fact); decision.Result != "corrected" || !decision.VisibleChanged {
		t.Fatalf("content correction disappeared: %+v", decision)
	}
}

func TestRecognitionWakeOnlyTracksFactsWithProductFields(t *testing.T) {
	changed := map[string]bool{}
	previous := streamDiscoveryFact{MAC: "02:00:00:00:00:01"}
	next := streamDiscoveryFact{MAC: "02:00:00:00:00:02"}
	addRecognitionDirtyMACs(changed, &previous, next)
	if len(changed) != 0 {
		t.Fatalf("association-only fact woke recognition: %v", changed)
	}
	next.RecognitionFields = map[string]string{"ssdp_model": "AX55"}
	addRecognitionDirtyMACs(changed, &previous, next)
	if len(changed) != 1 || !changed[next.MAC] {
		t.Fatalf("new product field did not wake its endpoint: %v", changed)
	}
	changed = map[string]bool{}
	previous.RecognitionFields = map[string]string{"ssdp_model": "AX55"}
	next.RecognitionFields = nil
	addRecognitionDirtyMACs(changed, &previous, next)
	if len(changed) != 1 || !changed[previous.MAC] {
		t.Fatalf("withdrawn product field did not wake its previous endpoint: %v", changed)
	}
}

func TestRecognitionWakeIncludesScopedIPProductsAndBindingChanges(t *testing.T) {
	dirty := newStreamRecognitionDirty()
	product := streamDiscoveryFact{IP: "10.2.3.4", Sensor: "s", Site: "site", Domain: "access", VLAN: "992", Interface: "bond0", RecognitionFields: map[string]string{"dns_sd_model": "Mac14,15"}}
	dirty.add(nil, product)
	if len(dirty.ips) != 1 || len(dirty.macs) != 0 {
		t.Fatalf("IP-only product was lost: %+v", dirty)
	}
	old := product
	old.Protocol, old.MAC, old.AddressBinding, old.RecognitionFields = "dhcp", "02:00:00:00:00:01", true, nil
	next := old
	next.MAC, next.Withdrawn, next.AddressBinding = "02:00:00:00:00:02", true, false
	dirty.add(&old, next)
	if len(dirty.ips) != 1 || !dirty.macs[old.MAC] || !dirty.macs[next.MAC] {
		t.Fatalf("reassignment/withdrawal lost an affected endpoint: %+v", dirty)
	}
	other := product
	other.VLAN = "993"
	dirty.add(nil, other)
	if len(dirty.ips) != 2 {
		t.Fatalf("VLAN scopes collapsed: %+v", dirty)
	}
}

func TestPrepareStreamDiscoveryRejectsSameKeyDifferentContent(t *testing.T) {
	one := streamDiscoveryEvent("same", "2026-10-24T10:00:00Z", 600)
	two := streamDiscoveryEvent("same", "2026-10-24T10:00:00Z", 600)
	two.Payload["txt"] = "ty=other"
	_, err := prepareStreamDiscovery(streamlog.Segment{Epoch: "fresh", Source: "dns-sd", AcceptedAt: time.Now().UTC(), Events: []normalized.Event{one, two}})
	if !errors.Is(err, streamlog.ErrContentConflict) {
		t.Fatalf("same position content conflict was accepted: %v", err)
	}
}

func TestPrepareStreamDiscoverySkipsUnselectedSignalsInMixedSegment(t *testing.T) {
	selected := streamDiscoveryEvent("selected", "2026-10-25T09:00:00Z", 600)
	selected.Type = "device"
	selected.SourceEventType = "ssdp"
	selected.Payload["is_response"] = true
	unselected := streamDiscoveryEvent("coverage", "2026-10-25T09:00:01Z", 600)
	unselected.Type = "device"
	unselected.SourceEventType = "capture_coverage"
	segment := streamlog.Segment{Epoch: "fresh", Source: "device-signals", AcceptedAt: time.Now().UTC(), Events: []normalized.Event{selected, unselected}}
	prepared, err := prepareStreamDiscovery(segment)
	if err != nil || len(prepared) != 1 || prepared[0].Receipt.Key != "fresh:selected" {
		t.Fatalf("mixed segment must project only selected discovery evidence: %+v %v", prepared, err)
	}
}

func TestPrepareStreamDiscoveryProjectsSidecarSSDPAnnouncement(t *testing.T) {
	event := normalized.Event{SchemaVersion: "v1", EventID: "ssdp-one", Source: "packet-sidecar", SourceEventType: "ssdp", Type: "device", Timestamp: "2026-10-25T10:00:00Z",
		Observer: map[string]any{"sensor_id": "sensor-a", "capture_scope_id": "scope-a", "interface": "bond0"},
		Subject:  map[string]any{"campus_id": "site-a", "ip": "10.2.3.4"},
		Payload:  map[string]any{"access_domain": "bond0", "nt": "urn:schemas-upnp-org:device:InternetGatewayDevice:1", "usn": "uuid:router::urn:schemas-upnp-org:device:InternetGatewayDevice:1"}}
	prepared, err := prepareStreamDiscovery(streamlog.Segment{Epoch: "fresh", Source: "device-signals", AcceptedAt: time.Now().UTC(), Events: []normalized.Event{event}})
	if err != nil || len(prepared) != 1 || !prepared[0].HasFact || prepared[0].Receipt.Result != "applied" || prepared[0].Fact.Protocol != "ssdp" || prepared[0].Fact.DeviceType != "gateway" {
		t.Fatalf("sidecar SSDP announcement lost: %+v %v", prepared, err)
	}
}

func TestPrepareStreamDiscoveryProjectsIEEE1905TopologyAsAccessPoint(t *testing.T) {
	event := normalized.Event{SchemaVersion: "v1", EventID: "topo-one", Source: "packet-sidecar", SourceEventType: "ieee1905_topology", Type: "device", Timestamp: "2026-11-20T06:25:00Z",
		Observer: map[string]any{"sensor_id": "sensor-a", "capture_scope_id": "scope-a", "interface": "bond0"},
		Subject:  map[string]any{"campus_id": "site-a", "mac": "f4:fc:49:75:16:f6"},
		Payload:  map[string]any{"access_domain": "bond0", "origin": "ieee1905", "al_mac": "f4:fc:49:75:16:f6"}}
	prepared, err := prepareStreamDiscovery(streamlog.Segment{Epoch: "fresh", Source: "device-signals", AcceptedAt: time.Now().UTC(), Events: []normalized.Event{event}})
	if err != nil || len(prepared) != 1 || !prepared[0].HasFact || prepared[0].Fact.Protocol != "ieee1905_topology" || prepared[0].Fact.DeviceType != "access_point" || prepared[0].Fact.MAC != "f4:fc:49:75:16:f6" {
		t.Fatalf("IEEE1905 topology was not a router clue: %+v %v", prepared, err)
	}
}

func TestPrepareStreamDiscoveryProjectsIEEE1905ClientAndWithdrawal(t *testing.T) {
	base := normalized.Event{SchemaVersion: "v1", EventID: "assoc-one", Source: "packet-sidecar", SourceEventType: "ieee1905_client_association", Type: "device", Timestamp: "2026-10-25T10:00:00Z",
		Observer: map[string]any{"sensor_id": "sensor-a", "capture_scope_id": "scope-a", "interface": "bond0"},
		Subject:  map[string]any{"campus_id": "site-a", "mac": "f4:fc:49:75:16:f6"},
		Payload:  map[string]any{"access_domain": "bond0", "client_mac": "60:7e:a4:78:95:f3", "association_state": "joined", "bssid": "f4:fc:49:75:16:f6"}}
	left := base
	left.EventID = "assoc-two"
	left.Timestamp = "2026-10-25T10:00:01Z"
	left.Payload = map[string]any{"access_domain": "bond0", "client_mac": "60:7e:a4:78:95:f3", "association_state": "left", "bssid": "f4:fc:49:75:16:f6"}
	prepared, err := prepareStreamDiscovery(streamlog.Segment{Epoch: "fresh", Source: "device-signals", AcceptedAt: time.Now().UTC(), Events: []normalized.Event{base, left}})
	if err != nil || len(prepared) != 2 || !prepared[0].HasFact || !prepared[1].HasFact || prepared[0].Fact.MAC != "60:7e:a4:78:95:f3" || prepared[0].Fact.Device != prepared[1].Fact.Device || !prepared[1].Fact.Withdrawn {
		t.Fatalf("IEEE1905 client association semantics lost: %+v %v", prepared, err)
	}
}
