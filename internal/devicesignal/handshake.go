package devicesignal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/sharedaccess"
)

// handshakeObservation is what one client packet reveals about the device that sent it:
// a TLS ClientHello server name and ALPN, or an HTTP request's Host and User-Agent. Only
// the header fields are read; bodies and application data are never retained.
type handshakeObservation struct {
	ClientOuterVLAN uint16
	ClientVLAN      uint16
	ClientTTL       uint8
	JA3             string
	JA4             string
	EventID         string
	ObservedAt      time.Time
	DestinationPort uint16
	Truncated       bool
	IP              netip.Addr
	MAC             [6]byte
	SNI             string
	ALPN            string
	Host            string
	UserAgent       string
}

// maxHandshakeValues bounds the distinct values kept per (device, bucket).
const maxHandshakeValues = 8

type handshakeFrameDisposition uint8

const (
	handshakeUnlocated handshakeFrameDisposition = iota
	handshakeExcluded
	handshakeObserved
)

// classifyHandshakeFrame retains the subject of a clipped candidate whenever
// the link, IP and TCP headers identify it. Partial candidates never supply
// fingerprint samples. A proven non-candidate does not imply evidence loss.
func classifyHandshakeFrame(frame []byte) (handshakeObservation, handshakeFrameDisposition) {
	ethernet, ok := parseEthernetFrame(frame)
	if !ok || ethernet.etherType != 0x0800 {
		return handshakeObservation{}, handshakeUnlocated
	}
	ip := ethernet.payload
	if len(ip) < 16 || ip[0]>>4 != 4 {
		return handshakeObservation{}, handshakeUnlocated
	}
	subject := handshakeObservation{IP: netip.AddrFrom4([4]byte(ip[12:16])), MAC: ethernet.source}
	if len(ip) < 20 || ip[9] != 6 {
		return subject, handshakeUnlocated
	}
	ihl := int(ip[0]&0xf) * 4
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if ihl < 20 || min(total, len(ip)) < ihl+20 || binary.BigEndian.Uint16(ip[6:8])&0x1fff != 0 {
		return subject, handshakeUnlocated
	}
	tcp := ip[ihl:min(total, len(ip))]
	port := binary.BigEndian.Uint16(tcp[2:4])
	if port != 443 && port != 80 {
		return subject, handshakeExcluded
	}
	partial := subject
	partial.DestinationPort = port
	partial.Truncated = true
	if partial.IP.IsUnspecified() || partial.IP.IsMulticast() || partial.MAC == [6]byte{} || partial.MAC[0]&1 != 0 {
		return handshakeObservation{}, handshakeUnlocated
	}
	header := int(tcp[12]>>4) * 4
	if header < 20 || header >= len(tcp) {
		return partial, handshakeObserved
	}
	payload := tcp[header:]
	if port == 443 && (payload[0] != 22 || len(payload) >= 2 && payload[1] != 3 || len(payload) >= 6 && payload[5] != 1) {
		return subject, handshakeExcluded
	}
	if port == 80 && len(payload) >= 4 && !hasHTTPRequestMethod(payload) {
		return subject, handshakeExcluded
	}
	if observed, ok := parseHandshakeFrame(frame); ok {
		return observed, handshakeObserved
	}
	return partial, handshakeObserved
}

// parseHandshakeFrame extracts the handshake fields of an IPv4 TCP client packet to port
// 443 (TLS ClientHello) or 80 (HTTP request). It returns false for anything else.
func parseHandshakeFrame(frame []byte) (handshakeObservation, bool) {
	ethernet, ok := parseEthernetFrame(frame)
	if !ok || ethernet.etherType != 0x0800 {
		return handshakeObservation{}, false
	}
	ip := ethernet.payload
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return handshakeObservation{}, false
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl+20 || ip[9] != 6 {
		return handshakeObservation{}, false
	}
	// Fragments after the first carry no TCP header.
	if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
		return handshakeObservation{}, false
	}
	var source [4]byte
	copy(source[:], ip[12:16])
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if total < ihl+20 {
		return handshakeObservation{}, false
	}
	// The socket may cut the frame after a complete handshake or request
	// header. Parse the captured prefix and validate the protocol length.
	tcp := ip[ihl:min(total, len(ip))]
	dstPort := binary.BigEndian.Uint16(tcp[2:4])
	dataOffset := int(tcp[12]>>4) * 4
	if dataOffset < 20 || len(tcp) <= dataOffset {
		return handshakeObservation{}, false
	}
	payload := tcp[dataOffset:]
	observation := handshakeObservation{ClientOuterVLAN: ethernet.outerVLAN, ClientVLAN: ethernet.innerVLAN, ClientTTL: ip[8], IP: netip.AddrFrom4(source), MAC: ethernet.source, ObservedAt: time.Now().UTC(), DestinationPort: dstPort}
	switch dstPort {
	case 443:
		if len(payload) >= 5 {
			recordEnd := 5 + int(binary.BigEndian.Uint16(payload[3:5]))
			payload = payload[:min(len(payload), recordEnd)]
		}
		sni, alpn, ok := parseClientHello(payload)
		if !ok && (len(payload) < 6 || payload[0] != 22 || payload[5] != 1) {
			return handshakeObservation{}, false
		}
		observation.JA3 = clientHelloJA3(payload)
		if observation.JA3 != "" {
			observation.JA4 = clientHelloJA4Validated(payload)
		}
		observation.Truncated = observation.JA3 == ""
		observation.SNI, observation.ALPN = sni, alpn
	case 80:
		end := bytes.Index(payload, []byte("\r\n\r\n"))
		if end >= 0 {
			payload = payload[:end+4]
		}
		host, userAgent, ok := parseHTTPRequestHeaders(payload)
		if !ok {
			return handshakeObservation{}, false
		}
		observation.Host, observation.UserAgent = host, userAgent
		observation.Truncated = end < 0
	default:
		return handshakeObservation{}, false
	}
	identity := append(append(append([]byte{}, ip[12:20]...), tcp[:8]...), payload...)
	sum := sha256.Sum256(identity)
	observation.EventID = hex.EncodeToString(sum[:16])
	return observation, true
}

// parseClientHello reads server_name and the first ALPN protocol from a TLS ClientHello
// record. Extensions are walked in order and the walk stops at the end of the buffer, so a
// truncated record yields whatever was seen before the cut.
func parseClientHello(record []byte) (sni, alpn string, ok bool) {
	// record: type(1)=0x16 version(2) length(2) | handshake: type(1)=0x01 length(3) ...
	if len(record) < 9 || record[0] != 0x16 || record[1] != 0x03 || record[5] != 0x01 {
		return "", "", false
	}
	body := record[9:]
	// client_version(2) random(32)
	if len(body) < 34 {
		return "", "", false
	}
	pos := 34
	if pos >= len(body) {
		return "", "", false
	}
	sessionLen := int(body[pos])
	pos += 1 + sessionLen
	if pos+2 > len(body) {
		return "", "", false
	}
	cipherLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + cipherLen
	if pos+1 > len(body) {
		return "", "", false
	}
	compressionLen := int(body[pos])
	pos += 1 + compressionLen
	if pos+2 > len(body) {
		return "", "", false
	}
	extensionsEnd := pos + 2 + int(binary.BigEndian.Uint16(body[pos:pos+2]))
	if extensionsEnd > len(body) {
		extensionsEnd = len(body)
	}
	pos += 2
	for pos+4 <= extensionsEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		start := pos + 4
		end := start + extLen
		if end > extensionsEnd {
			end = extensionsEnd
		}
		data := body[start:end]
		switch extType {
		case 0: // server_name: list_length(2) type(1)=0 name_length(2) name
			if len(data) >= 5 && data[2] == 0 {
				nameLen := int(binary.BigEndian.Uint16(data[3:5]))
				if 5+nameLen <= len(data) {
					sni = strings.ToLower(string(data[5 : 5+nameLen]))
				}
			}
		case 16: // application_layer_protocol_negotiation: list_length(2) len(1) protocol
			if len(data) >= 4 && int(data[2]) <= len(data)-3 {
				alpn = string(data[3 : 3+int(data[2])])
			}
		}
		pos = start + extLen
	}
	return sni, alpn, sni != "" || alpn != ""
}

// parseHTTPRequestHeaders reads Host and User-Agent from an HTTP/1.x request head.
func hasHTTPRequestMethod(payload []byte) bool {
	for _, method := range []string{"GET ", "POST ", "HEAD ", "PUT "} {
		if bytes.HasPrefix(payload, []byte(method)) {
			return true
		}
	}
	return false
}

func parseHTTPRequestHeaders(payload []byte) (host, userAgent string, ok bool) {
	if !hasHTTPRequestMethod(payload) {
		return "", "", false
	}
	head := payload
	if end := bytes.Index(head, []byte("\r\n\r\n")); end >= 0 {
		head = head[:end]
	}
	for _, line := range bytes.Split(head, []byte("\r\n")) {
		name, value, found := bytes.Cut(line, []byte(":"))
		if !found {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(string(name))) {
		case "host":
			host = strings.ToLower(strings.TrimSpace(string(value)))
		case "user-agent":
			userAgent = strings.TrimSpace(string(value))
		}
	}
	return host, userAgent, host != "" || userAgent != ""
}

// handshakeSummary accumulates the distinct handshake values seen for one device in one
// bucket. Emitting one summary per device keeps the event volume at the same order as the
// TTL events, which already pass through the same identity path.
type handshakeSummary struct {
	activity                       *sharedaccess.OutletActivity
	activityMixedVLAN              bool
	samples                        map[string]sharedaccess.HandshakeSample
	sampleCounts                   map[string]int
	overflow, truncated            int
	metadataOmitted                int
	coverage                       sharedaccess.CoverageV2
	count                          int
	featureQueued                  bool
	snis, alpns, hosts, userAgents map[string]bool
}

type handshakeKey = sharedaccess.OutletKey

func newHandshakeSummary() *handshakeSummary {
	return &handshakeSummary{snis: map[string]bool{}, alpns: map[string]bool{}, hosts: map[string]bool{}, userAgents: map[string]bool{}}
}

func (s *handshakeSummary) hasCompleteQueuedEvidence() bool {
	return s.featureQueued && s.truncated == 0 && s.overflow == 0
}

func (s *handshakeSummary) add(o handshakeObservation, sampleBudget int) {
	s.addMetadata(o)
	if feature, ok := o.feature(); ok {
		s.addFeature(feature, sampleBudget)
	}
}

type handshakeFeatureObservation struct {
	clientOuterVLAN              uint16
	clientVLAN                   uint16
	clientTTL                    uint8
	eventID, userAgent, ja3, ja4 string
	observedAt                   time.Time
	destinationPort              uint16
}

func (o handshakeObservation) feature() (handshakeFeatureObservation, bool) {
	if o.Truncated || o.EventID == "" || o.ObservedAt.IsZero() || (o.UserAgent == "" && o.JA3 == "" && o.JA4 == "") {
		return handshakeFeatureObservation{}, false
	}
	return handshakeFeatureObservation{
		clientOuterVLAN: o.ClientOuterVLAN, clientVLAN: o.ClientVLAN, clientTTL: o.ClientTTL, eventID: o.EventID, userAgent: o.UserAgent, ja3: o.JA3, ja4: o.JA4,
		observedAt: o.ObservedAt, destinationPort: o.DestinationPort,
	}, true
}

func (s *handshakeSummary) addFeature(o handshakeFeatureObservation, sampleBudget int) int {
	return s.storeFeature(o, sampleBudget, &s.overflow)
}

func (s *handshakeSummary) storeFeature(o handshakeFeatureObservation, sampleBudget int, omitted *int) int {
	before := len(s.samples)
	bucket := o.observedAt.Unix() / 5
	for _, feature := range []struct{ family, value string }{{"user_agent", o.userAgent}, {"ja3", o.ja3}, {"ja4", o.ja4}} {
		family, value := feature.family, feature.value
		if value == "" {
			continue
		}
		key := family + "/" + o.eventID
		if _, ok := s.samples[key]; ok {
			continue
		}
		bucketKey := family + "/" + value + "/" + strconv.FormatInt(bucket, 10)
		if s.sampleCounts[bucketKey] >= 3 {
			continue
		}
		// Repeated samples never use a slot or count as omitted.
		if sampleBudget <= 0 || len(s.samples) >= 288 {
			(*omitted)++
			continue
		}
		if s.samples == nil {
			s.samples = map[string]sharedaccess.HandshakeSample{}
			s.sampleCounts = map[string]int{}
		}
		sampleBudget--
		s.sampleCounts[bucketKey]++
		var ttl uint8
		if family == "ja3" {
			ttl = o.clientTTL
		}
		s.samples[key] = sharedaccess.HandshakeSample{ClientOuterVLAN: o.clientOuterVLAN, ClientVLAN: o.clientVLAN, ClientTTL: ttl, Family: family, Value: value, EventID: o.eventID, ObservedAt: o.observedAt, Bucket: bucket, DestinationPort: o.destinationPort}
	}
	return len(s.samples) - before
}

func (s *handshakeSummary) addMetadata(o handshakeObservation) {
	s.count++
	if !o.ObservedAt.IsZero() && !s.activityMixedVLAN {
		if s.activity != nil && (s.activity.VLAN != o.ClientVLAN || s.activity.OuterVLAN != o.ClientOuterVLAN) {
			s.activityMixedVLAN = true
			s.activity = nil
		} else {
			if s.activity == nil {
				s.activity = &sharedaccess.OutletActivity{MAC: net.HardwareAddr(o.MAC[:]).String(), VLAN: o.ClientVLAN, OuterVLAN: o.ClientOuterVLAN}
			}
			s.activity.At = o.ObservedAt
		}
	}
	if o.Truncated {
		s.truncated++
	}
	add := func(set map[string]bool, value string) {
		if value != "" {
			if !set[value] && len(set) >= maxHandshakeValues {
				s.metadataOmitted++
				return
			}
			set[value] = true
		}
	}
	add(s.snis, o.SNI)
	add(s.alpns, o.ALPN)
	add(s.hosts, o.Host)
	add(s.userAgents, o.UserAgent)
}

func sortedHandshakeValues(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// writeHandshakeBucket writes one device-signal event per device, in the same JSONL format
// as the TTL and router signals, so ingest reads it through the device-signals source.
func writeHandshakeBucket(path, sensorID, interfaceName, instance string, scope *normalized.CaptureScope, bucket time.Time, summaries map[handshakeKey]*handshakeSummary, keys []handshakeKey) error {
	return emitHandshakeBucket(context.Background(), path, nil, sensorID, interfaceName, instance, scope, bucket, summaries, keys)
}

func emitHandshakeBucket(ctx context.Context, path string, sink EventSink, sensorID, interfaceName, instance string, scope *normalized.CaptureScope, bucket time.Time, summaries map[handshakeKey]*handshakeSummary, keys []handshakeKey) error {
	if len(keys) == 0 {
		return nil
	}
	kept := map[handshakeKey]bool{}
	omitted := map[netip.Addr]int{}
	for _, key := range keys {
		kept[key] = true
	}
	for key := range summaries {
		if !kept[key] {
			omitted[key.IP]++
		}
	}
	events := make([]normalized.Event, 0, len(keys))
	for _, key := range keys {
		summary := summaries[key]
		mac := net.HardwareAddr(key.MAC[:]).String()
		identity := strings.Join([]string{sensorID, instance, key.IP.String(), mac, bucket.UTC().Format(time.RFC3339)}, "\x00")
		sum := sha256.Sum256([]byte("handshake\x00" + identity))
		samples := make([]sharedaccess.HandshakeSample, 0, len(summary.samples))
		for _, v := range summary.samples {
			samples = append(samples, v)
		}
		sort.Slice(samples, func(i, j int) bool {
			if !samples[i].ObservedAt.Equal(samples[j].ObservedAt) {
				return samples[i].ObservedAt.Before(samples[j].ObservedAt)
			}
			return samples[i].Family+samples[i].EventID < samples[j].Family+samples[j].EventID
		})
		coverage := summary.coverage
		coverage.Omitted = omitted[key.IP]
		coverage.Overflow += summary.overflow
		coverage.MetadataOmitted += summary.metadataOmitted
		coverage.Truncated += summary.truncated
		event := normalized.Event{
			SchemaVersion: "v1", EventID: "device-" + hex.EncodeToString(sum[:16]),
			Source: "handshake-sidecar", SourceEventType: "handshake", Type: "device",
			Timestamp: bucket.UTC().Format(time.RFC3339Nano),
			Observer:  map[string]any{"sensor_id": sensorID, "interface": interfaceName, "collector_instance_id": instance},
			Subject:   map[string]any{"ip": key.IP.String(), "mac": mac},
			Flow:      map[string]any{"src_ip": key.IP.String(), "direction": "outbound", "ip_version": 4},
			Payload: map[string]any{
				"origin": "handshake", "mac": mac, "observed_count": summary.count,
				"handshake_schema": "handshake-samples/v1", "feature_samples": samples, "capture_coverage": coverage,
				"snis": sortedHandshakeValues(summary.snis), "alpns": sortedHandshakeValues(summary.alpns),
				"hosts": sortedHandshakeValues(summary.hosts), "user_agents": sortedHandshakeValues(summary.userAgents),
			},
			Confidence: 0.8,
		}
		if summary.activity != nil {
			activity := *summary.activity
			activity.EventID = event.EventID
			event.Payload["outlet_activity"] = activity
		}
		if summary.activityMixedVLAN {
			event.Payload["activity_mixed_vlan"] = true
		}
		events = append(events, scope.Apply(event))
	}
	return emitSignalEvents(ctx, path, sink, ModeHandshake, sensorID, bucket.UTC(), events)
}

// defaultHandshakeBucketLimit bounds the device summaries written per bucket. Without a bound
// the summaries of every device that reached port 443 or 80 were written, which on 184 meant
// about 580k records per hour, four times the router TTL volume, on a disk already at 98%.
const defaultHandshakeBucketLimit = 200

// handshakeBucketLimit reads PROXY_SENTINEL_HANDSHAKE_BUCKET_LIMIT. Invalid or non-positive
// values fall back to the default so a typo cannot lift the bound.
func handshakeBucketLimit() int {
	value, err := strconv.Atoi(strings.TrimSpace(os.Getenv("PROXY_SENTINEL_HANDSHAKE_BUCKET_LIMIT")))
	if err != nil || value <= 0 {
		return defaultHandshakeBucketLimit
	}
	return value
}

// parseHandshakePriorityCIDRs accepts only explicit canonical networks. The
// preference changes output selection, never packet attribution or scope.
func parseHandshakePriorityCIDRs(value string) ([]netip.Prefix, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	parts := strings.Split(value, ",")
	if len(parts) > 16 {
		return nil, fmt.Errorf("handshake priority CIDRs exceed 16 entries")
	}
	result := make([]netip.Prefix, 0, len(parts))
	seen := map[netip.Prefix]bool{}
	for _, part := range parts {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil || !prefix.IsValid() || prefix.Bits() == 0 || prefix != prefix.Masked() || seen[prefix] {
			return nil, fmt.Errorf("invalid or repeated handshake priority CIDR %q", part)
		}
		seen[prefix] = true
		result = append(result, prefix)
	}
	return result, nil
}

// Keep half the budget for high-activity clients and rotate the rest through a
// stable IP/MAC order. A busy client cannot occupy every slot indefinitely;
// the fixed per-bucket bound still caps archive and projection work.
func selectHandshakeKeys(summaries map[handshakeKey]*handshakeSummary, limit int, bucket time.Time, priorityCIDRs []netip.Prefix) []handshakeKey {
	if limit <= 0 {
		return nil
	}
	keys := make([]handshakeKey, 0, len(summaries))
	for key := range summaries {
		keys = append(keys, key)
	}
	if len(priorityCIDRs) > 0 && len(keys) > limit {
		priority, other := make([]handshakeKey, 0, len(keys)), make([]handshakeKey, 0, len(keys))
		for _, key := range keys {
			matched := false
			for _, prefix := range priorityCIDRs {
				if prefix.Contains(key.IP.Unmap()) {
					matched = true
					break
				}
			}
			if matched {
				priority = append(priority, key)
			} else {
				other = append(other, key)
			}
		}
		outsideReserve := min(len(other), max(1, limit/4))
		priorityLimit := min(len(priority), limit-outsideReserve)
		keys = append(selectHandshakePool(priority, summaries, priorityLimit, bucket), selectHandshakePool(other, summaries, limit-priorityLimit, bucket)...)
	} else {
		keys = selectHandshakePool(keys, summaries, limit, bucket)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].IP != keys[j].IP {
			return keys[i].IP.Less(keys[j].IP)
		}
		return bytes.Compare(keys[i].MAC[:], keys[j].MAC[:]) < 0
	})
	return keys
}

func selectHandshakePool(keys []handshakeKey, summaries map[handshakeKey]*handshakeSummary, limit int, bucket time.Time) []handshakeKey {
	if limit <= 0 {
		return nil
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := summaries[keys[i]], summaries[keys[j]]
		aComplete, bComplete := a.hasCompleteQueuedEvidence(), b.hasCompleteQueuedEvidence()
		if aComplete != bComplete {
			return aComplete
		}
		if a.count != b.count {
			return a.count > b.count
		}
		if keys[i].IP != keys[j].IP {
			return keys[i].IP.Less(keys[j].IP)
		}
		return bytes.Compare(keys[i].MAC[:], keys[j].MAC[:]) < 0
	})
	if len(keys) > limit {
		priority := (limit + 1) / 2
		pool := append([]handshakeKey(nil), keys[priority:]...)
		sort.Slice(pool, func(i, j int) bool {
			if pool[i].IP != pool[j].IP {
				return pool[i].IP.Less(pool[j].IP)
			}
			return bytes.Compare(pool[i].MAC[:], pool[j].MAC[:]) < 0
		})
		slots := limit - priority
		selected := append([]handshakeKey(nil), keys[:priority]...)
		if slots > 0 {
			start := int((bucket.Unix() / 30 * int64(slots)) % int64(len(pool)))
			for i := 0; i < slots; i++ {
				selected = append(selected, pool[(start+i)%len(pool)])
			}
		}
		keys = selected
	}
	return keys
}
