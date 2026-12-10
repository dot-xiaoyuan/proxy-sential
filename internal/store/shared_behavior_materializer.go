package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/fingerprint"
	"proxy-sentinel/internal/sharedaccess"
)

type sharedBehaviorSignalRow struct {
	SensorID      string     `json:"sensor_id"`
	CampusID      string     `json:"campus_id"`
	AccessDomain  string     `json:"access_domain"`
	IP            string     `json:"ip"`
	FeatureFamily string     `json:"feature_family"`
	FeatureValue  string     `json:"feature_value"`
	FeatureCount  int        `json:"feature_count"`
	Buckets       []int64    `json:"buckets"`
	EventIDs      []string   `json:"event_ids"`
	Sources       []string   `json:"sources"`
	EventRefs     [][]string `json:"event_refs"`
	FirstSeen     string     `json:"first_seen"`
	LastSeen      string     `json:"last_seen"`
}

type sharedBehaviorGroup struct {
	window     sharedaccess.Window
	seen       map[string]bool
	recordSeen map[string]bool
	sources    map[string]bool
}

type sharedBehaviorKnownDeviceRow struct {
	EventIDs     []string   `json:"event_ids"`
	Sources      []string   `json:"sources"`
	EventRefs    [][]string `json:"event_refs"`
	SensorID     string     `json:"sensor_id"`
	CampusID     string     `json:"campus_id"`
	AccessDomain string     `json:"access_domain"`
	IP           string     `json:"ip"`
	Value        string     `json:"value"`
	Count        int        `json:"count"`
	Buckets      []int64    `json:"buckets"`
	FirstSeen    string     `json:"first_seen"`
	LastSeen     string     `json:"last_seen"`
}

type sharedBehaviorCheckpoint struct {
	eventAt    sql.NullTime
	updatedAt  time.Time
	incomplete bool
}

func stableSharedBehaviorID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "shared-behavior-" + hex.EncodeToString(sum[:16])
}

func (s *DBStore) sharedBehaviorSignalRows(ctx context.Context, sensorID string, from, to time.Time) ([]sharedBehaviorSignalRow, error) {
	query := fmt.Sprintf(`SELECT sensor_id,campus_id,access_domain,subject_ip AS ip,feature_family,feature_value,
 uniqExact(event_id) AS feature_count,
 arraySlice(arraySort(groupUniqArray(toInt64(toUnixTimestamp64Milli(timestamp)/5000))),1,128) AS buckets,
 arraySlice(groupUniqArray(event_id),1,8) AS event_ids,
 arraySort(groupUniqArray(source)) AS sources,
 arraySlice(groupUniqArray(tuple(event_id,source,collector_instance_id)),1,8) AS event_refs,
 formatDateTime(min(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%S.%%fZ','UTC') AS first_seen,
 formatDateTime(max(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%S.%%fZ','UTC') AS last_seen
FROM shared_behavior_signal_events_v1
PREWHERE sensor_id=%s AND timestamp>=parseDateTime64BestEffort(%s,6) AND timestamp<parseDateTime64BestEffort(%s,6)
WHERE subject_ip!='' AND feature_value!=''
GROUP BY sensor_id,campus_id,access_domain,ip,feature_family,feature_value
ORDER BY ip,feature_family,feature_value
LIMIT 100000 SETTINGS max_threads=2,max_memory_usage=536870912,max_execution_time=20 FORMAT JSONEachRow`,
		chQuote(sensorID), chQuote(from.UTC().Format(time.RFC3339Nano)), chQuote(to.UTC().Format(time.RFC3339Nano)))
	raw, err := s.ch.query(ctx, query)
	if err != nil {
		return nil, err
	}
	rows := []sharedBehaviorSignalRow{}
	if err = decodeJSONEachRow(raw, &rows); err != nil {
		return nil, err
	}
	if len(rows) >= 100000 {
		return nil, fmt.Errorf("shared behavior signal result reached safety limit")
	}
	return rows, nil
}

func (s *DBStore) sharedBehaviorKnownDeviceRows(ctx context.Context, sensorID string, subjectIPs []string, from, to time.Time) ([]sharedBehaviorKnownDeviceRow, error) {
	return s.sharedBehaviorModelRows(ctx, sensorID, subjectIPs, from, to, 300000)
}

func (s *DBStore) sharedBehaviorModelRows(ctx context.Context, sensorID string, subjectIPs []string, from, to time.Time, bucketMillis int) ([]sharedBehaviorKnownDeviceRow, error) {
	if len(subjectIPs) == 0 {
		return []sharedBehaviorKnownDeviceRow{}, nil
	}
	uniqueIPs := map[string]bool{}
	for _, ip := range subjectIPs {
		if strings.TrimSpace(ip) != "" {
			uniqueIPs[ip] = true
		}
	}
	ips := make([]string, 0, len(uniqueIPs))
	for ip := range uniqueIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	result := []sharedBehaviorKnownDeviceRow{}
	for start := 0; start < len(ips); start += 50 {
		end := start + 50
		if end > len(ips) {
			end = len(ips)
		}
		quoted := make([]string, 0, end-start)
		for _, ip := range ips[start:end] {
			quoted = append(quoted, chQuote(ip))
		}
		query := fmt.Sprintf(`SELECT sensor_id,campus_id,access_domain,subject_ip AS ip,feature_value AS value,
 uniqExact(event_id) AS count,
 arraySlice(groupUniqArray(event_id),1,8) AS event_ids,
 arraySort(groupUniqArray(source)) AS sources,
 arraySlice(groupUniqArray(tuple(event_id,source,collector_instance_id)),1,8) AS event_refs,
 arraySlice(arraySort(groupUniqArray(toInt64(toUnixTimestamp64Milli(timestamp)/%d))),1,288) AS buckets,
 formatDateTime(min(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%S.%%fZ','UTC') AS first_seen,
 formatDateTime(max(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%S.%%fZ','UTC') AS last_seen
FROM shared_behavior_device_model_events_v1
PREWHERE sensor_id=%s AND subject_ip IN (%s) AND timestamp>=parseDateTime64BestEffort(%s,6) AND timestamp<parseDateTime64BestEffort(%s,6)
WHERE feature_value!=''
GROUP BY sensor_id,campus_id,access_domain,ip,value
ORDER BY ip,count DESC,value
LIMIT 100 BY ip SETTINGS max_threads=2,max_memory_usage=268435456,max_execution_time=20 FORMAT JSONEachRow`,
			bucketMillis, chQuote(sensorID), strings.Join(quoted, ","), chQuote(from.UTC().Format(time.RFC3339Nano)), chQuote(to.UTC().Format(time.RFC3339Nano)))
		raw, err := s.ch.query(ctx, query)
		if err != nil {
			return nil, err
		}
		rows := []sharedBehaviorKnownDeviceRow{}
		if err = decodeJSONEachRow(raw, &rows); err != nil {
			return nil, err
		}
		result = append(result, rows...)
	}
	return result, nil
}

type sharedBehaviorKnownDeviceAccumulator struct {
	device  sharedaccess.KnownDevice
	buckets map[int64]bool
}

func sharedBehaviorKnownDevices(rows []sharedBehaviorKnownDeviceRow) map[string][]sharedaccess.KnownDevice {
	groups := map[string]map[string]*sharedBehaviorKnownDeviceAccumulator{}
	for _, row := range rows {
		parts := strings.SplitN(row.Value, "|", 4)
		if len(parts) != 4 || strings.TrimSpace(parts[3]) == "" || row.Count <= 0 {
			continue
		}
		firstSeen, firstErr := time.Parse(time.RFC3339Nano, normalizeClickHouseTimestamp(row.FirstSeen))
		lastSeen, lastErr := time.Parse(time.RFC3339Nano, normalizeClickHouseTimestamp(row.LastSeen))
		if firstErr != nil || lastErr != nil {
			continue
		}
		key := strings.Join([]string{row.SensorID, row.CampusID, row.AccessDomain, row.IP}, "\x00")
		modelKey := strings.ToLower(strings.TrimSpace(parts[3]))
		if groups[key] == nil {
			groups[key] = map[string]*sharedBehaviorKnownDeviceAccumulator{}
		}
		item := groups[key][modelKey]
		if item == nil {
			item = &sharedBehaviorKnownDeviceAccumulator{device: sharedaccess.KnownDevice{
				IdentityID: stableSharedBehaviorID("known-device", key, modelKey), Brand: strings.TrimSpace(parts[0]),
				OSFamily: strings.TrimSpace(parts[1]), DeviceType: strings.TrimSpace(parts[2]), Model: strings.TrimSpace(parts[3]),
				FirstSeen: firstSeen, LastSeen: lastSeen,
			}, buckets: map[int64]bool{}}
			groups[key][modelKey] = item
		}
		if item.device.Brand == "" && strings.TrimSpace(parts[0]) != "" {
			item.device.Brand = strings.TrimSpace(parts[0])
		}
		if firstSeen.Before(item.device.FirstSeen) {
			item.device.FirstSeen = firstSeen
		}
		if lastSeen.After(item.device.LastSeen) {
			item.device.LastSeen = lastSeen
		}
		item.device.Observations += row.Count
		for _, bucket := range row.Buckets {
			item.buckets[bucket] = true
		}
	}
	result := map[string][]sharedaccess.KnownDevice{}
	for key, items := range groups {
		for _, item := range items {
			// Two observations in different five-minute buckets keep one-shot,
			// synthetic, or malformed user agents out of the device lower bound.
			if item.device.Observations < 2 || len(item.buckets) < 2 {
				continue
			}
			result[key] = append(result[key], item.device)
		}
		sort.Slice(result[key], func(i, j int) bool {
			if result[key][i].LastSeen != result[key][j].LastSeen {
				return result[key][i].LastSeen.After(result[key][j].LastSeen)
			}
			return result[key][i].Model < result[key][j].Model
		})
	}
	return result
}

func mergeSharedBehaviorCheckpoint(checkpoints map[string]sharedBehaviorCheckpoint, kind string, eventAt sql.NullTime, updatedAt time.Time) {
	existing, found := checkpoints[kind]
	if !found {
		checkpoints[kind] = sharedBehaviorCheckpoint{eventAt: eventAt, updatedAt: updatedAt}
		return
	}
	if eventAt.Valid && (!existing.eventAt.Valid || eventAt.Time.After(existing.eventAt.Time)) {
		existing.eventAt = eventAt
	}
	if updatedAt.After(existing.updatedAt) {
		existing.updatedAt = updatedAt
	}
	checkpoints[kind] = existing
}

func (s *DBStore) sharedBehaviorCoverage(ctx context.Context, sensorID string, windowEnd time.Time) (bool, []string, error) {
	rows, err := s.pg.db.QueryContext(ctx, `SELECT source_kind,source_path,last_event_at,updated_at
FROM ingest_checkpoints WHERE sensor_id=$1 AND source_kind IN ('zeek-http','suricata','device-signals','shared-device-signals')`, sensorID)
	if err != nil {
		return false, nil, err
	}
	defer rows.Close()
	checkpoints := map[string]sharedBehaviorCheckpoint{}
	for rows.Next() {
		var kind, sourcePath string
		var eventAt sql.NullTime
		var updatedAt time.Time
		if err = rows.Scan(&kind, &sourcePath, &eventAt, &updatedAt); err != nil {
			return false, nil, err
		}
		// 统一 ingest 下 --handshake-signals 以 device-signals 写入检查点，按路径区分传输层 TTL 与应用层 HTTP/TLS 握手覆盖。
		if kind == "device-signals" && strings.Contains(strings.ToLower(filepath.Base(sourcePath)), "handshake") {
			mergeSharedBehaviorCheckpoint(checkpoints, "handshake-sidecar", eventAt, updatedAt)
			continue
		}
		mergeSharedBehaviorCheckpoint(checkpoints, kind, eventAt, updatedAt)
	}
	if err = rows.Err(); err != nil {
		return false, nil, err
	}
	// 流式报文采集（packet-sidecar）已替代旧 device-signals 检查点时，读取 shared_capture_progress
	// 中该节点的流式覆盖进度作为等效传输层覆盖依据，不放宽真实丢包或滞后校验。
	if _, hasDevice := checkpoints["device-signals"]; !hasDevice {
		if _, hasShared := checkpoints["shared-device-signals"]; !hasShared {
			var coveredTo, receivedAt sql.NullTime
			var complete sql.NullBool
			err := s.pg.db.QueryRowContext(ctx, `SELECT covered_to, received_at, complete
FROM shared_capture_progress
WHERE sensor_id=$1 AND source='packet-sidecar'
ORDER BY received_at DESC LIMIT 1`, sensorID).Scan(&coveredTo, &receivedAt, &complete)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return false, nil, err
			}
			if err == nil && receivedAt.Valid {
				checkpoints["packet-sidecar"] = sharedBehaviorCheckpoint{
					eventAt:    coveredTo,
					updatedAt:  receivedAt.Time,
					incomplete: !complete.Valid || !complete.Bool,
				}
			}
		}
	}
	// 流式握手采集（handshake-sidecar）已替代 Suricata/Zeek HTTP 时，同样从 shared_capture_progress
	// 读取严格覆盖进度作为应用层 HTTP/TLS 覆盖依据。
	if _, hasSuricata := checkpoints["suricata"]; !hasSuricata {
		if _, hasZeekHTTP := checkpoints["zeek-http"]; !hasZeekHTTP {
			if _, hasHandshake := checkpoints["handshake-sidecar"]; !hasHandshake {
				var coveredTo, receivedAt sql.NullTime
				var complete sql.NullBool
				err := s.pg.db.QueryRowContext(ctx, `SELECT covered_to, received_at, complete
FROM shared_capture_progress
WHERE sensor_id=$1 AND source='handshake-sidecar'
ORDER BY received_at DESC LIMIT 1`, sensorID).Scan(&coveredTo, &receivedAt, &complete)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return false, nil, err
				}
				if err == nil && receivedAt.Valid {
					checkpoints["handshake-sidecar"] = sharedBehaviorCheckpoint{
						eventAt:    coveredTo,
						updatedAt:  receivedAt.Time,
						incomplete: !complete.Valid || !complete.Bool,
					}
				}
			}
		}
	}
	reasons := sharedBehaviorCoverageReasons(checkpoints, windowEnd, time.Now().UTC())
	return len(reasons) == 0, reasons, nil
}

func sharedBehaviorCoverageReasons(checkpoints map[string]sharedBehaviorCheckpoint, windowEnd, now time.Time) []string {
	health := func(kind string) (bool, []string) {
		checkpoint, found := checkpoints[kind]
		if !found {
			return false, []string{kind + "_checkpoint_missing"}
		}
		reasons := []string{}
		if checkpoint.incomplete {
			reasons = append(reasons, kind+"_incomplete")
		}
		if !checkpoint.eventAt.Valid || checkpoint.eventAt.Time.Before(windowEnd.Add(-90*time.Second)) {
			reasons = append(reasons, kind+"_event_lag")
		}
		if now.Sub(checkpoint.updatedAt) > 2*time.Minute {
			reasons = append(reasons, kind+"_checkpoint_stale")
		}
		return len(reasons) == 0, reasons
	}
	// The dedicated shared-signal collector applies a kernel TCP SYN filter,
	// truncates accepted frames before payload, and emits both TTL paths and TCP
	// stack fingerprints. A fresh checkpoint therefore proves continuous
	// coverage for every signal this bounded collector can produce without
	// requiring a full HTTP/TLS collector on the mirror port.
	if healthy, _ := health("shared-device-signals"); healthy {
		return []string{}
	}
	reasons := []string{}
	if _, hasPacketSidecar := checkpoints["packet-sidecar"]; hasPacketSidecar {
		if healthy, packetReasons := health("packet-sidecar"); !healthy {
			reasons = append(reasons, packetReasons...)
		}
	} else if healthy, deviceReasons := health("device-signals"); !healthy {
		reasons = append(reasons, deviceReasons...)
	}
	// HTTP/TLS 应用层握手与 UA 特征可来自 Suricata EVE、Zeek HTTP 或原生轻量 handshake-sidecar。
	suricataHealthy, suricataReasons := health("suricata")
	zeekHealthy, zeekReasons := health("zeek-http")
	handshakeHealthy, handshakeReasons := health("handshake-sidecar")
	if !suricataHealthy && !zeekHealthy && !handshakeHealthy {
		_, suricataFound := checkpoints["suricata"]
		_, zeekFound := checkpoints["zeek-http"]
		_, handshakeFound := checkpoints["handshake-sidecar"]
		if suricataFound {
			reasons = append(reasons, suricataReasons...)
		}
		if zeekFound {
			reasons = append(reasons, zeekReasons...)
		}
		if handshakeFound {
			reasons = append(reasons, handshakeReasons...)
		}
		if !suricataFound && !zeekFound && !handshakeFound {
			reasons = append(reasons, "application_checkpoint_missing")
		}
	}
	sort.Strings(reasons)
	return reasons
}

func buildSharedBehaviorWindows(rows []sharedBehaviorSignalRow, from, to time.Time, complete bool, coverageReasons []string) ([]sharedaccess.Window, error) {
	groups := map[string]*sharedBehaviorGroup{}
	for _, row := range rows {
		ip := net.ParseIP(row.IP)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || row.FeatureFamily == "" || row.FeatureValue == "" {
			continue
		}
		_, err := time.Parse(time.RFC3339Nano, normalizeClickHouseTimestamp(row.FirstSeen))
		if err != nil {
			return nil, err
		}
		lastSeen, err := time.Parse(time.RFC3339Nano, normalizeClickHouseTimestamp(row.LastSeen))
		if err != nil {
			return nil, err
		}
		key := strings.Join([]string{row.SensorID, row.CampusID, row.AccessDomain, row.IP}, "\x00")
		group := groups[key]
		if group == nil {
			group = &sharedBehaviorGroup{window: sharedaccess.Window{
				RuleVersion: sharedaccess.RuleVersion, IP: row.IP, SensorID: row.SensorID,
				CampusID: row.CampusID, AccessDomain: row.AccessDomain, From: from, To: to,
				LastObservedAt: lastSeen, Complete: complete, CoverageVerified: complete,
				Samples: map[string]map[string]sharedaccess.FeatureSample{}, Conflicts: append([]string{}, coverageReasons...),
			}, seen: map[string]bool{}, recordSeen: map[string]bool{}, sources: map[string]bool{}}
			groups[key] = group
		}
		if lastSeen.After(group.window.LastObservedAt) {
			group.window.LastObservedAt = lastSeen
		}
		if group.window.Samples[row.FeatureFamily] == nil {
			group.window.Samples[row.FeatureFamily] = map[string]sharedaccess.FeatureSample{}
		}
		count := row.FeatureCount
		if count > 3 {
			count = 3
		}
		group.window.Samples[row.FeatureFamily][row.FeatureValue] = sharedaccess.FeatureSample{Count: count, Buckets: append([]int64{}, row.Buckets...)}
		for _, eventID := range row.EventIDs {
			if eventID != "" && !group.seen[eventID] && len(group.window.EventIDs) < 64 {
				group.seen[eventID] = true
				group.window.EventIDs = append(group.window.EventIDs, eventID)
			}
		}
		for _, source := range row.Sources {
			if source != "" {
				group.sources[source] = true
			}
		}
		for _, ref := range row.EventRefs {
			if len(ref) < 2 || ref[0] == "" || ref[1] == "" {
				continue
			}
			instanceID := ""
			if len(ref) > 2 {
				instanceID = ref[2]
			}
			key := strings.Join([]string{ref[0], ref[1], instanceID}, "\x00")
			if group.recordSeen[key] || len(group.window.Records) >= 64 {
				continue
			}
			group.recordSeen[key] = true
			group.sources[ref[1]] = true
			group.window.Records = append(group.window.Records, sharedaccess.RecordRef{EventID: ref[0], Source: ref[1], InstanceID: instanceID})
		}
	}
	out := make([]sharedaccess.Window, 0, len(groups))
	for _, group := range groups {
		window := group.window
		window.UAOS = featureValues(window.Samples["ua_os"])
		window.TTLPaths = featureValues(window.Samples["ttl_path"])
		window.TCPStacks = featureValues(window.Samples["tcp_stack"])
		window.TLSStacks = featureValues(window.Samples["tls_stack"])
		window.DHCPProfiles = featureValues(window.Samples["dhcp_stack"])
		for source := range group.sources {
			window.Sources = append(window.Sources, source)
		}
		sort.Strings(window.Sources)
		sort.Slice(window.Records, func(i, j int) bool {
			if window.Records[i].EventID != window.Records[j].EventID {
				return window.Records[i].EventID < window.Records[j].EventID
			}
			if window.Records[i].Source != window.Records[j].Source {
				return window.Records[i].Source < window.Records[j].Source
			}
			return window.Records[i].InstanceID < window.Records[j].InstanceID
		})
		window.ID = stableSharedBehaviorID(window.SensorID, window.CampusID, window.AccessDomain, window.IP, from.Format(time.RFC3339Nano), to.Format(time.RFC3339Nano))
		sort.Strings(window.EventIDs)
		out = append(out, window)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, nil
}

func confirmedSharedBehaviorEvidence(window sharedaccess.Window, item sharedaccess.BehaviorAssessment, minBound int) (evidence.Evidence, bool) {
	_, supported := sharedBehaviorAnchorExplanation(item.StrongAnchor)
	if item.Status != "confirmed" || !supported || item.DeviceLowerBound < minBound || item.CoverageState != "verified" || !window.Complete || !window.CoverageVerified || len(window.Conflicts) > 0 || len(window.Sources) == 0 || len(window.Records) == 0 {
		return evidence.Evidence{}, false
	}
	window.StrongAnchor, window.DeviceLowerBound = item.StrongAnchor, item.DeviceLowerBound
	return evidence.Evidence{
		EvidenceID: window.ID, IP: window.IP, Type: "shared_access_window", Window: window.To.Sub(window.From).String(),
		Score: item.Confidence, Confidence: float64(item.Confidence) / 100, Severity: "info",
		Reason:  "高置信共享网关观察；仍须通过来源注册、权威账号归属、会话连续性和人工复核",
		Samples: []string{}, CreatedAt: window.LastObservedAt.UTC().Format(time.RFC3339Nano), SharedAccess: &window,
	}, true
}

func featureValues(values map[string]sharedaccess.FeatureSample) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func mergeIEEE1905AssociationWindows(windows []sharedaccess.Window, groups []ieee1905AssociationGroup, from, to time.Time, complete bool, coverageReasons []string) []sharedaccess.Window {
	indexes := map[string]int{}
	for index := range windows {
		key := strings.Join([]string{windows[index].SensorID, windows[index].CampusID, windows[index].AccessDomain, windows[index].IP}, "\x00")
		indexes[key] = index
	}
	for _, group := range groups {
		if net.ParseIP(group.GatewayIP) == nil || len(group.Clients) == 0 || group.LastSeen.Before(from) || group.LastSeen.After(to) {
			continue
		}
		key := strings.Join([]string{group.SensorID, group.CampusID, group.AccessDomain, group.GatewayIP}, "\x00")
		index, found := indexes[key]
		if !found {
			window := sharedaccess.Window{
				RuleVersion: sharedaccess.RuleVersion, IP: group.GatewayIP, SensorID: group.SensorID,
				CampusID: group.CampusID, AccessDomain: group.AccessDomain, From: from, To: to,
				LastObservedAt: group.LastSeen, Complete: complete, CoverageVerified: complete,
				Samples: map[string]map[string]sharedaccess.FeatureSample{}, Conflicts: append([]string{}, coverageReasons...),
				Sources: []string{"packet-sidecar"},
			}
			window.ID = stableSharedBehaviorID(window.SensorID, window.CampusID, window.AccessDomain, window.IP, from.Format(time.RFC3339Nano), to.Format(time.RFC3339Nano))
			windows = append(windows, window)
			index = len(windows) - 1
			indexes[key] = index
		}
		window := &windows[index]
		if group.LastSeen.After(window.LastObservedAt) {
			window.LastObservedAt = group.LastSeen
		}
		window.AssociatedClients = append([]string{}, group.Clients...)
		if window.Samples == nil {
			window.Samples = map[string]map[string]sharedaccess.FeatureSample{}
		}
		window.Samples["ieee1905_association"] = map[string]sharedaccess.FeatureSample{}
		for _, client := range group.Clients {
			at := group.ClientLastSeen[client]
			if at.IsZero() {
				at = group.LastSeen
			}
			bucket := at.UnixMilli() / 5000
			window.Samples["ieee1905_association"][client] = sharedaccess.FeatureSample{Count: 1, Buckets: []int64{bucket}}
		}
		sourcePresent := false
		for _, source := range window.Sources {
			if source == "packet-sidecar" {
				sourcePresent = true
			}
		}
		if !sourcePresent {
			window.Sources = append(window.Sources, "packet-sidecar")
			sort.Strings(window.Sources)
		}
		seenEvents := map[string]bool{}
		for _, eventID := range window.EventIDs {
			seenEvents[eventID] = true
		}
		for _, eventID := range group.EventIDs {
			if eventID == "" || seenEvents[eventID] || len(window.EventIDs) >= 64 {
				continue
			}
			seenEvents[eventID] = true
			window.EventIDs = append(window.EventIDs, eventID)
			window.Records = append(window.Records, sharedaccess.RecordRef{EventID: eventID, Source: "packet-sidecar"})
		}
		sort.Strings(window.EventIDs)
	}
	sort.Slice(windows, func(i, j int) bool { return windows[i].IP < windows[j].IP })
	return windows
}

func (s *DBStore) sharedBehaviorRouter(ctx context.Context, endpointID, ip string, at time.Time) (sharedaccess.BehaviorRouterContext, error) {
	var raw []byte
	var independentRole bool
	err := s.pg.db.QueryRowContext(ctx, `SELECT assessment,EXISTS(
 SELECT 1 FROM router_evidence_facts f
 WHERE f.assessment_id=router_assessments.assessment_id AND f.expires_at>$3
 AND f.source_family<>'shared_gateway_behavior' AND f.score>0 AND NOT f.conflict AND NOT f.exclusion
 AND COALESCE(f.data->>'role','') IN('router','ap')
 AND COALESCE(f.data->>'brand_reference_only','false')<>'true'
) FROM router_assessments
WHERE expires_at>$3 AND (($1<>'' AND (endpoint_id=$1
 OR (endpoint_id='' AND $1 LIKE 'mac:%' AND mac=substring($1 from 5))))
 OR ($1='' AND ip=NULLIF($2,'')::inet AND endpoint_id='' AND mac=''))
ORDER BY CASE WHEN $1<>'' AND endpoint_id=$1 THEN 0 ELSE 1 END,
	CASE status WHEN 'confirmed' THEN 0 WHEN 'likely' THEN 1 ELSE 2 END,confidence DESC,last_seen DESC LIMIT 1`, endpointID, ip, at).Scan(&raw, &independentRole)
	if err == sql.ErrNoRows {
		return sharedaccess.BehaviorRouterContext{}, nil
	}
	if err != nil {
		return sharedaccess.BehaviorRouterContext{}, err
	}
	var item evidence.RouterAssessment
	if err = json.Unmarshal(raw, &item); err != nil {
		return sharedaccess.BehaviorRouterContext{}, err
	}
	if !independentRole {
		item.Role, item.Status, item.Confidence = "", "", 0
	}
	return sharedaccess.BehaviorRouterContext{AssessmentID: item.AssessmentID, Brand: item.Brand, Model: item.Model, Role: item.Role, Status: item.Status, Confidence: item.Confidence, BrandAttribution: item.BrandAttribution}, nil
}

func (s *DBStore) persistSharedBehavior(ctx context.Context, item sharedaccess.BehaviorAssessment) error {
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO shared_behavior_observations(
 observation_id,sensor_id,campus_id,access_domain,ip,endpoint_id,router_assessment_id,status,confidence,
 signal_groups,rule_version,coverage_state,first_seen,last_seen,window_start,window_end,expires_at,observation)
VALUES($1,$2,$3,$4,$5::inet,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
ON CONFLICT(observation_id) DO UPDATE SET endpoint_id=EXCLUDED.endpoint_id,router_assessment_id=EXCLUDED.router_assessment_id,
 status=EXCLUDED.status,confidence=EXCLUDED.confidence,signal_groups=EXCLUDED.signal_groups,
 rule_version=EXCLUDED.rule_version,coverage_state=EXCLUDED.coverage_state,
 last_seen=CASE WHEN shared_behavior_observations.last_seen>=shared_behavior_observations.window_end
 THEN EXCLUDED.last_seen ELSE GREATEST(shared_behavior_observations.last_seen,EXCLUDED.last_seen) END,
 expires_at=EXCLUDED.expires_at,observation=EXCLUDED.observation,updated_at=now()`,
		item.ObservationID, item.SensorID, item.CampusID, item.AccessDomain, item.IP, item.EndpointID, item.Router.AssessmentID,
		item.Status, item.Confidence, item.SignalGroups, item.RuleVersion, item.CoverageState, item.FirstSeen, item.LastSeen,
		item.WindowStart, item.WindowEnd, item.ExpiresAt, raw)
	if err != nil {
		return err
	}
	// Repair history written by older workers that interpreted the UTC signal
	// stream's zone-less ClickHouse text as Asia/Shanghai. A history timestamp
	// for this immutable observation window must remain inside that window.
	_, err = tx.ExecContext(ctx, `UPDATE shared_behavior_observation_history SET observed_at=$2
WHERE observation_id=$1 AND (observed_at<$3 OR observed_at>$4)`, item.ObservationID, item.LastSeen, item.WindowStart, item.WindowEnd)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO shared_behavior_observation_history(
 observation_id,status,confidence,signal_groups,coverage_state,rule_version,observation,observed_at)
SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE NOT EXISTS(
 SELECT 1 FROM shared_behavior_observation_history WHERE observation_id=$1 AND status=$2 AND confidence=$3
 AND signal_groups=$4 AND coverage_state=$5 AND rule_version=$6)`, item.ObservationID, item.Status, item.Confidence, item.SignalGroups, item.CoverageState, item.RuleVersion, raw, item.LastSeen)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if item.Status == "confirmed" {
		s.invalidateConfirmedSharedCache()
	}
	return nil
}

func (s *DBStore) materializeSharedBehavior(ctx context.Context, sensorID string, now time.Time) (int, error) {
	windowEnd := now.UTC().Add(-90 * time.Second).Truncate(5 * time.Minute)
	windowStart := windowEnd.Add(-10 * time.Minute)
	if err := s.syncIEEE1905Associations(ctx, sensorID, windowStart, now, windowEnd); err != nil {
		return 0, err
	}
	associationGroups, err := s.activeIEEE1905AssociationGroups(ctx, sensorID, windowStart, windowEnd)
	if err != nil {
		return 0, err
	}
	rows, err := s.sharedBehaviorSignalRows(ctx, sensorID, windowStart, windowEnd)
	if err != nil {
		return 0, err
	}
	complete, coverageReasons, err := s.sharedBehaviorCoverage(ctx, sensorID, windowEnd)
	if err != nil {
		return 0, err
	}
	if s.skipCaptureVerification {
		complete = true
		coverageReasons = nil
	}
	if !complete {
		state, _ := json.Marshal(map[string]any{"as_of": windowEnd, "window_start": windowStart, "coverage_verified": false, "coverage_blockers": coverageReasons})
		_, err = s.pg.db.ExecContext(ctx, `INSERT INTO read_model_runtime_state(name,state,updated_at) VALUES('shared-behavior',$1,now()) ON CONFLICT(name) DO UPDATE SET state=EXCLUDED.state,updated_at=now()`, state)
		return 0, err
	}
	windows, err := buildSharedBehaviorWindows(rows, windowStart, windowEnd, complete, coverageReasons)
	if err != nil {
		return 0, err
	}
	windows = mergeIEEE1905AssociationWindows(windows, associationGroups, windowStart, windowEnd, complete, coverageReasons)
	// The mirror can contain many thousands of ordinary one-stack endpoints.
	// Resolve endpoint and router profiles only for windows that can already
	// produce an observation, or that may become a strong model-backed result
	// after the device-model join. This keeps PostgreSQL work proportional to
	// shared-access leads instead of total campus address cardinality.
	// 读取动态共享评分配置（5 秒缓存），用于本轮行为预筛与打分计算。
	scoring := s.ActiveSharedScoringConfig(ctx)
	potential := windows[:0]
	for _, window := range windows {
		if sharedBehaviorPotentialWindowWithConfig(window, scoring, s.deviceBound()) {
			potential = append(potential, window)
		}
	}
	windows = potential
	directItems := map[string]sharedaccess.BehaviorAssessment{}
	windowIPs := make([]string, 0, len(windows))
	for _, window := range windows {
		if item, present := sharedaccess.AssessBehaviorWithConfig(window.ID, "", window, sharedaccess.BehaviorRouterContext{}, scoring, s.deviceBound()); present && item.Status == "candidate" && len(item.SignalGroups) == 1 && item.SignalGroups[0] == "tcp_stack" {
			directItems[window.ID] = item
			continue
		}
		windowIPs = append(windowIPs, window.IP)
	}
	knownRows, err := s.sharedBehaviorKnownDeviceRows(ctx, sensorID, windowIPs, windowEnd.Add(-24*time.Hour), windowEnd)
	if err != nil {
		return 0, err
	}
	currentModels, err := s.sharedBehaviorModelRows(ctx, sensorID, windowIPs, windowStart, windowEnd, 5000)
	if err != nil {
		return 0, err
	}
	modelSamples := sharedBehaviorModelSamples(currentModels)
	modelRowsByScope := map[string][]sharedBehaviorKnownDeviceRow{}
	for _, row := range currentModels {
		key := strings.Join([]string{row.SensorID, row.CampusID, row.AccessDomain, row.IP}, "\x00")
		modelRowsByScope[key] = append(modelRowsByScope[key], row)
	}
	knownDevices := sharedBehaviorKnownDevices(knownRows)
	written := 0
	currentIDs := []string{}
	var profileKeys []SharedObservationProfileKey
	for _, window := range windows {
		key := strings.Join([]string{window.SensorID, window.CampusID, window.AccessDomain, window.IP}, "\x00")
		item, present := directItems[window.ID]
		if !present {
			if len(modelSamples[key]) > 0 {
				window.Samples["device_model"] = modelSamples[key]
			}
			appendSharedBehaviorModelRefs(&window, modelRowsByScope[key], key)
			item, present = sharedaccess.AssessBehaviorWithConfig(window.ID, "", window, sharedaccess.BehaviorRouterContext{}, scoring, s.deviceBound())
			if !present {
				continue
			}
		}
		// 仅对已确认窗口或已满足前台流量视图多维门槛（ttl_path+tls_stack / ua_os 或 dhcp_stack 组合 / ieee1905）的高价值候选解析终端与路由器画像，
		// 既避免对全校普通单栈 IP 产生 N+1 压力，也让标准单机链路的共享列表可展示关联路由器与终端信息。
		if item.Status == "confirmed" || sharedBehaviorTrafficVisible(item) {
			attribution, found, resolveErr := s.ResolveDeviceAt(ctx, DomainObservation{IP: window.IP, Timestamp: window.LastObservedAt.Format(time.RFC3339Nano), SensorID: window.SensorID, CampusID: window.CampusID})
			if resolveErr != nil {
				return written, resolveErr
			}
			endpointID := ""
			if found && !attribution.Conflict {
				endpointID = attribution.EndpointID
			} else if found && attribution.Conflict {
				window.Complete = false
				window.CoverageVerified = false
				window.Conflicts = append(window.Conflicts, "ambiguous_endpoint_association")
			}
			router, routerErr := s.sharedBehaviorRouter(ctx, endpointID, window.IP, window.LastObservedAt)
			if routerErr != nil {
				return written, routerErr
			}
			item, present = sharedaccess.AssessBehaviorWithConfig(window.ID, endpointID, window, router, scoring, s.deviceBound())
			if !present {
				continue
			}
		}
		item.KnownDevices = append([]sharedaccess.KnownDevice{}, knownDevices[key]...)
		item.ReferenceDeviceCount24h = len(item.KnownDevices)
		item.KnownDeviceCount = item.DeviceLowerBound
		if item.KnownDeviceCount > 0 {
			item.KnownDeviceBasis = item.StrongAnchor
			item.KnownDeviceWindow = "10m"
			if item.StrongAnchor == "ieee1905_association" {
				item.KnownDeviceWindow = "current"
			}
		}
		item = constrainUnanchoredSharedBehavior(item)
		if err = s.persistSharedBehavior(ctx, item); err != nil {
			return written, err
		}
		profileKeys = append(profileKeys, SharedObservationProfileKey{
			SensorID: item.SensorID, CampusID: item.CampusID, EndpointID: item.EndpointID,
			IP: item.IP, ObservedAt: item.LastSeen,
		})
		if err = s.writeSharedGatewayRouterEvidence(ctx, item); err != nil {
			return written, err
		}
		if bridge, ok := confirmedSharedBehaviorEvidence(window, item, s.deviceBound()); ok {
			if err = s.WriteEvidence(ctx, []evidence.Evidence{bridge}); err != nil {
				return written, err
			}
		}
		currentIDs = append(currentIDs, item.ObservationID)
		written++
	}
	// An empty complete window must retire previous hits without deleting history.
	if complete {
		if err = s.publishSharedBehaviorCurrent(ctx, sensorID, currentIDs); err != nil {
			return written, err
		}
	}
	if err = enqueueSharedDeviceProfileJobsForObservationsDB(ctx, s.pg.db, profileKeys); err != nil {
		return written, err
	}
	state, _ := json.Marshal(map[string]any{"as_of": windowEnd, "window_start": windowStart, "rows": len(rows), "observations": written, "coverage_verified": complete, "coverage_blockers": coverageReasons})
	_, err = s.pg.db.ExecContext(ctx, `INSERT INTO read_model_runtime_state(name,state,updated_at) VALUES('shared-behavior',$1,now())
ON CONFLICT(name) DO UPDATE SET state=EXCLUDED.state,updated_at=now()`, state)
	return written, err
}

func sharedBehaviorTrafficVisible(item sharedaccess.BehaviorAssessment) bool {
	if slices.Contains(item.SignalGroups, sharedaccess.SharedScoringSignalIEEE1905Association) {
		return true
	}
	if slices.Contains(item.SignalGroups, sharedaccess.SharedScoringSignalTTLPath) &&
		slices.Contains(item.SignalGroups, sharedaccess.SharedScoringSignalTLSStack) {
		return true
	}
	// 当用户关闭 ttl_path 或 tls_stack 后，包含 ua_os 或 dhcp_stack 的任意 ≥2 组已启用协议信号仍须可见；
	// 仅由 tcp_stack + ttl_path 组成的纯传输层组合保持原有过滤语义不触发逐 IP 路由器归因。
	protocolCount := 0
	hasHigherLayerAnchor := false
	for _, group := range item.SignalGroups {
		switch group {
		case sharedaccess.SharedScoringSignalTTLPath,
			sharedaccess.SharedScoringSignalTLSStack,
			sharedaccess.SharedScoringSignalTCPStack:
			protocolCount++
		case sharedaccess.SharedScoringSignalUAOS,
			sharedaccess.SharedScoringSignalDHCPStack:
			protocolCount++
			hasHigherLayerAnchor = true
		}
	}
	return hasHigherLayerAnchor && protocolCount >= 2
}

func sharedBehaviorPotentialWindow(window sharedaccess.Window, minBound int) bool {
	return sharedBehaviorPotentialWindowWithConfig(window, sharedaccess.DefaultBehaviorScoringConfig(), minBound)
}

func sharedBehaviorPotentialWindowWithConfig(window sharedaccess.Window, scoring sharedaccess.BehaviorScoringConfig, minBound int) bool {
	if _, present := sharedaccess.AssessBehaviorWithConfig("prefilter", "", window, sharedaccess.BehaviorRouterContext{}, scoring, minBound); present {
		return true
	}
	tcpSig, _ := scoring.Signal(sharedaccess.SharedScoringSignalTCPStack)
	tlsSig, _ := scoring.Signal(sharedaccess.SharedScoringSignalTLSStack)
	for _, source := range window.Sources {
		if source == "shared-syn-sidecar" {
			return tlsSig.Enabled && window.HasRepeatedFeature("tls_stack")
		}
	}
	// Explicit device models are joined in the next stage. Preserve windows
	// where TCP/TLS diversity could corroborate two repeated concrete models.
	return (tcpSig.Enabled && window.HasRepeatedFeature("tcp_stack")) ||
		(tlsSig.Enabled && window.HasRepeatedFeature("tls_stack"))
}

// constrainUnanchoredSharedBehavior keeps protocol-stack diversity from being
// promoted to a confirmed shared gateway unless an independent device anchor
// (two known devices, a confirmed router role, or an IEEE 1905 association)
// supports it.
func constrainUnanchoredSharedBehavior(item sharedaccess.BehaviorAssessment) sharedaccess.BehaviorAssessment {
	if item.KnownDeviceCount >= 2 || (item.Router.Role == "router" && item.Router.Status == "confirmed") {
		return item
	}
	for _, group := range item.SignalGroups {
		if group == "ieee1905_association" {
			return item
		}
	}
	if item.Status != "likely" && item.Status != "confirmed" {
		return item
	}
	item.Status = "candidate"
	if item.Confidence > 59 {
		item.Confidence = 59
	}
	item.Reasons = []string{"协议栈差异尚未对应至少两台独立设备，仅保留共享候选"}
	return item
}

func sharedBehaviorAnchorExplanation(anchor string) (string, bool) {
	switch anchor {
	case "ieee1905_association":
		return "IEEE 1905.1/EasyMesh 当前关联状态表明多个终端接入同一设备，地址租约确认关联设备的 IP 归属", true
	default:
		return "", false
	}
}

func (s *DBStore) writeSharedGatewayRouterEvidence(ctx context.Context, item sharedaccess.BehaviorAssessment) error {
	explanation, supported := sharedBehaviorAnchorExplanation(item.StrongAnchor)
	if item.CoverageState != "verified" || item.Status != "confirmed" || !supported || item.DeviceLowerBound < s.deviceBound() || len(item.Conflicts) > 0 {
		return nil
	}
	behaviorGroups := []string{}
	for _, group := range item.SignalGroups {
		if group != "router_identity" {
			behaviorGroups = append(behaviorGroups, group)
		}
	}
	if len(behaviorGroups) < 2 {
		return nil
	}
	var raw []byte
	err := s.pg.db.QueryRowContext(ctx, `SELECT assessment FROM router_assessments
WHERE ip=$1::inet AND (($2<>'' AND (endpoint_id=$2
 OR (endpoint_id='' AND $2 LIKE 'mac:%' AND mac=substring($2 from 5))))
 OR ($2='' AND endpoint_id='' AND mac=''))
ORDER BY (endpoint_id=$2 AND $2<>'') DESC,(mac<>'') DESC,(expires_at>$3) DESC,
 infrastructure ASC,ambiguous ASC,confidence DESC,last_seen DESC LIMIT 1`, item.IP, item.EndpointID, item.LastSeen).Scan(&raw)
	router := evidence.RouterAssessment{}
	if err == sql.ErrNoRows {
		err = nil
	}
	if err != nil {
		return err
	}
	if len(raw) > 0 {
		err = json.Unmarshal(raw, &router)
	}
	if err != nil {
		return err
	}
	if router.AssessmentID == "" {
		router.AssessmentID = stableSharedBehaviorID("router-assessment", item.EndpointID, item.IP)
		router.EndpointID, router.IP, router.AssociationQuality = item.EndpointID, item.IP, "shared_gateway_window"
		if strings.HasPrefix(item.EndpointID, "mac:") {
			router.MAC = strings.TrimPrefix(item.EndpointID, "mac:")
		}
	}
	sort.Strings(behaviorGroups)
	score := item.Confidence
	if score < 60 {
		score = 60
	}
	if score > 85 {
		score = 85
	}
	ruleVersion := fingerprint.DefaultRouterRuleSet().Version
	expiresAt := item.WindowEnd.Add(20 * time.Minute)
	evidenceID := stableSharedBehaviorID("router-role", router.AssessmentID, strings.Join(behaviorGroups, ","))
	brand, series, model := router.Brand, router.Series, router.Model
	if router.BrandReferenceOnly && !router.BrandAttribution {
		brand, series, model = "", "", ""
	}
	bridge := evidence.RouterEvidence{
		EvidenceID: evidenceID, AssessmentID: router.AssessmentID, Kind: "router_signal",
		EndpointID: router.EndpointID, IP: router.IP, MAC: router.MAC, Brand: brand,
		Series: series, Model: model, Role: "router", Source: "shared-behavior-materializer",
		BrandAttribution: router.BrandAttribution,
		SourceFamily:     "shared_gateway_behavior", SourceEventType: "shared_access_window",
		SensorID: item.SensorID, SharedObservationID: item.ObservationID,
		RawValue: strings.Join(behaviorGroups, ","), Strength: "strong", Score: score,
		RuleID: "verified-shared-gateway-role", RuleVersion: ruleVersion,
		Explanation:        explanation,
		AssociationQuality: router.AssociationQuality, Ambiguous: router.Ambiguous,
		FirstSeen: item.FirstSeen.UTC().Format(time.RFC3339Nano), LastSeen: item.LastSeen.UTC().Format(time.RFC3339Nano),
		ExpiresAt: expiresAt.UTC().Format(time.RFC3339Nano), EventIDs: append([]string{}, item.EventIDs...),
	}
	if len(bridge.EventIDs) > 20 {
		bridge.EventIDs = bridge.EventIDs[:20]
	}
	return s.WriteRouterObservations(ctx, evidence.RouterResult{RuleVersion: ruleVersion, ShadowMode: true, Evidence: []evidence.RouterEvidence{bridge}})
}

func sharedBehaviorModelSamples(rows []sharedBehaviorKnownDeviceRow) map[string]map[string]sharedaccess.FeatureSample {
	result := map[string]map[string]sharedaccess.FeatureSample{}
	for _, row := range rows {
		key := strings.Join([]string{row.SensorID, row.CampusID, row.AccessDomain, row.IP}, "\x00")
		if result[key] == nil {
			result[key] = map[string]sharedaccess.FeatureSample{}
		}
		result[key][row.Value] = sharedaccess.FeatureSample{Count: row.Count, Buckets: row.Buckets}
	}
	return result
}

func (s *DBStore) publishSharedBehaviorCurrent(ctx context.Context, sensorID string, ids []string) error {
	if ids == nil {
		ids = []string{}
	}
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `UPDATE shared_behavior_observations SET current=(observation_id=ANY($2::text[])),observation=jsonb_set(observation,'{current}',to_jsonb(observation_id=ANY($2::text[]))),updated_at=now()
WHERE sensor_id=$1 AND (current OR observation_id=ANY($2::text[])) AND current IS DISTINCT FROM (observation_id=ANY($2::text[]))`, sensorID, ids)
	if err != nil {
		return err
	}
	// A derived gateway role is eligible only while the exact supporting
	// shared window remains current. Legacy bridges have no provenance link;
	// retire them when this sensor publishes a complete replacement window.
	rows, err := tx.QueryContext(ctx, `UPDATE router_evidence_facts f SET expires_at=LEAST(f.expires_at,now())
WHERE f.source_family='shared_gateway_behavior' AND f.expires_at>now()
AND (f.data->>'sensor_id'=$1 OR (COALESCE(f.data->>'shared_observation_id','')='' AND EXISTS(
 SELECT 1 FROM shared_behavior_observations legacy WHERE legacy.sensor_id=$1 AND legacy.ip=f.ip
 AND (legacy.router_assessment_id=f.assessment_id OR (legacy.endpoint_id<>'' AND legacy.endpoint_id=f.endpoint_id))
)))
AND NOT EXISTS(
 SELECT 1 FROM shared_behavior_observations o
 WHERE o.observation_id=f.data->>'shared_observation_id' AND o.sensor_id=f.data->>'sensor_id'
 AND o.ip=f.ip AND o.current AND o.rule_version=$2 AND o.status='confirmed' AND o.coverage_state='verified'
 AND o.window_end>now()-interval '20 minutes' AND o.expires_at>now()
 AND COALESCE(o.observation->>'strong_anchor','')<>'' AND COALESCE((o.observation->>'device_lower_bound')::int,0)>=$3
) RETURNING f.assessment_id`, sensorID, sharedaccess.BehaviorRuleVersion, s.deviceBound())
	if err != nil {
		return err
	}
	touched := map[string]bool{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		touched[id] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for id := range touched {
		if err = rebuildRouterAssessment(ctx, tx, id, time.Now().UTC()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func appendSharedBehaviorModelRefs(w *sharedaccess.Window, rows []sharedBehaviorKnownDeviceRow, key string) {
	events := map[string]bool{}
	sources := map[string]bool{}
	refs := map[string]bool{}
	for _, id := range w.EventIDs {
		events[id] = true
	}
	for _, source := range w.Sources {
		sources[source] = true
	}
	for _, ref := range w.Records {
		refs[strings.Join([]string{ref.EventID, ref.Source, ref.InstanceID}, "\x00")] = true
	}
	for _, row := range rows {
		if key != strings.Join([]string{row.SensorID, row.CampusID, row.AccessDomain, row.IP}, "\x00") {
			continue
		}
		for _, id := range row.EventIDs {
			if id != "" && !events[id] && len(w.EventIDs) < 64 {
				events[id] = true
				w.EventIDs = append(w.EventIDs, id)
			}
		}
		for _, source := range row.Sources {
			if source != "" && !sources[source] {
				sources[source] = true
				w.Sources = append(w.Sources, source)
			}
		}
		for _, ref := range row.EventRefs {
			if len(ref) < 2 || ref[0] == "" || ref[1] == "" {
				continue
			}
			instance := ""
			if len(ref) > 2 {
				instance = ref[2]
			}
			id := strings.Join([]string{ref[0], ref[1], instance}, "\x00")
			if !refs[id] && len(w.Records) < 64 {
				refs[id] = true
				w.Records = append(w.Records, sharedaccess.RecordRef{EventID: ref[0], Source: ref[1], InstanceID: instance})
			}
		}
	}
	sort.Strings(w.EventIDs)
	sort.Strings(w.Sources)
}
