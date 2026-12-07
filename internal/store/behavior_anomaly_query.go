package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"proxy-sentinel/internal/behavioranomaly"
)

// BehaviorAnomalySource 为控制面提供只读的异常行为特征聚合采集与实名账号反查接口。
type BehaviorAnomalySource interface {
	CollectBehaviorAnomalyObservations(ctx context.Context, cfg behavioranomaly.Config, customRules []behavioranomaly.CustomRule) (behavioranomaly.ObservationBatch, error)
}

// BehaviorAnomalyAccountResolver 为异常线索反查给定时刻唯一在线的实名账号。
type BehaviorAnomalyAccountResolver interface {
	LookupBehaviorAnomalyAccount(ctx context.Context, ip string, at time.Time) (string, error)
}

// CollectBehaviorAnomalyObservations 从 ClickHouse 现有流量表低内存聚合四类异常上网行为候选。
// 所有查询均严格限制 max_threads=2、max_memory_usage=256MiB、max_execution_time=25s，避免冲击现场采集。
func (s *ClickHouseStore) CollectBehaviorAnomalyObservations(ctx context.Context, cfg behavioranomaly.Config, customRules []behavioranomaly.CustomRule) (behavioranomaly.ObservationBatch, error) {
	cfg = cfg.Normalize()
	now := time.Now().UTC()
	batch := behavioranomaly.ObservationBatch{Now: now}
	lookback := cfg.LookbackHours
	if lookback < 1 {
		lookback = 24
	}

	// 1. 情报 / 矿池 / 穿透 / 合规高危域名候选
	domainPredicates := buildDomainIndicatorPredicates(customRules)
	if domainPredicates != "" {
		sql := fmt.Sprintf(`
SELECT
  subject_ip,
  any(campus_id) AS campus_id,
  any(sensor_id) AS sensor_id,
  domain,
  count() AS hits,
  formatDateTime(min(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS first_seen,
  formatDateTime(max(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS last_seen
FROM (
  SELECT
    subject_ip,
    campus_id,
    sensor_id,
    timestamp,
    lower(arrayJoin(arrayConcat(snis, hosts, if(dns_query != '', [dns_query], [])))) AS domain
  FROM ai_relay_domain_candidates_v1
  WHERE timestamp >= now() - INTERVAL %d HOUR
)
WHERE domain != '' AND (%s)
GROUP BY subject_ip, domain
ORDER BY hits DESC
LIMIT 500
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, domainPredicates)
		if data, err := s.query(ctx, sql); err == nil {
			_ = scanJSONLines(data, func(line []byte) error {
				var row struct {
					SubjectIP string `json:"subject_ip"`
					CampusID  string `json:"campus_id"`
					SensorID  string `json:"sensor_id"`
					Domain    string `json:"domain"`
					Hits      int64  `json:"hits"`
					FirstSeen string `json:"first_seen"`
					LastSeen  string `json:"last_seen"`
				}
				if err := json.Unmarshal(line, &row); err != nil {
					return err
				}
				batch.DomainHits = append(batch.DomainHits, behavioranomaly.DomainObservation{
					SubjectIP: row.SubjectIP,
					CampusID:  row.CampusID,
					SensorID:  row.SensorID,
					Domain:    row.Domain,
					Hits:      row.Hits,
					FirstSeen: parseRFCTime(row.FirstSeen, now),
					LastSeen:  parseRFCTime(row.LastSeen, now),
				})
				return nil
			})
		}
	}

	// 2. 高熵长子域 / DNS 隧道候选（在 Go 端按 eTLD+1 与香农熵做二次精准过滤）
	subSQL := fmt.Sprintf(`
SELECT
  subject_ip,
  any(campus_id) AS campus_id,
  any(sensor_id) AS sensor_id,
  count() AS total_reqs,
  uniq(domain) AS uniq_subdomains,
  round(avg(length(domain)), 1) AS avg_len,
  max(length(splitByChar('.', domain)[1])) AS max_label_len,
  arraySlice(groupUniqArray(8)(domain), 1, 8) AS sample_domains,
  formatDateTime(min(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS first_seen,
  formatDateTime(max(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS last_seen
FROM (
  SELECT
    subject_ip,
    campus_id,
    sensor_id,
    timestamp,
    lower(arrayJoin(arrayConcat(snis, hosts, if(dns_query != '', [dns_query], [])))) AS domain
  FROM ai_relay_domain_candidates_v1
  WHERE timestamp >= now() - INTERVAL %d HOUR
)
WHERE domain != '' AND position(domain, '.') > 0 AND NOT match(domain, '^[0-9.:\\[\\]]+$')
GROUP BY subject_ip, arrayStringConcat(arraySlice(splitByChar('.', domain), -2), '.')
HAVING uniq_subdomains >= %d AND max_label_len >= %d
ORDER BY uniq_subdomains DESC
LIMIT 200
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, cfg.DNSTunnelMinSubdomains, cfg.DNSTunnelMinLabelLen)
	if data, err := s.query(ctx, subSQL); err == nil {
		_ = scanJSONLines(data, func(line []byte) error {
			var row struct {
				SubjectIP        string   `json:"subject_ip"`
				CampusID         string   `json:"campus_id"`
				SensorID         string   `json:"sensor_id"`
				TotalReqs        int64    `json:"total_reqs"`
				UniqueSubdomains int64    `json:"uniq_subdomains"`
				AvgLen           float64  `json:"avg_len"`
				MaxLabelLen      int      `json:"max_label_len"`
				SampleDomains    []string `json:"sample_domains"`
				FirstSeen        string   `json:"first_seen"`
				LastSeen         string   `json:"last_seen"`
			}
			if err := json.Unmarshal(line, &row); err != nil {
				return err
			}
			batch.SubdomainBursts = append(batch.SubdomainBursts, behavioranomaly.SubdomainBurstObservation{
				SubjectIP:        row.SubjectIP,
				CampusID:         row.CampusID,
				SensorID:         row.SensorID,
				TotalReqs:        row.TotalReqs,
				UniqueSubdomains: row.UniqueSubdomains,
				AvgLength:        row.AvgLen,
				MaxLabelLen:      row.MaxLabelLen,
				SampleDomains:    row.SampleDomains,
				FirstSeen:        parseRFCTime(row.FirstSeen, now),
				LastSeen:         parseRFCTime(row.LastSeen, now),
			})
			return nil
		})
	}

	// 3. RITA 风格周期性心跳信标（最近 12 小时）
	beaconHours := lookback
	if beaconHours > 12 {
		beaconHours = 12
	}
	beaconSQL := fmt.Sprintf(`
WITH intervals AS (
  SELECT
    subject_ip,
    campus_id,
    sensor_id,
    domain,
    timestamp,
    dateDiff('second', lagInFrame(timestamp) OVER (PARTITION BY subject_ip, domain ORDER BY timestamp), timestamp) AS dt
  FROM (
    SELECT
      subject_ip,
      campus_id,
      sensor_id,
      timestamp,
      lower(arrayJoin(arrayConcat(snis, hosts))) AS domain
    FROM ai_relay_domain_candidates_v1
    WHERE timestamp >= now() - INTERVAL %d HOUR
  )
  WHERE domain != ''
)
SELECT
  subject_ip,
  any(campus_id) AS campus_id,
  any(sensor_id) AS sensor_id,
  domain,
  count() AS beacons,
  round(dateDiff('second', min(timestamp), max(timestamp)) / 3600.0, 2) AS span_h,
  round(avg(dt), 1) AS avg_dt_s,
  round(stddevPop(dt), 2) AS std_dt_s,
  round(if(avg(dt) > 0, stddevPop(dt) / avg(dt), 99), 4) AS cv,
  formatDateTime(min(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS first_seen,
  formatDateTime(max(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS last_seen
FROM intervals
WHERE dt >= 20 AND dt <= 7200
GROUP BY subject_ip, domain
HAVING beacons >= %d AND span_h >= %.2f AND cv <= %.4f
ORDER BY cv ASC, beacons DESC
LIMIT 200
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=25
FORMAT JSONEachRow`, beaconHours, cfg.BeaconMinCount, cfg.BeaconMinSpanHours, cfg.BeaconMaxCV)
	if data, err := s.query(ctx, beaconSQL); err == nil {
		_ = scanJSONLines(data, func(line []byte) error {
			var row struct {
				SubjectIP string  `json:"subject_ip"`
				CampusID  string  `json:"campus_id"`
				SensorID  string  `json:"sensor_id"`
				Domain    string  `json:"domain"`
				Beacons   int64   `json:"beacons"`
				SpanH     float64 `json:"span_h"`
				AvgDtS    float64 `json:"avg_dt_s"`
				StdDtS    float64 `json:"std_dt_s"`
				CV        float64 `json:"cv"`
				FirstSeen string  `json:"first_seen"`
				LastSeen  string  `json:"last_seen"`
			}
			if err := json.Unmarshal(line, &row); err != nil {
				return err
			}
			batch.Beacons = append(batch.Beacons, behavioranomaly.BeaconObservation{
				SubjectIP:    row.SubjectIP,
				CampusID:     row.CampusID,
				SensorID:     row.SensorID,
				Domain:       row.Domain,
				Count:        row.Beacons,
				SpanHours:    row.SpanH,
				AvgIntervalS: row.AvgDtS,
				StdIntervalS: row.StdDtS,
				CV:           row.CV,
				FirstSeen:    parseRFCTime(row.FirstSeen, now),
				LastSeen:     parseRFCTime(row.LastSeen, now),
			})
			return nil
		})
	}

	// 4. 7 天个人历史基线偏离与深夜（01:00-05:00 Asia/Shanghai）爆发
	baseSQL := fmt.Sprintf(`
WITH hourly AS (
  SELECT
    subject_ip,
    any(campus_id) AS campus_id,
    any(sensor_id) AS sensor_id,
    toStartOfHour(timestamp) AS hr,
    toHour(toTimezone(timestamp, 'Asia/Shanghai')) AS local_hour,
    sum(length(snis) + length(hosts)) AS domain_hits,
    min(timestamp) AS hr_min,
    max(timestamp) AS hr_max
  FROM ai_relay_domain_candidates_v1
  WHERE timestamp >= now() - INTERVAL 7 DAY
  GROUP BY subject_ip, hr, local_hour
)
SELECT
  subject_ip,
  any(campus_id) AS campus_id,
  any(sensor_id) AS sensor_id,
  count() AS active_hours,
  round(quantile(0.5)(domain_hits), 1) AS med_hits,
  round(quantile(0.9)(domain_hits), 1) AS p90_hits,
  maxIf(domain_hits, hr >= now() - INTERVAL %d HOUR) AS last24_peak_hits,
  sumIf(domain_hits, hr >= now() - INTERVAL %d HOUR AND local_hour BETWEEN 1 AND 5) AS late_night_hits,
  sumIf(domain_hits, hr >= now() - INTERVAL %d HOUR) AS last24_hits,
  formatDateTime(min(hr_min),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS first_seen,
  formatDateTime(max(hr_max),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS last_seen
FROM hourly
GROUP BY subject_ip
HAVING active_hours >= %d AND last24_peak_hits >= %d
ORDER BY last24_peak_hits / greatest(med_hits, 1) DESC
LIMIT 150
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, lookback, lookback, cfg.BaselineMinActiveHours, cfg.BaselineMinPeakHits)
	if data, err := s.query(ctx, baseSQL); err == nil {
		_ = scanJSONLines(data, func(line []byte) error {
			var row struct {
				SubjectIP      string  `json:"subject_ip"`
				CampusID       string  `json:"campus_id"`
				SensorID       string  `json:"sensor_id"`
				ActiveHours    int     `json:"active_hours"`
				MedHits        float64 `json:"med_hits"`
				P90Hits        float64 `json:"p90_hits"`
				Last24PeakHits int64   `json:"last24_peak_hits"`
				LateNightHits  int64   `json:"late_night_hits"`
				Last24Hits     int64   `json:"last24_hits"`
				FirstSeen      string  `json:"first_seen"`
				LastSeen       string  `json:"last_seen"`
			}
			if err := json.Unmarshal(line, &row); err != nil {
				return err
			}
			batch.Baselines = append(batch.Baselines, behavioranomaly.BaselineObservation{
				SubjectIP:       row.SubjectIP,
				CampusID:        row.CampusID,
				SensorID:        row.SensorID,
				ActiveHours:     row.ActiveHours,
				MedianHits:      row.MedHits,
				P90Hits:         row.P90Hits,
				Last24PeakHits:  row.Last24PeakHits,
				LateNightHits:   row.LateNightHits,
				Last24TotalHits: row.Last24Hits,
				FirstSeen:       parseRFCTime(row.FirstSeen, now),
				LastSeen:        parseRFCTime(row.LastSeen, now),
			})
			return nil
		})
	}

	// 5. 高危端口与矿池端口访问 + 6. 极端端口扇出
	ports := collectMonitoredPorts(customRules)
	if len(ports) > 0 {
		portSQL := fmt.Sprintf(`
SELECT
  src_ip AS subject_ip,
  any(sensor_id) AS sensor_id,
  proto,
  dst_port,
  count() AS buckets_10m,
  formatDateTime(min(window_start),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS first_seen,
  formatDateTime(max(window_start),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS last_seen
FROM discovery_observed_flow_ports_10m
WHERE window_start >= now() - INTERVAL %d HOUR
  AND dst_port IN (%s)
GROUP BY src_ip, proto, dst_port
ORDER BY buckets_10m DESC
LIMIT 300
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, strings.Join(ports, ","))
		if data, err := s.query(ctx, portSQL); err == nil {
			_ = scanJSONLines(data, func(line []byte) error {
				var row struct {
					SubjectIP  string `json:"subject_ip"`
					SensorID   string `json:"sensor_id"`
					Proto      string `json:"proto"`
					DstPort    int    `json:"dst_port"`
					Buckets10m int64  `json:"buckets_10m"`
					FirstSeen  string `json:"first_seen"`
					LastSeen   string `json:"last_seen"`
				}
				if err := json.Unmarshal(line, &row); err != nil {
					return err
				}
				batch.RiskPorts = append(batch.RiskPorts, behavioranomaly.PortObservation{
					SubjectIP:  row.SubjectIP,
					SensorID:   row.SensorID,
					Proto:      row.Proto,
					DstPort:    row.DstPort,
					Buckets10m: row.Buckets10m,
					FirstSeen:  parseRFCTime(row.FirstSeen, now),
					LastSeen:   parseRFCTime(row.LastSeen, now),
				})
				return nil
			})
		}
	}

	fanoutSQL := fmt.Sprintf(`
SELECT
  src_ip AS subject_ip,
  any(sensor_id) AS sensor_id,
  uniq(dst_port) AS uniq_ports_24h,
  count() AS total_buckets,
  arraySlice(groupUniqArray(10)(dst_port), 1, 10) AS sample_ports,
  formatDateTime(min(window_start),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS first_seen,
  formatDateTime(max(window_start),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS last_seen
FROM discovery_observed_flow_ports_10m
WHERE window_start >= now() - INTERVAL %d HOUR
GROUP BY src_ip
HAVING uniq_ports_24h >= %d
ORDER BY uniq_ports_24h DESC
LIMIT 150
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, cfg.PortFanoutThreshold)
	if data, err := s.query(ctx, fanoutSQL); err == nil {
		_ = scanJSONLines(data, func(line []byte) error {
			var row struct {
				SubjectIP    string `json:"subject_ip"`
				SensorID     string `json:"sensor_id"`
				UniqPorts24h int64  `json:"uniq_ports_24h"`
				TotalBuckets int64  `json:"total_buckets"`
				SamplePorts  []int  `json:"sample_ports"`
				FirstSeen    string `json:"first_seen"`
				LastSeen     string `json:"last_seen"`
			}
			if err := json.Unmarshal(line, &row); err != nil {
				return err
			}
			batch.PortFanouts = append(batch.PortFanouts, behavioranomaly.PortObservation{
				SubjectIP:      row.SubjectIP,
				SensorID:       row.SensorID,
				UniquePorts24h: row.UniqPorts24h,
				Buckets10m:     row.TotalBuckets,
				SamplePorts:    row.SamplePorts,
				FirstSeen:      parseRFCTime(row.FirstSeen, now),
				LastSeen:       parseRFCTime(row.LastSeen, now),
			})
			return nil
		})
	}

	return batch, nil
}

// CollectBehaviorAnomalyObservations 在 DBStore 上转发至 ClickHouseStore。
func (s *DBStore) CollectBehaviorAnomalyObservations(ctx context.Context, cfg behavioranomaly.Config, customRules []behavioranomaly.CustomRule) (behavioranomaly.ObservationBatch, error) {
	if s == nil || s.ch == nil {
		return behavioranomaly.ObservationBatch{Now: time.Now().UTC()}, nil
	}
	return s.ch.CollectBehaviorAnomalyObservations(ctx, cfg, customRules)
}

// LookupBehaviorAnomalyAccount 复用现有实名会话索引反查指定 IP 在观测时刻对应的实名账号。
func (s *DBStore) LookupBehaviorAnomalyAccount(ctx context.Context, ip string, at time.Time) (string, error) {
	if s == nil || s.pg == nil {
		return "", nil
	}
	return s.pg.UniqueAIRelayAccountAt(ctx, ip, at)
}

func buildDomainIndicatorPredicates(customRules []behavioranomaly.CustomRule) string {
	var preds []string
	seen := map[string]struct{}{}
	add := func(matchBy, pattern string) {
		p := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(pattern), "."))
		if p == "" {
			return
		}
		key := matchBy + ":" + p
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		if matchBy == "contains" {
			preds = append(preds, fmt.Sprintf("position(domain, %s) > 0", chQuote(p)))
		} else {
			preds = append(preds, fmt.Sprintf("(domain = %s OR endsWith(domain, %s))", chQuote(p), chQuote("."+p)))
		}
	}
	for _, ind := range behavioranomaly.BuiltinDomainIndicators {
		add(ind.MatchBy, ind.Pattern)
	}
	for _, r := range customRules {
		if r.Enabled && r.RuleType == behavioranomaly.RuleTypeIntelDomain {
			add("suffix", r.Value)
		}
	}
	return strings.Join(preds, " OR ")
}

func collectMonitoredPorts(customRules []behavioranomaly.CustomRule) []string {
	seen := map[int]struct{}{}
	var out []string
	for _, p := range behavioranomaly.BuiltinHighRiskPorts {
		if _, dup := seen[p.Port]; dup {
			continue
		}
		seen[p.Port] = struct{}{}
		out = append(out, strconv.Itoa(p.Port))
	}
	for _, r := range customRules {
		if !r.Enabled || r.RuleType != behavioranomaly.RuleTypeHighRiskPort {
			continue
		}
		if port, err := strconv.Atoi(strings.TrimSpace(r.Value)); err == nil && port > 0 && port <= 65535 {
			if _, dup := seen[port]; dup {
				continue
			}
			seen[port] = struct{}{}
			out = append(out, strconv.Itoa(port))
		}
	}
	return out
}

func scanJSONLines(data []byte, fn func([]byte) error) error {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := fn(line); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func parseRFCTime(raw string, fallback time.Time) time.Time {
	if t, err := time.Parse(time.RFC3339, strings.TrimSpace(raw)); err == nil {
		return t.UTC()
	}
	return fallback
}
