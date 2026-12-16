package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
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
// 所有查询均严格限制线程数、内存上限（主聚合查询 512MiB 并启用外排）与超时，避免冲击现场采集；
// 任一核心采集查询失败时返回错误，严禁静默返回空批次误清空未研判告警。
func (s *ClickHouseStore) CollectBehaviorAnomalyObservations(ctx context.Context, cfg behavioranomaly.Config, customRules []behavioranomaly.CustomRule) (behavioranomaly.ObservationBatch, error) {
	cfg = cfg.Normalize()
	now := time.Now().UTC()
	batch := behavioranomaly.ObservationBatch{Now: now}
	lookback := cfg.LookbackHours
	if lookback < 1 {
		lookback = 24
	}

	// 1. 情报 / 矿池 / 翻墙 / 涉黄涉赌 / 穿透 / OOB 域名候选（主域名哈希集合 IN 高速匹配）
	domainPredicates := buildDomainIndicatorPredicates(cfg, customRules)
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
LIMIT 1000
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, domainPredicates)
		data, err := s.query(ctx, sql)
		if err != nil {
			return batch, fmt.Errorf("行为异常采集失败（情报域名匹配）: %w", err)
		}
		if err := scanJSONLines(data, func(line []byte) error {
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
		}); err != nil {
			return batch, fmt.Errorf("行为异常解析失败（情报域名匹配）: %w", err)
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
SETTINGS max_threads=2, max_memory_usage=536870912, max_bytes_before_external_group_by=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, cfg.DNSTunnelMinSubdomains, cfg.DNSTunnelMinLabelLen)
	data, err := s.query(ctx, subSQL)
	if err != nil {
		return batch, fmt.Errorf("行为异常采集失败（高熵子域扫描）: %w", err)
	}
	if err := scanJSONLines(data, func(line []byte) error {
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
	}); err != nil {
		return batch, fmt.Errorf("行为异常解析失败（高熵子域扫描）: %w", err)
	}

	// 3. RITA 风格周期性心跳信标（最近 12 小时，保留长断档跨度并统计 continuity_ratio 与 MADM）
	beaconHours := lookback
	if beaconHours > 12 {
		beaconHours = 12
	}
	broadCV := math.Max(cfg.BeaconMaxCV*2.5, 0.35)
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
  countIf(dt >= 20 AND dt <= 7200) AS beacons,
  round(dateDiff('second', min(timestamp), max(timestamp)) / 3600.0, 2) AS span_h,
  round(sumIf(dt, dt >= 20 AND dt <= 7200) / greatest(dateDiff('second', min(timestamp), max(timestamp)), 1), 4) AS continuity_ratio,
  round(avgIf(dt, dt >= 20 AND dt <= 7200), 1) AS avg_dt_s,
  round(stddevPopIf(dt, dt >= 20 AND dt <= 7200), 2) AS std_dt_s,
  round(if(avgIf(dt, dt >= 20 AND dt <= 7200) > 0, stddevPopIf(dt, dt >= 20 AND dt <= 7200) / avgIf(dt, dt >= 20 AND dt <= 7200), 99), 4) AS cv,
  groupArrayIf(512)(toInt64(dt), dt >= 20 AND dt <= 7200) AS sample_dts,
  formatDateTime(min(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS first_seen,
  formatDateTime(max(timestamp),'%%Y-%%m-%%dT%%H:%%i:%%SZ','UTC') AS last_seen
FROM intervals
GROUP BY subject_ip, domain
HAVING beacons >= %d AND span_h >= %.2f AND cv <= %.4f
ORDER BY cv ASC, beacons DESC
LIMIT 200
SETTINGS max_threads=2, max_memory_usage=536870912, max_bytes_before_external_group_by=268435456, max_execution_time=25
FORMAT JSONEachRow`, beaconHours, cfg.BeaconMinCount, cfg.BeaconMinSpanHours, broadCV)
	data, err = s.query(ctx, beaconSQL)
	if err != nil {
		return batch, fmt.Errorf("行为异常采集失败（周期心跳信标扫描）: %w", err)
	}
	if err := scanJSONLines(data, func(line []byte) error {
		var row struct {
			SubjectIP       string  `json:"subject_ip"`
			CampusID        string  `json:"campus_id"`
			SensorID        string  `json:"sensor_id"`
			Domain          string  `json:"domain"`
			Beacons         int64   `json:"beacons"`
			SpanH           float64 `json:"span_h"`
			ContinuityRatio float64 `json:"continuity_ratio"`
			AvgDtS          float64 `json:"avg_dt_s"`
			StdDtS          float64 `json:"std_dt_s"`
			CV              float64 `json:"cv"`
			SampleDts       []int64 `json:"sample_dts"`
			FirstSeen       string  `json:"first_seen"`
			LastSeen        string  `json:"last_seen"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return err
		}
		medDt, madmDt := computeMedianAndMADM(row.SampleDts)
		batch.Beacons = append(batch.Beacons, behavioranomaly.BeaconObservation{
			SubjectIP:       row.SubjectIP,
			CampusID:        row.CampusID,
			SensorID:        row.SensorID,
			Domain:          row.Domain,
			Count:           row.Beacons,
			SpanHours:       row.SpanH,
			ContinuityRatio: row.ContinuityRatio,
			AvgIntervalS:    row.AvgDtS,
			MedianIntervalS: medDt,
			MADMIntervalS:   madmDt,
			StdIntervalS:    row.StdDtS,
			CV:              row.CV,
			FirstSeen:       parseRFCTime(row.FirstSeen, now),
			LastSeen:        parseRFCTime(row.LastSeen, now),
		})
		return nil
	}); err != nil {
		return batch, fmt.Errorf("行为异常解析失败（周期心跳信标扫描）: %w", err)
	}

	// 3b. 对未被 Tranco 热门库排除的少量心跳/乱码子域候选，补充 7 天全校流行度（uniq_ips_7d）与 24h 主机域名多样性（识别单用途 IoT）
	s.enrichStatisticalContext(ctx, &batch)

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
SETTINGS max_threads=2, max_memory_usage=536870912, max_bytes_before_external_group_by=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, lookback, lookback, cfg.BaselineMinActiveHours, cfg.BaselineMinPeakHits)
	data, err = s.query(ctx, baseSQL)
	if err != nil {
		return batch, fmt.Errorf("行为异常采集失败（基线偏离与深夜爆发扫描）: %w", err)
	}
	if err := scanJSONLines(data, func(line []byte) error {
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
	}); err != nil {
		return batch, fmt.Errorf("行为异常解析失败（基线偏离与深夜爆发扫描）: %w", err)
	}

	// 5. 高危端口与矿池端口访问（叠加 24h 端口扇出排除 + stream_event_search 目标公网 IP 收敛校验）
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
HAVING buckets_10m >= 2
ORDER BY buckets_10m DESC
LIMIT 500
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, strings.Join(ports, ","))
		data, err := s.query(ctx, portSQL)
		if err != nil {
			return batch, fmt.Errorf("行为异常采集失败（高危端口扫描）: %w", err)
		}
		if err := scanJSONLines(data, func(line []byte) error {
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
		}); err != nil {
			return batch, fmt.Errorf("行为异常解析失败（高危端口扫描）: %w", err)
		}

		// 5a. 反查命中高危端口主机的 24h 总外联端口数，精确过滤 BT/P2P 高扇出随机撞端口主机
		if len(batch.RiskPorts) > 0 {
			seenIPs := make(map[string]struct{}, len(batch.RiskPorts))
			quotedIPs := make([]string, 0, len(batch.RiskPorts))
			for _, rp := range batch.RiskPorts {
				if rp.SubjectIP == "" {
					continue
				}
				if _, dup := seenIPs[rp.SubjectIP]; dup {
					continue
				}
				seenIPs[rp.SubjectIP] = struct{}{}
				quotedIPs = append(quotedIPs, chQuote(rp.SubjectIP))
				if len(quotedIPs) >= 300 {
					break
				}
			}
			if len(quotedIPs) > 0 {
				hostFanoutSQL := fmt.Sprintf(`
SELECT
  src_ip,
  uniq(dst_port) AS uniq_ports_24h
FROM discovery_observed_flow_ports_10m
WHERE window_start >= now() - INTERVAL %d HOUR
  AND src_ip IN (%s)
GROUP BY src_ip
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=15
FORMAT JSONEachRow`, lookback, strings.Join(quotedIPs, ","))
				fanoutByIP := make(map[string]int64, len(quotedIPs))
				if data, err := s.query(ctx, hostFanoutSQL); err == nil {
					_ = scanJSONLines(data, func(line []byte) error {
						var row struct {
							SrcIP        string `json:"src_ip"`
							UniqPorts24h int64  `json:"uniq_ports_24h"`
						}
						if err := json.Unmarshal(line, &row); err != nil {
							return err
						}
						fanoutByIP[row.SrcIP] = row.UniqPorts24h
						return nil
					})
					for i := range batch.RiskPorts {
						if cnt, ok := fanoutByIP[batch.RiskPorts[i].SubjectIP]; ok {
							batch.RiskPorts[i].HostUniquePorts24h = cnt
						}
					}
				}
			}

			// 5b. 对通过持续性与非高扇出预筛的候选 (src_ip, dst_port)，从 stream_event_search 反查目标公网 IP 收敛度
			miningPortSet := map[int]bool{14444: true, 14433: true, 3333: true}
			type ipPortKey struct {
				ip   string
				port int
			}
			pairSeen := map[ipPortKey]struct{}{}
			pairTuples := make([]string, 0, 64)
			for _, rp := range batch.RiskPorts {
				if rp.HostUniquePorts24h >= 500 {
					continue
				}
				isSynAck := strings.Contains(strings.ToLower(rp.Proto), "synack")
				if miningPortSet[rp.DstPort] {
					if !isSynAck || rp.Buckets10m < int64(cfg.MiningPortMinBuckets) {
						continue
					}
				} else if rp.Buckets10m < 3 {
					continue
				}
				k := ipPortKey{ip: rp.SubjectIP, port: rp.DstPort}
				if _, dup := pairSeen[k]; dup {
					continue
				}
				pairSeen[k] = struct{}{}
				pairTuples = append(pairTuples, fmt.Sprintf("(%s, %d)", chQuote(rp.SubjectIP), rp.DstPort))
				if len(pairTuples) >= 80 {
					break
				}
			}
			if len(pairTuples) > 0 {
				dstSQL := fmt.Sprintf(`
SELECT
  src_ip,
  dst_port,
  uniq(dst_ip) AS uniq_dst_ips,
  arraySlice(groupUniqArray(6)(dst_ip), 1, 6) AS sample_dst_ips
FROM stream_event_search
WHERE protocol = 'syn_ack_observed'
  AND observed_at >= now() - INTERVAL %d HOUR
  AND (src_ip, dst_port) IN (%s)
  AND dst_ip != ''
  AND dst_ip != src_ip
  AND NOT startsWith(dst_ip, '10.')
  AND NOT startsWith(dst_ip, '192.168.')
  AND NOT startsWith(dst_ip, '127.')
  AND NOT match(dst_ip, '^172\\.(1[6-9]|2[0-9]|3[01])\\.')
GROUP BY src_ip, dst_port
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=20
FORMAT JSONEachRow`, lookback, strings.Join(pairTuples, ","))
				type dstStat struct {
					uniq    int64
					samples []string
				}
				dstStats := make(map[ipPortKey]dstStat, len(pairTuples))
				if data, err := s.query(ctx, dstSQL); err == nil {
					_ = scanJSONLines(data, func(line []byte) error {
						var row struct {
							SrcIP        string   `json:"src_ip"`
							DstPort      int      `json:"dst_port"`
							UniqDstIPs   int64    `json:"uniq_dst_ips"`
							SampleDstIPs []string `json:"sample_dst_ips"`
						}
						if err := json.Unmarshal(line, &row); err != nil {
							return err
						}
						dstStats[ipPortKey{ip: row.SrcIP, port: row.DstPort}] = dstStat{
							uniq:    row.UniqDstIPs,
							samples: row.SampleDstIPs,
						}
						return nil
					})
					for i := range batch.RiskPorts {
						k := ipPortKey{ip: batch.RiskPorts[i].SubjectIP, port: batch.RiskPorts[i].DstPort}
						if _, checked := pairSeen[k]; !checked {
							continue
						}
						batch.RiskPorts[i].DstIPChecked = true
						if st, ok := dstStats[k]; ok {
							batch.RiskPorts[i].UniqueDstIPs = st.uniq
							batch.RiskPorts[i].SampleDstIPs = st.samples
						}
					}
				}
			}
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
  AND proto != 'icmp'
  AND dst_port > 0
GROUP BY src_ip
HAVING uniq_ports_24h >= %d
ORDER BY uniq_ports_24h DESC
LIMIT 150
SETTINGS max_threads=2, max_memory_usage=536870912, max_bytes_before_external_group_by=268435456, max_execution_time=25
FORMAT JSONEachRow`, lookback, cfg.PortFanoutThreshold)
	data, err = s.query(ctx, fanoutSQL)
	if err != nil {
		return batch, fmt.Errorf("行为异常采集失败（端口扇出扫描）: %w", err)
	}
	if err := scanJSONLines(data, func(line []byte) error {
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
	}); err != nil {
		return batch, fmt.Errorf("行为异常解析失败（端口扇出扫描）: %w", err)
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

func buildDomainIndicatorPredicates(cfg behavioranomaly.Config, customRules []behavioranomaly.CustomRule) string {
	seen := map[string]struct{}{}
	var suffix2 []string
	var suffix3 []string
	var suffixDeep []string
	var contains []string

	add := func(matchBy, pattern string) {
		p := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(pattern), "."), "."))
		if p == "" {
			return
		}
		key := matchBy + ":" + p
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		if matchBy == "contains" {
			contains = append(contains, fmt.Sprintf("position(domain, %s) > 0", chQuote(p)))
			return
		}
		dots := strings.Count(p, ".")
		switch dots {
		case 1:
			suffix2 = append(suffix2, chQuote(p))
		case 2:
			suffix3 = append(suffix3, chQuote(p))
		default:
			suffixDeep = append(suffixDeep, fmt.Sprintf("(domain = %s OR endsWith(domain, %s))", chQuote(p), chQuote("."+p)))
		}
	}
	for _, ind := range behavioranomaly.BuiltinDomainIndicators {
		if ind.RuleKey == "restricted_overseas_media" && !cfg.EnableOverseasMedia {
			continue
		}
		add(ind.MatchBy, ind.Pattern)
	}
	for _, r := range customRules {
		if r.Enabled && r.RuleType == behavioranomaly.RuleTypeIntelDomain {
			add("suffix", r.Value)
		}
	}

	var preds []string
	if len(suffix2) > 0 {
		preds = append(preds, fmt.Sprintf("arrayStringConcat(arraySlice(splitByChar('.', domain), -2), '.') IN (%s)", strings.Join(suffix2, ",")))
	}
	if len(suffix3) > 0 {
		preds = append(preds, fmt.Sprintf("arrayStringConcat(arraySlice(splitByChar('.', domain), -3), '.') IN (%s)", strings.Join(suffix3, ",")))
	}
	preds = append(preds, suffixDeep...)
	preds = append(preds, contains...)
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

// computeMedianAndMADM 按 RITA（Active Countermeasures）原生算法计算时间间隔的中位数及中位数绝对偏差（MADM）。
func computeMedianAndMADM(samples []int64) (median float64, madm float64) {
	if len(samples) == 0 {
		return 0, 0
	}
	sorted := make([]float64, len(samples))
	for i, v := range samples {
		sorted[i] = float64(v)
	}
	sort.Float64s(sorted)
	median = sortedMedian(sorted)
	devs := make([]float64, len(sorted))
	for i, v := range sorted {
		devs[i] = math.Abs(v - median)
	}
	sort.Float64s(devs)
	madm = sortedMedian(devs)
	return median, madm
}

func sortedMedian(sorted []float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	mid := n / 2
	if n%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2.0
}

// enrichStatisticalContext 为未被全球热门库（Tranco Top 50K）过滤的少量统计型候选补充：
// 1. 过去 7 天全校访问该目标/根域的独立终端数（CampusPrevalenceIPs7d，RITA v5 / AC-Hunter Prevalence 核心降噪）；
// 2. 该设备过去 24 小时访问的总不同根域数（HostUniqueRoots24h，自动识别单用途门禁/摄像头等 IoT 设备）。
func (s *ClickHouseStore) enrichStatisticalContext(ctx context.Context, batch *behavioranomaly.ObservationBatch) {
	if batch == nil || (len(batch.Beacons) == 0 && len(batch.SubdomainBursts) == 0) {
		return
	}
	rootSeen := map[string]struct{}{}
	roots := make([]string, 0, 32)
	ipSeen := map[string]struct{}{}
	ips := make([]string, 0, 32)

	addCandidate := func(ip, rawDomain string) {
		ip = strings.TrimSpace(ip)
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawDomain)), ".")
		if ip == "" || d == "" || behavioranomaly.IsPopularSafeDomain(d) {
			return
		}
		root := behavioranomaly.EffectiveRootDomain(d)
		if root != "" {
			if _, ok := rootSeen[root]; !ok && len(roots) < 60 {
				rootSeen[root] = struct{}{}
				roots = append(roots, root)
			}
		}
		if _, ok := ipSeen[ip]; !ok && len(ips) < 80 {
			ipSeen[ip] = struct{}{}
			ips = append(ips, ip)
		}
	}

	for _, b := range batch.Beacons {
		addCandidate(b.SubjectIP, b.Domain)
	}
	for _, sb := range batch.SubdomainBursts {
		if len(sb.SampleDomains) > 0 {
			addCandidate(sb.SubjectIP, sb.SampleDomains[0])
		}
	}

	// 1. 查询 7 天全校精确根域/裸 IP 流行度（uniq_ips_7d）
	if len(roots) > 0 {
		wherePreds := make([]string, 0, len(roots))
		multiIfArgs := make([]string, 0, len(roots)*2+1)
		for _, r := range roots {
			cond := fmt.Sprintf("(domain = %s OR endsWith(domain, %s))", chQuote(r), chQuote("."+r))
			wherePreds = append(wherePreds, cond)
			multiIfArgs = append(multiIfArgs, cond, chQuote(r))
		}
		multiIfArgs = append(multiIfArgs, "''")
		prevSQL := fmt.Sprintf(`
SELECT
  matched_root,
  uniq(subject_ip) AS uniq_ips_7d
FROM (
  SELECT
    subject_ip,
    multiIf(%s) AS matched_root
  FROM (
    SELECT
      subject_ip,
      lower(arrayJoin(arrayConcat(snis, hosts, if(dns_query != '', [dns_query], [])))) AS domain
    FROM ai_relay_domain_candidates_v1
    WHERE timestamp >= now() - INTERVAL 7 DAY
  )
  WHERE domain != '' AND (%s)
)
WHERE matched_root != ''
GROUP BY matched_root
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=25
FORMAT JSONEachRow`, strings.Join(multiIfArgs, ", "), strings.Join(wherePreds, " OR "))
		prevByRoot := make(map[string]int64, len(roots))
		if data, err := s.query(ctx, prevSQL); err == nil {
			_ = scanJSONLines(data, func(line []byte) error {
				var row struct {
					MatchedRoot string `json:"matched_root"`
					UniqIPs7d   int64  `json:"uniq_ips_7d"`
				}
				if err := json.Unmarshal(line, &row); err != nil {
					return err
				}
				prevByRoot[row.MatchedRoot] = row.UniqIPs7d
				return nil
			})
			for i := range batch.Beacons {
				r := behavioranomaly.EffectiveRootDomain(batch.Beacons[i].Domain)
				if cnt, ok := prevByRoot[r]; ok {
					batch.Beacons[i].CampusPrevalenceIPs7d = cnt
				}
			}
			for i := range batch.SubdomainBursts {
				if len(batch.SubdomainBursts[i].SampleDomains) == 0 {
					continue
				}
				r := behavioranomaly.EffectiveRootDomain(batch.SubdomainBursts[i].SampleDomains[0])
				if cnt, ok := prevByRoot[r]; ok {
					batch.SubdomainBursts[i].CampusPrevalenceIPs7d = cnt
				}
			}
		}
	}

	// 2. 查询候选主机过去 24h 访问的不同主域名总数（自动识别单用途门禁/IoT 设备）
	if len(ips) > 0 {
		quotedIPs := make([]string, 0, len(ips))
		for _, ip := range ips {
			quotedIPs = append(quotedIPs, chQuote(ip))
		}
		divSQL := fmt.Sprintf(`
SELECT
  subject_ip,
  uniq(arrayStringConcat(arraySlice(splitByChar('.', lower(arrayJoin(arrayConcat(snis, hosts, if(dns_query != '', [dns_query], []))))), -2), '.')) AS uniq_roots_24h
FROM ai_relay_domain_candidates_v1
WHERE timestamp >= now() - INTERVAL 24 HOUR
  AND subject_ip IN (%s)
GROUP BY subject_ip
SETTINGS max_threads=2, max_memory_usage=268435456, max_execution_time=15
FORMAT JSONEachRow`, strings.Join(quotedIPs, ","))
		rootsByIP := make(map[string]int64, len(ips))
		if data, err := s.query(ctx, divSQL); err == nil {
			_ = scanJSONLines(data, func(line []byte) error {
				var row struct {
					SubjectIP    string `json:"subject_ip"`
					UniqRoots24h int64  `json:"uniq_roots_24h"`
				}
				if err := json.Unmarshal(line, &row); err != nil {
					return err
				}
				rootsByIP[row.SubjectIP] = row.UniqRoots24h
				return nil
			})
			for i := range batch.Beacons {
				if cnt, ok := rootsByIP[batch.Beacons[i].SubjectIP]; ok {
					batch.Beacons[i].HostUniqueRoots24h = cnt
				}
			}
			for i := range batch.SubdomainBursts {
				if cnt, ok := rootsByIP[batch.SubdomainBursts[i].SubjectIP]; ok {
					batch.SubdomainBursts[i].HostUniqueRoots24h = cnt
				}
			}
		}
	}
}
