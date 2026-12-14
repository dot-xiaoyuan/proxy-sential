package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

type RecognitionCoverage struct {
	Known int     `json:"known"`
	Rate  float64 `json:"rate"`
}

// SourceObservability reports, per collector log kind, how many events were
// ingested and how many of them already carry a link-layer address. The
// denominator for device identification is the number of distinct devices the
// mirror can actually observe, not the number of recognised profiles.
type SourceObservability struct {
	SourceEventType    string `json:"source_event_type"`
	EventCount         int    `json:"event_count"`
	MACAttributedCount int    `json:"mac_attributed_count"`
}

type RecognitionBrandCount struct {
	Brand string `json:"brand"`
	Count int    `json:"count"`
}

type RecognitionTypeBrandCount struct {
	DeviceType string `json:"device_type"`
	Brand      string `json:"brand"`
	Count      int    `json:"count"`
}

type RecognitionUntypedReason struct {
	Reason string `json:"reason"`
	Count  int    `json:"count"`
}

type RecognitionModelCount struct {
	Model string `json:"model"`
	Brand string `json:"brand,omitempty"`
	Count int    `json:"count"`
}

type RecognitionOSCount struct {
	OS    string `json:"os"`
	Count int    `json:"count"`
}

type DeviceRecognitionSummary struct {
	BrandInferenceConflicts int                            `json:"brand_inference_conflicts"`
	BrandInferenceEnabled   bool                           `json:"brand_inference_enabled"`
	DomainWindow            string                         `json:"domain_window"`
	DomainProcessingError   string                         `json:"domain_processing_error,omitempty"`
	TotalEndpoints          int                            `json:"total_endpoints"`
	AuthOnlineIPs           int                            `json:"auth_online_ips,omitempty"`
	AuthOnlineEndpoints     int                            `json:"auth_online_endpoints,omitempty"`
	AuthOnlineAccounts      int                            `json:"auth_online_accounts,omitempty"`
	Coverage                map[string]RecognitionCoverage `json:"coverage"`
	EventCount              int                            `json:"event_count"`
	AttributedEventCount    int                            `json:"attributed_event_count"`
	EventAttributionRate    float64                        `json:"event_attribution_rate"`
	MACAttributedEventCount int                            `json:"mac_attributed_event_count"`
	MACAttributionRate      float64                        `json:"mac_attribution_rate"`
	Observability           []SourceObservability          `json:"observability"`
	TopBrands               []RecognitionBrandCount        `json:"top_brands,omitempty"`
	TopTypeBrands           []RecognitionTypeBrandCount    `json:"top_type_brands,omitempty"`
	UntypedReasons          []RecognitionUntypedReason     `json:"untyped_reasons,omitempty"`
	TopModels               []RecognitionModelCount        `json:"top_models,omitempty"`
	TopOS                   []RecognitionOSCount           `json:"top_os,omitempty"`
	EcosystemMatched        int                            `json:"ecosystem_matched"`
	EcosystemAttributed     int                            `json:"ecosystem_attributed"`
	EcosystemUnattributed   int                            `json:"ecosystem_unattributed"`
	EcosystemConflicts      int                            `json:"ecosystem_conflicts"`
	DomainRuleVersion       string                         `json:"domain_rule_version,omitempty"`
	BackfillStatus          string                         `json:"backfill_status,omitempty"`
	BackfillProcessed       int                            `json:"backfill_processed"`
	AsOf                    string                         `json:"as_of"`
	Window                  string                         `json:"window"`
}

type DeviceRecognitionSummaryReader interface {
	GetDeviceRecognitionSummary(ctx context.Context, version string) (DeviceRecognitionSummary, error)
}

// DeviceRecognitionSummaryWindowReader 支持按指定活跃时间窗口读取设备识别汇总，
// 使总览（15m 实时在线）与终端台账顶部统计胶囊保持完全同源口径。
type DeviceRecognitionSummaryWindowReader interface {
	GetDeviceRecognitionSummaryWindow(ctx context.Context, version, window string) (DeviceRecognitionSummary, error)
}

func coverage(known, total int) RecognitionCoverage {
	rate := 0.0
	if total > 0 {
		rate = float64(known) / float64(total)
	}
	return RecognitionCoverage{Known: known, Rate: rate}
}

func (s *DBStore) GetDeviceRecognitionSummary(ctx context.Context, version string) (DeviceRecognitionSummary, error) {
	return s.GetDeviceRecognitionSummaryWindow(ctx, version, defaultRecognitionSummaryWindow)
}

func (s *DBStore) GetDeviceRecognitionSummaryWindow(ctx context.Context, version, window string) (DeviceRecognitionSummary, error) {
	normalizedWindow, _, err := NormalizeRecognitionSummaryWindow(window)
	if err != nil {
		return DeviceRecognitionSummary{}, err
	}
	var snapshotErr error
	ctx, snapshotErr = s.pg.domainSnapshot(ctx)
	if snapshotErr != nil {
		return DeviceRecognitionSummary{}, snapshotErr
	}
	result := DeviceRecognitionSummary{Coverage: map[string]RecognitionCoverage{}, DomainRuleVersion: version, Window: "24h", AsOf: time.Now().UTC().Format(time.RFC3339Nano)}
	active, enabled, err := s.pg.activeDomainVersion(ctx)
	if err != nil {
		return result, err
	}
	snapshot := ctx.Value(domainReadKey{}).(domainReadSnapshot)
	if snapshot.version != active || snapshot.enabled != enabled {
		return result, fmt.Errorf("recognition version changed during summary read")
	}
	result.DomainRuleVersion = active
	version = active
	result.DomainWindow = "7d"
	result.BrandInferenceEnabled = enabled
	var processingError string
	_ = s.pg.db.QueryRowContext(ctx, `SELECT last_error FROM domain_recognition_state WHERE singleton`).Scan(&processingError)
	var (
		prepared    DeviceRecognitionSummary
		catalogAsOf time.Time
	)
	if normalizedWindow == authOnlineWindowName {
		prepared, catalogAsOf, err = s.pg.OnlineAccountRecognitionSummary(ctx)
	} else {
		prepared, catalogAsOf, err = s.pg.endpointRecognitionSummarySnapshotForWindow(ctx, normalizedWindow)
	}
	if err != nil {
		return result, err
	}
	result = prepared
	result.DomainRuleVersion = active
	result.DomainWindow = "7d"
	result.BrandInferenceEnabled = enabled
	result.DomainProcessingError = processingError
	if normalizedWindow == authOnlineWindowName {
		result.Window = authOnlineWindowName
	} else {
		result.Window = "24h"
	}
	result.AsOf = catalogAsOf.UTC().Format(time.RFC3339Nano)
	// ClickHouse 24 小时事件归因、按源可观测性与 7 天域名生态匹配仅作补充指标；
	// 合并 normalized_events 扫描并与域名查询并发执行（共享 2 秒硬上限），任一失败均静默降级，
	// 避免串行阻塞拖垮 PostgreSQL 已准备好的设备识别快照响应。
	chCtx, cancelCH := context.WithTimeout(ctx, 2*time.Second)
	defer cancelCH()
	var (
		wg                     sync.WaitGroup
		chEventCount           int
		chAttributedCount      int
		chMACAttributedCount   int
		chObservability        []SourceObservability
		chObsOK                bool
		chEcosystemMatched     int
		chEcosystemAttributed  int
		chDomainOK             bool
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		obsData, obsErr := s.ch.query(chCtx, `SELECT source_event_type,count() AS event_count,countIf(endpoint_id!='') AS attributed_event_count,countIf(subject_mac!='') AS mac_attributed_count FROM normalized_events PREWHERE timestamp>=now()-INTERVAL 24 HOUR GROUP BY source_event_type ORDER BY event_count DESC FORMAT JSONEachRow`)
		if obsErr != nil {
			return
		}
		var rows []struct {
			SourceEventType    string `json:"source_event_type"`
			EventCount         int    `json:"event_count"`
			AttributedCount    int    `json:"attributed_event_count"`
			MACAttributedCount int    `json:"mac_attributed_count"`
		}
		if decodeJSONEachRow(obsData, &rows) != nil {
			return
		}
		chObsOK = true
		capLen := len(rows)
		if capLen > 32 {
			capLen = 32
		}
		chObservability = make([]SourceObservability, 0, capLen)
		for i, row := range rows {
			chEventCount += row.EventCount
			chAttributedCount += row.AttributedCount
			chMACAttributedCount += row.MACAttributedCount
			if i < 32 {
				chObservability = append(chObservability, SourceObservability{
					SourceEventType:    row.SourceEventType,
					EventCount:         row.EventCount,
					MACAttributedCount: row.MACAttributedCount,
				})
			}
		}
	}()
	if version != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			domData, domErr := s.ch.query(chCtx, fmt.Sprintf(`SELECT count() AS matched,countIf(attributed=1) AS attributed FROM domain_ecosystem_observations FINAL WHERE rule_version=%s AND observed_at>=now()-INTERVAL 7 DAY FORMAT JSONEachRow`, chQuote(version)))
			if domErr != nil {
				return
			}
			var domainRows []struct {
				Matched    int `json:"matched"`
				Attributed int `json:"attributed"`
			}
			if decodeJSONEachRow(domData, &domainRows) == nil && len(domainRows) > 0 {
				chDomainOK = true
				chEcosystemMatched = domainRows[0].Matched
				chEcosystemAttributed = domainRows[0].Attributed
			}
		}()
	}
	wg.Wait()
	if chObsOK {
		result.EventCount = chEventCount
		result.AttributedEventCount = chAttributedCount
		result.MACAttributedEventCount = chMACAttributedCount
		result.Observability = chObservability
		if result.EventCount > 0 {
			result.EventAttributionRate = float64(result.AttributedEventCount) / float64(result.EventCount)
			result.MACAttributionRate = float64(result.MACAttributedEventCount) / float64(result.EventCount)
		}
	}
	if chDomainOK {
		result.EcosystemMatched = chEcosystemMatched
		result.EcosystemAttributed = chEcosystemAttributed
	}
	if version != "" {
		if progress, progressErr := s.pg.loadDomainBackfillProgress(ctx, version); progressErr == nil {
			result.BackfillStatus, result.BackfillProcessed = progress.Status, progress.Processed
			if result.EcosystemMatched == 0 {
				result.EcosystemMatched, result.EcosystemAttributed = progress.Matched, progress.Attributed
			}
		}
	}
	result.EcosystemUnattributed = result.EcosystemMatched - result.EcosystemAttributed
	if result.EcosystemUnattributed < 0 {
		result.EcosystemUnattributed = 0
	}
	return result, nil
}

func topModels(items []EndpointDeviceInventory) []RecognitionModelCount {
	counts := map[string]int{}
	brands := map[string]string{}
	for _, item := range items {
		model := strings.TrimSpace(item.Model)
		if model == "" || model == "unknown" || deviceDimensionConflict(item, "model") || item.ModelConfidence < .8 {
			continue
		}
		counts[model]++
		if brands[model] == "" && item.Brand != "" && item.Brand != "unknown" {
			brands[model] = item.Brand
		}
	}
	type entry struct {
		model, brand string
		count        int
	}
	list := make([]entry, 0, len(counts))
	for model, count := range counts {
		list = append(list, entry{model: model, brand: brands[model], count: count})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].count == list[j].count {
			return list[i].model < list[j].model
		}
		return list[i].count > list[j].count
	})
	if len(list) > 8 {
		list = list[:8]
	}
	result := make([]RecognitionModelCount, 0, len(list))
	for _, item := range list {
		result = append(result, RecognitionModelCount{Model: item.model, Brand: item.brand, Count: item.count})
	}
	return result
}

func topOSFamilies(items []EndpointDeviceInventory) []RecognitionOSCount {
	counts := map[string]int{}
	for _, item := range items {
		family := strings.TrimSpace(item.OSFamily)
		if family == "" || family == "unknown" || deviceDimensionConflict(item, "os_family") || item.OSFamilyConfidence < .8 {
			continue
		}
		counts[family]++
	}
	result := make([]RecognitionOSCount, 0, len(counts))
	for family, count := range counts {
		result = append(result, RecognitionOSCount{OS: family, Count: count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Count == result[j].Count {
			return result[i].OS < result[j].OS
		}
		return result[i].Count > result[j].Count
	})
	if len(result) > 8 {
		result = result[:8]
	}
	return result
}
