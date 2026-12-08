package store

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/fingerprint"
)

type recognitionCatalogEntry struct {
	items        []EndpointDeviceInventory
	summary      DeviceRecognitionSummary
	summaryReady bool
	asOf         time.Time
	loading      chan struct{}
	err          error
	failedAt     time.Time
}
type recognitionCatalogCache struct {
	mu      sync.Mutex
	entries map[string]*recognitionCatalogEntry
}

const (
	recognitionCatalogFreshness     = 30 * time.Second
	recognitionCatalogRefreshAfter  = 15 * time.Second
	recognitionCatalogLoadLimit     = 8 * time.Second
	recognitionCatalogColdWait      = 2500 * time.Millisecond
	recognitionCatalogRetryDelay    = 5 * time.Second
	recognitionCatalogStaleLimit    = 5 * time.Minute
	recognitionSummaryCacheLimit    = 12
	defaultRecognitionSummaryWindow = "15m"
)

// NormalizeRecognitionSummaryWindow 校验并标准化设备识别汇总的时间窗口；
// 默认返回 15m（近 15 分钟实时在线终端口径），"all" 表示全量历史台账。
func NormalizeRecognitionSummaryWindow(raw string) (string, time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == defaultRecognitionSummaryWindow {
		return defaultRecognitionSummaryWindow, 15 * time.Minute, nil
	}
	if trimmed == "all" {
		return "all", 0, nil
	}
	name, duration, err := NormalizeActivityWindow(trimmed)
	if err != nil {
		return "", 0, fmt.Errorf("window must be one of 10m, 15m, 1h, 24h, 7d, 30d, all")
	}
	return name, duration, nil
}

func recognitionSummaryCacheKey(snapshot domainReadSnapshot, window string) string {
	base := snapshot.version + ":" + strconv.FormatBool(snapshot.enabled) + ":" + fingerprint.Default().Version()
	if window == "" || window == defaultRecognitionSummaryWindow {
		return base
	}
	return base + ":" + window
}

// Facets and coverage are statistics; all row reads and synchronous registration
// writes still query the database. Same-scope readers share this metadata and use
// stale-while-revalidate so a transient refresh timeout cannot fail device pages.
func (s *PostgresStore) endpointRecognitionCatalog(ctx context.Context) ([]EndpointDeviceInventory, time.Time, error) {
	snapshot := ctx.Value(domainReadKey{}).(domainReadSnapshot)
	key := snapshot.version + ":" + strconv.FormatBool(snapshot.enabled) + ":" + fingerprint.Default().Version()
	cache := &s.recognitionCatalog
	for {
		cache.mu.Lock()
		if cache.entries == nil {
			cache.entries = map[string]*recognitionCatalogEntry{}
		}
		e := cache.entries[key]
		if e == nil {
			if len(cache.entries) >= 4 {
				for k, v := range cache.entries {
					if v.loading == nil {
						delete(cache.entries, k)
						break
					}
				}
			}
			if len(cache.entries) >= 4 {
				cache.mu.Unlock()
				items, err := s.loadEndpointRecognitionCatalog(ctx)
				return items, snapshot.now, err
			}
			e = &recognitionCatalogEntry{}
			cache.entries[key] = e
		}
		age := time.Since(e.asOf)
		if e.items != nil && (e.err == nil || age < recognitionCatalogStaleLimit) {
			items, asOf := e.items, e.asOf
			refreshDue := age >= recognitionCatalogRefreshAfter
			retryDue := e.err == nil || time.Since(e.failedAt) >= recognitionCatalogRetryDelay
			if refreshDue && retryDue && e.loading == nil {
				e.loading = make(chan struct{})
				go s.fillRecognitionCatalog(ctx, snapshot, e)
			}
			cache.mu.Unlock()
			return items, asOf, nil
		}
		if e.err != nil && time.Since(e.failedAt) < recognitionCatalogRetryDelay {
			err := e.err
			cache.mu.Unlock()
			return nil, time.Time{}, err
		}
		if e.loading != nil {
			done := e.loading
			cache.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, time.Time{}, ctx.Err()
			}
		}
		e.loading = make(chan struct{})
		cache.mu.Unlock()
		return s.fillRecognitionCatalog(ctx, snapshot, e)
	}
}

func (s *PostgresStore) fillRecognitionCatalog(ctx context.Context, snapshot domainReadSnapshot, e *recognitionCatalogEntry) (items []EndpointDeviceInventory, asOf time.Time, err error) {
	cache := &s.recognitionCatalog
	started := time.Now()
	fingerprintVersion := fingerprint.Default().Version()
	var summary DeviceRecognitionSummary
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("recognition statistics refresh failed")
		}
		cache.mu.Lock()
		if err == nil {
			e.items = items
			if !e.summaryReady {
				e.summary = summary
				e.summaryReady = true
			}
			e.asOf = started
			e.err = nil
		} else {
			e.err = err
			e.failedAt = time.Now()
		}
		close(e.loading)
		e.loading = nil
		cache.mu.Unlock()
	}()
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recognitionCatalogLoadLimit)
	defer cancel()
	snapshot.now = started.UTC()
	loadCtx = context.WithValue(loadCtx, domainReadKey{}, snapshot)
	items, err = s.loadEndpointRecognitionCatalog(loadCtx)
	if err == nil && time.Since(started) >= recognitionCatalogFreshness {
		err = fmt.Errorf("recognition statistics exceeded the freshness budget")
	}
	if err == nil && fingerprint.Default().Version() != fingerprintVersion {
		err = fmt.Errorf("fingerprint version changed during statistics refresh")
	}
	if err == nil {
		summary = summarizeRecognitionCatalog(items)
		if time.Since(started) >= recognitionCatalogFreshness {
			err = fmt.Errorf("recognition statistics exceeded the freshness budget")
		} else if fingerprint.Default().Version() != fingerprintVersion {
			err = fmt.Errorf("fingerprint version changed during statistics refresh")
		}
	}
	return items, started, err
}

func (s *PostgresStore) fillRecognitionSummary(ctx context.Context, snapshot domainReadSnapshot, window string, e *recognitionCatalogEntry) (summary DeviceRecognitionSummary, asOf time.Time, err error) {
	if s.db == nil {
		_, asOf, err = s.fillRecognitionCatalog(ctx, snapshot, e)
		return e.summary, asOf, err
	}
	normalizedWindow, _, winErr := NormalizeRecognitionSummaryWindow(window)
	if winErr != nil {
		normalizedWindow = defaultRecognitionSummaryWindow
	}
	cache := &s.recognitionCatalog
	started := time.Now()
	fingerprintVersion := fingerprint.Default().Version()
	var items []EndpointDeviceInventory
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("recognition statistics refresh failed")
		}
		cache.mu.Lock()
		if err == nil {
			if items != nil {
				e.items = items
			}
			e.summary = summary
			e.summaryReady = true
			e.asOf = started
			e.err = nil
		} else {
			e.err = err
			e.failedAt = time.Now()
		}
		close(e.loading)
		e.loading = nil
		cache.mu.Unlock()
	}()
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recognitionCatalogLoadLimit)
	defer cancel()
	snapshot.now = started.UTC()
	loadCtx = context.WithValue(loadCtx, domainReadKey{}, snapshot)
	summary, err = s.loadEndpointRecognitionSummarySQL(loadCtx, normalizedWindow)
	// 当测试库或未物化场景下 SQL 汇总失败或返回空且未显式启用 V1 标志时，
	// 直接在同一次加载内回退到明细目录扫描，避免重复关闭 loading 通道。
	if (err != nil || (summary.TotalEndpoints == 0 && !LoadRuntimeFlags().RecognitionSummaryV1)) && loadCtx.Err() == nil {
		if fallbackItems, fallbackErr := s.loadEndpointRecognitionCatalog(loadCtx); fallbackErr == nil {
			items = fallbackItems
			summary = summarizeRecognitionCatalog(fallbackItems)
			err = nil
		} else if err == nil {
			err = fallbackErr
		}
	}
	if err == nil && time.Since(started) >= recognitionCatalogFreshness {
		err = fmt.Errorf("recognition statistics exceeded the freshness budget")
	}
	if err == nil && fingerprint.Default().Version() != fingerprintVersion {
		err = fmt.Errorf("fingerprint version changed during statistics refresh")
	}
	return summary, started, err
}

// loadEndpointRecognitionSummarySQL 基于与终端列表一致的活跃索引视图（endpoint_inventory_lookup
// 关联 endpoint_entities 与识别结果）直接执行结构化聚合，使“当前在线(15m)”与各时段口径完全统一。
func (s *PostgresStore) loadEndpointRecognitionSummarySQL(ctx context.Context, window string) (DeviceRecognitionSummary, error) {
	result := DeviceRecognitionSummary{Coverage: map[string]RecognitionCoverage{}}
	_, duration, err := NormalizeRecognitionSummaryWindow(window)
	if err != nil {
		return result, err
	}
	baseJoin := `FROM endpoint_inventory_lookup i JOIN endpoint_entities e USING (endpoint_id) LEFT JOIN endpoint_recognition_summary r USING (endpoint_id)`
	whereClause := `WHERE e.entity_role = 'endpoint'`
	var args []any
	if duration > 0 {
		args = append(args, time.Now().UTC().Add(-duration))
		whereClause += ` AND i.last_seen >= $1`
	}

	var total, brandKnown, inferredBrandKnown, modelKnown, typeKnown, osKnown, ecoKnown int
	err = s.db.QueryRowContext(ctx, `SELECT
 count(*),
 count(*) FILTER (WHERE NOT coalesce(r.conflict,false) AND coalesce(nullif(lower(r.brand),''),'unknown') <> 'unknown'),
 count(*) FILTER (WHERE coalesce(nullif(lower(r.filter_brand),''),'unknown') <> 'unknown' AND (coalesce(r.conflict,false) OR coalesce(nullif(lower(r.brand),''),'unknown') = 'unknown')),
 count(*) FILTER (WHERE NOT coalesce(r.conflict,false) AND coalesce(nullif(lower(r.model),''),'unknown') <> 'unknown'),
 count(*) FILTER (WHERE coalesce(nullif(lower(r.role),''),'unknown') <> 'unknown'),
 count(*) FILTER (WHERE coalesce(nullif(lower(r.os_family),''),'unknown') <> 'unknown'),
 count(*) FILTER (WHERE coalesce(r.ecosystem_hint,'') <> '')
`+baseJoin+`
`+whereClause, args...).Scan(&total, &brandKnown, &inferredBrandKnown, &modelKnown, &typeKnown, &osKnown, &ecoKnown)
	if err != nil {
		return result, err
	}
	result.TotalEndpoints = total
	result.Coverage["vendor"] = coverage(brandKnown, total)
	result.Coverage["brand"] = coverage(brandKnown, total)
	result.Coverage["brand_inferred"] = coverage(inferredBrandKnown, total)
	result.Coverage["model"] = coverage(modelKnown, total)
	result.Coverage["device_type"] = coverage(typeKnown, total)
	result.Coverage["os_family"] = coverage(osKnown, total)
	result.Coverage["ecosystem"] = coverage(ecoKnown, total)

	tbRows, err := s.db.QueryContext(ctx, `SELECT
 coalesce(nullif(lower(r.role),''),'unknown') AS device_type,
 coalesce(nullif(r.filter_brand,''),'unknown') AS brand,
 count(*) AS cnt
`+baseJoin+`
`+whereClause+` AND coalesce(nullif(lower(r.role),''),'unknown') <> 'unknown'
GROUP BY 1, 2
ORDER BY 3 DESC, 1, 2
LIMIT 32`, args...)
	if err != nil {
		return result, err
	}
	defer tbRows.Close()
	for tbRows.Next() {
		var row RecognitionTypeBrandCount
		if err = tbRows.Scan(&row.DeviceType, &row.Brand, &row.Count); err != nil {
			return result, err
		}
		result.TopTypeBrands = append(result.TopTypeBrands, row)
	}
	if err = tbRows.Err(); err != nil {
		return result, err
	}

	bRows, err := s.db.QueryContext(ctx, `SELECT
 coalesce(nullif(r.filter_brand,''),'unknown') AS brand,
 count(*) AS cnt
`+baseJoin+`
`+whereClause+` AND coalesce(nullif(lower(r.filter_brand),''),'unknown') <> 'unknown'
GROUP BY 1
ORDER BY 2 DESC, 1
LIMIT 24`, args...)
	if err != nil {
		return result, err
	}
	defer bRows.Close()
	for bRows.Next() {
		var row RecognitionBrandCount
		if err = bRows.Scan(&row.Brand, &row.Count); err != nil {
			return result, err
		}
		result.TopBrands = append(result.TopBrands, row)
	}
	if err = bRows.Err(); err != nil {
		return result, err
	}

	oRows, err := s.db.QueryContext(ctx, `SELECT
 coalesce(r.os_family, '') AS os_family,
 count(*) AS cnt
`+baseJoin+`
`+whereClause+` AND coalesce(nullif(lower(r.os_family),''),'unknown') <> 'unknown'
GROUP BY 1
ORDER BY 2 DESC, 1
LIMIT 16`, args...)
	if err != nil {
		return result, err
	}
	defer oRows.Close()
	for oRows.Next() {
		var row RecognitionOSCount
		if err = oRows.Scan(&row.OS, &row.Count); err != nil {
			return result, err
		}
		result.TopOS = append(result.TopOS, row)
	}
	if err = oRows.Err(); err != nil {
		return result, err
	}
	return result, nil
}

// Endpoint statistics use the same verified catalog generation as facets and
// device recognition, but HTTP reads receive only its compact prepared result.
// Missing or over-stale preparation is reported instead of showing zeroes.
func (s *PostgresStore) endpointRecognitionSummarySnapshot(ctx context.Context) (DeviceRecognitionSummary, time.Time, error) {
	return s.endpointRecognitionSummarySnapshotForWindow(ctx, defaultRecognitionSummaryWindow)
}

func (s *PostgresStore) endpointRecognitionSummarySnapshotForWindow(ctx context.Context, window string) (DeviceRecognitionSummary, time.Time, error) {
	normalizedWindow, _, err := NormalizeRecognitionSummaryWindow(window)
	if err != nil {
		return DeviceRecognitionSummary{}, time.Time{}, err
	}
	snapshot := ctx.Value(domainReadKey{}).(domainReadSnapshot)
	key := recognitionSummaryCacheKey(snapshot, normalizedWindow)
	cache := &s.recognitionCatalog
	cache.mu.Lock()
	if cache.entries == nil {
		cache.entries = map[string]*recognitionCatalogEntry{}
	}
	e := cache.entries[key]
	var waitDone chan struct{}
	if e == nil {
		if len(cache.entries) >= recognitionSummaryCacheLimit {
			for oldKey, old := range cache.entries {
				if old.loading == nil {
					delete(cache.entries, oldKey)
					break
				}
			}
		}
		if len(cache.entries) < recognitionSummaryCacheLimit {
			e = &recognitionCatalogEntry{loading: make(chan struct{})}
			cache.entries[key] = e
			waitDone = e.loading
			go s.fillRecognitionSummary(ctx, snapshot, normalizedWindow, e)
		}
		if s.db == nil || waitDone == nil {
			cache.mu.Unlock()
			return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics not prepared")
		}
		cache.mu.Unlock()
		return s.awaitRecognitionSummaryFill(ctx, cache, e, waitDone)
	}
	if !e.summaryReady {
		if e.loading == nil && (e.err == nil || time.Since(e.failedAt) >= recognitionCatalogRetryDelay) {
			e.loading = make(chan struct{})
			go s.fillRecognitionSummary(ctx, snapshot, normalizedWindow, e)
		}
		waitDone = e.loading
		if s.db == nil || waitDone == nil {
			cache.mu.Unlock()
			return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics not prepared")
		}
		cache.mu.Unlock()
		return s.awaitRecognitionSummaryFill(ctx, cache, e, waitDone)
	}
	defer cache.mu.Unlock()
	age := time.Since(e.asOf)
	if age >= recognitionCatalogStaleLimit {
		if e.loading == nil && (e.err == nil || time.Since(e.failedAt) >= recognitionCatalogRetryDelay) {
			e.loading = make(chan struct{})
			go s.fillRecognitionSummary(ctx, snapshot, normalizedWindow, e)
		}
		if e.err != nil {
			return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics expired: %w", e.err)
		}
		return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics expired")
	}
	if age >= recognitionCatalogRefreshAfter && e.loading == nil && (e.err == nil || time.Since(e.failedAt) >= recognitionCatalogRetryDelay) {
		e.loading = make(chan struct{})
		go s.fillRecognitionSummary(ctx, snapshot, normalizedWindow, e)
	}
	return e.summary, e.asOf, nil
}

// awaitRecognitionSummaryFill 在冷缓存首次切换窗口（如 1h/24h/7d/all）时短时等待单飞 SQL 汇总完成，
// 避免 ~200ms 即可返回的查询直接抛 503 迫使前端二次重试。
func (s *PostgresStore) awaitRecognitionSummaryFill(ctx context.Context, cache *recognitionCatalogCache, e *recognitionCatalogEntry, done chan struct{}) (DeviceRecognitionSummary, time.Time, error) {
	timer := time.NewTimer(recognitionCatalogColdWait)
	defer timer.Stop()
	select {
	case <-done:
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if e.summaryReady && time.Since(e.asOf) < recognitionCatalogStaleLimit {
			return e.summary, e.asOf, nil
		}
		return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics not prepared")
	case <-timer.C:
		return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics not prepared")
	case <-ctx.Done():
		return DeviceRecognitionSummary{}, time.Time{}, ctx.Err()
	}
}

func (s *PostgresStore) WarmEndpointRecognitionCatalog(ctx context.Context) error {
	return s.WarmEndpointRecognitionSummaryWindow(ctx, defaultRecognitionSummaryWindow)
}

// WarmEndpointRecognitionSummaryWindow 预热指定时间窗口的终端识别汇总快照缓存。
func (s *PostgresStore) WarmEndpointRecognitionSummaryWindow(ctx context.Context, window string) error {
	normalizedWindow, _, err := NormalizeRecognitionSummaryWindow(window)
	if err != nil {
		return err
	}
	snapshotCtx, err := s.domainSnapshot(ctx)
	if err != nil {
		return err
	}
	if s.db != nil {
		snapshot := snapshotCtx.Value(domainReadKey{}).(domainReadSnapshot)
		key := recognitionSummaryCacheKey(snapshot, normalizedWindow)
		cache := &s.recognitionCatalog
		cache.mu.Lock()
		if cache.entries == nil {
			cache.entries = map[string]*recognitionCatalogEntry{}
		}
		e := cache.entries[key]
		if e == nil {
			e = &recognitionCatalogEntry{}
			cache.entries[key] = e
		}
		if e.summaryReady && time.Since(e.asOf) < recognitionCatalogRefreshAfter {
			cache.mu.Unlock()
			return nil
		}
		if e.loading != nil {
			done := e.loading
			cache.mu.Unlock()
			select {
			case <-done:
				return e.err
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		e.loading = make(chan struct{})
		cache.mu.Unlock()
		_, _, err = s.fillRecognitionSummary(snapshotCtx, snapshot, normalizedWindow, e)
		return err
	}
	_, _, err = s.endpointRecognitionCatalog(snapshotCtx)
	return err
}

// WarmEndpointRecognitionCatalog 为控制面预热终端识别目录汇总缓存。
func (s *DBStore) WarmEndpointRecognitionCatalog(ctx context.Context) error {
	return s.pg.WarmEndpointRecognitionCatalog(ctx)
}

// WarmEndpointRecognitionSummaryWindow 为控制面预热指定时间窗口的终端识别汇总缓存。
func (s *DBStore) WarmEndpointRecognitionSummaryWindow(ctx context.Context, window string) error {
	return s.pg.WarmEndpointRecognitionSummaryWindow(ctx, window)
}

func (s *PostgresStore) recognitionCatalogHealth(ctx context.Context) error {
	snapshotCtx, err := s.domainSnapshot(ctx)
	if err != nil {
		return err
	}
	snapshot := snapshotCtx.Value(domainReadKey{}).(domainReadSnapshot)
	key := snapshot.version + ":" + strconv.FormatBool(snapshot.enabled) + ":" + fingerprint.Default().Version()
	cache := &s.recognitionCatalog
	cache.mu.Lock()
	defer cache.mu.Unlock()
	e := cache.entries[key]
	if e == nil || !e.summaryReady {
		return fmt.Errorf("recognition statistics are not prepared")
	}
	if time.Since(e.asOf) >= recognitionCatalogStaleLimit {
		if e.err != nil {
			return e.err
		}
		return fmt.Errorf("recognition statistics are stale")
	}
	return nil
}
