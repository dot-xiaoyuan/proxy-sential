package store

import (
	"context"
	"encoding/json"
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
	recognitionCatalogLoadLimit     = 15 * time.Second
	recognitionCatalogColdWait      = 2500 * time.Millisecond
	recognitionCatalogRetryDelay    = 5 * time.Second
	recognitionCatalogStaleLimit    = 5 * time.Minute
	recognitionSummaryCacheLimit    = 12
	defaultRecognitionSummaryWindow = "15m"
)

// NormalizeRecognitionSummaryWindow 校验并标准化设备识别汇总的时间窗口；
// 支持 auth_online（当前认证在线终端口径）、10m/15m/1h/24h/7d/30d 活跃窗口及 all 全量台账。
func NormalizeRecognitionSummaryWindow(raw string) (string, time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == defaultRecognitionSummaryWindow {
		return defaultRecognitionSummaryWindow, 15 * time.Minute, nil
	}
	if trimmed == authOnlineWindowName {
		return authOnlineWindowName, 0, nil
	}
	if trimmed == "all" {
		return "all", 0, nil
	}
	name, duration, err := NormalizeActivityWindow(trimmed)
	if err != nil {
		return "", 0, fmt.Errorf("window must be one of auth_online, 10m, 15m, 1h, 24h, 7d, 30d, all")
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
	// 仅在 SQL 汇总失败，或全量口径("all")在未显式启用 V1 时返回空才回退明细全表扫描；
	// 短时间窗口（如 15m/1h）在上游物化延迟期间合法返回 0 条时，严禁触发全表扫描压垮数据库。
	if (err != nil || (normalizedWindow == "all" && summary.TotalEndpoints == 0 && !LoadRuntimeFlags().RecognitionSummaryV1)) && loadCtx.Err() == nil {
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

// loadEndpointRecognitionSummarySQL 直接单表扫描已物化筛选列的 endpoint_inventory_lookup，
// 消除 3 表 JOIN 并将 7 项覆盖率计数合并为单次 FILTER 聚合，避免重复扫描 CTE 触发预热超时。
func (s *PostgresStore) loadEndpointRecognitionSummarySQL(ctx context.Context, window string) (DeviceRecognitionSummary, error) {
	result := DeviceRecognitionSummary{Coverage: map[string]RecognitionCoverage{}}
	_, duration, err := NormalizeRecognitionSummaryWindow(window)
	if err != nil {
		return result, err
	}
	whereClause := ``
	var args []any
	if duration > 0 {
		args = append(args, time.Now().UTC().Add(-duration))
		whereClause = `WHERE i.last_seen >= $1`
	}

	var (
		total, brandKnown, inferredBrandKnown, modelKnown, typeKnown, osKnown, ecoKnown int
		authOnlineEndpoints, authOnlineAccounts                                         int
		typeBrandsRaw, brandsRaw, osRaw                                                 []byte
	)
	err = s.queryDB(ctx).QueryRowContext(ctx, `WITH base AS MATERIALIZED (
 SELECT
  coalesce((i.list_item->>'recognition_conflict')::boolean, false) AS conflict,
  coalesce(nullif(lower(i.list_item->>'brand'), ''), 'unknown') AS lower_brand,
  coalesce(nullif(lower(i.filter_brand), ''), 'unknown') AS lower_filter_brand,
  coalesce(nullif(i.filter_brand, ''), 'unknown') AS filter_brand,
  coalesce(nullif(lower(i.list_item->>'model'), ''), 'unknown') AS lower_model,
  coalesce(nullif(lower(i.device_role), ''), 'unknown') AS lower_role,
  coalesce(nullif(lower(i.list_item->>'os_family'), ''), 'unknown') AS lower_os,
  coalesce(i.list_item->>'os_family', '') AS os_family,
  coalesce(i.ecosystem_hint, '') AS ecosystem_hint
 FROM endpoint_inventory_lookup i
 `+whereClause+`
),
counts AS (
 SELECT
  count(*) AS total,
  count(*) FILTER (WHERE NOT conflict AND lower_brand <> 'unknown') AS brand_known,
  count(*) FILTER (WHERE lower_filter_brand <> 'unknown' AND (conflict OR lower_brand = 'unknown')) AS inferred_brand_known,
  count(*) FILTER (WHERE NOT conflict AND lower_model <> 'unknown') AS model_known,
  count(*) FILTER (WHERE lower_role <> 'unknown') AS type_known,
  count(*) FILTER (WHERE lower_os <> 'unknown') AS os_known,
  count(*) FILTER (WHERE ecosystem_hint <> '') AS eco_known
 FROM base
)
SELECT
 c.total,
 c.brand_known,
 c.inferred_brand_known,
 c.model_known,
 c.type_known,
 c.os_known,
 c.eco_known,
 COALESCE((SELECT jsonb_agg(t) FROM (SELECT lower_role AS device_type, filter_brand AS brand, count(*) AS count FROM base WHERE lower_role <> 'unknown' GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2 LIMIT 32) t), '[]'::jsonb),
 COALESCE((SELECT jsonb_agg(t) FROM (SELECT filter_brand AS brand, count(*) AS count FROM base WHERE lower_filter_brand <> 'unknown' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 24) t), '[]'::jsonb),
 COALESCE((SELECT jsonb_agg(t) FROM (SELECT os_family AS os, count(*) AS count FROM base WHERE lower_os <> 'unknown' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 16) t), '[]'::jsonb),
 COALESCE((SELECT count(DISTINCT endpoint_id) FROM endpoint_inventory_accounts), 0),
 COALESCE((SELECT count(DISTINCT account_id) FROM endpoint_inventory_accounts), 0)
FROM counts c`,
		args...).Scan(&total, &brandKnown, &inferredBrandKnown, &modelKnown, &typeKnown, &osKnown, &ecoKnown, &typeBrandsRaw, &brandsRaw, &osRaw, &authOnlineEndpoints, &authOnlineAccounts)
	if err != nil {
		return result, err
	}
	result.TotalEndpoints = total
	result.AuthOnlineEndpoints = authOnlineEndpoints
	result.AuthOnlineAccounts = authOnlineAccounts
	result.Coverage["vendor"] = coverage(brandKnown, total)
	result.Coverage["brand"] = coverage(brandKnown, total)
	result.Coverage["brand_inferred"] = coverage(inferredBrandKnown, total)
	result.Coverage["model"] = coverage(modelKnown, total)
	result.Coverage["device_type"] = coverage(typeKnown, total)
	result.Coverage["os_family"] = coverage(osKnown, total)
	result.Coverage["ecosystem"] = coverage(ecoKnown, total)

	if len(typeBrandsRaw) > 0 {
		if err = json.Unmarshal(typeBrandsRaw, &result.TopTypeBrands); err != nil {
			return result, err
		}
	}
	if len(brandsRaw) > 0 {
		if err = json.Unmarshal(brandsRaw, &result.TopBrands); err != nil {
			return result, err
		}
	}
	if len(osRaw) > 0 {
		if err = json.Unmarshal(osRaw, &result.TopOS); err != nil {
			return result, err
		}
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

// WarmEndpointRecognitionSummaryWindow 预热指定时间窗口的终端识别汇总快照缓存（走后台隔离池）。
func (s *PostgresStore) WarmEndpointRecognitionSummaryWindow(ctx context.Context, window string) error {
	ctx = WithBackgroundPool(ctx)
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
