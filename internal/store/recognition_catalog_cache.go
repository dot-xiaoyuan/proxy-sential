package store

import (
	"context"
	"fmt"
	"strconv"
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
	recognitionCatalogFreshness    = 30 * time.Second
	recognitionCatalogRefreshAfter = 15 * time.Second
	recognitionCatalogLoadLimit    = 8 * time.Second
	recognitionCatalogRetryDelay   = 5 * time.Second
	recognitionCatalogStaleLimit   = 5 * time.Minute
)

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

func (s *PostgresStore) fillRecognitionSummary(ctx context.Context, snapshot domainReadSnapshot, e *recognitionCatalogEntry) (summary DeviceRecognitionSummary, asOf time.Time, err error) {
	if s.db == nil {
		_, asOf, err = s.fillRecognitionCatalog(ctx, snapshot, e)
		return e.summary, asOf, err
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
	summary, err = s.loadEndpointRecognitionSummarySQL(loadCtx)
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

// loadEndpointRecognitionSummarySQL aggregates structured recognition columns
// directly in PostgreSQL so 40k+ endpoint catalogs refresh in milliseconds
// without loading or decoding full summary JSONB documents.
func (s *PostgresStore) loadEndpointRecognitionSummarySQL(ctx context.Context) (DeviceRecognitionSummary, error) {
	result := DeviceRecognitionSummary{Coverage: map[string]RecognitionCoverage{}}
	var total, brandKnown, inferredBrandKnown, modelKnown, typeKnown, osKnown, ecoKnown int
	err := s.db.QueryRowContext(ctx, `SELECT
 count(*),
 count(*) FILTER (WHERE NOT conflict AND coalesce(nullif(lower(brand),''),'unknown') <> 'unknown'),
 count(*) FILTER (WHERE coalesce(nullif(lower(filter_brand),''),'unknown') <> 'unknown' AND (conflict OR coalesce(nullif(lower(brand),''),'unknown') = 'unknown')),
 count(*) FILTER (WHERE NOT conflict AND coalesce(nullif(lower(model),''),'unknown') <> 'unknown'),
 count(*) FILTER (WHERE coalesce(nullif(lower(role),''),'unknown') <> 'unknown'),
 count(*) FILTER (WHERE coalesce(nullif(lower(os_family),''),'unknown') <> 'unknown'),
 count(*) FILTER (WHERE coalesce(ecosystem_hint,'') <> '')
FROM endpoint_recognition_summary`).Scan(&total, &brandKnown, &inferredBrandKnown, &modelKnown, &typeKnown, &osKnown, &ecoKnown)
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
 coalesce(nullif(lower(role),''),'unknown') AS device_type,
 coalesce(nullif(filter_brand,''),'unknown') AS brand,
 count(*) AS cnt
FROM endpoint_recognition_summary
WHERE coalesce(nullif(lower(role),''),'unknown') <> 'unknown'
GROUP BY 1, 2
ORDER BY 3 DESC, 1, 2
LIMIT 32`)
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
 coalesce(nullif(filter_brand,''),'unknown') AS brand,
 count(*) AS cnt
FROM endpoint_recognition_summary
WHERE coalesce(nullif(filter_brand,''),'unknown') <> 'unknown'
GROUP BY 1
ORDER BY 2 DESC, 1
LIMIT 24`)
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
 coalesce(os_family, '') AS os_family,
 count(*) AS cnt
FROM endpoint_recognition_summary
WHERE coalesce(nullif(lower(os_family),''),'unknown') <> 'unknown'
GROUP BY 1
ORDER BY 2 DESC, 1
LIMIT 16`)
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
	snapshot := ctx.Value(domainReadKey{}).(domainReadSnapshot)
	key := snapshot.version + ":" + strconv.FormatBool(snapshot.enabled) + ":" + fingerprint.Default().Version()
	cache := &s.recognitionCatalog
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.entries == nil {
		cache.entries = map[string]*recognitionCatalogEntry{}
	}
	e := cache.entries[key]
	if e == nil {
		if len(cache.entries) >= 4 {
			for oldKey, old := range cache.entries {
				if old.loading == nil {
					delete(cache.entries, oldKey)
					break
				}
			}
		}
		if len(cache.entries) < 4 {
			e = &recognitionCatalogEntry{loading: make(chan struct{})}
			cache.entries[key] = e
			go s.fillRecognitionSummary(ctx, snapshot, e)
		}
		return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics not prepared")
	}
	if !e.summaryReady {
		if e.loading == nil && (e.err == nil || time.Since(e.failedAt) >= recognitionCatalogRetryDelay) {
			e.loading = make(chan struct{})
			go s.fillRecognitionSummary(ctx, snapshot, e)
		}
		return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics not prepared")
	}
	age := time.Since(e.asOf)
	if age >= recognitionCatalogStaleLimit {
		if e.loading == nil && (e.err == nil || time.Since(e.failedAt) >= recognitionCatalogRetryDelay) {
			e.loading = make(chan struct{})
			go s.fillRecognitionSummary(ctx, snapshot, e)
		}
		if e.err != nil {
			return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics expired: %w", e.err)
		}
		return DeviceRecognitionSummary{}, time.Time{}, fmt.Errorf("recognition statistics expired")
	}
	if age >= recognitionCatalogRefreshAfter && e.loading == nil && (e.err == nil || time.Since(e.failedAt) >= recognitionCatalogRetryDelay) {
		e.loading = make(chan struct{})
		go s.fillRecognitionSummary(ctx, snapshot, e)
	}
	return e.summary, e.asOf, nil
}

func (s *PostgresStore) WarmEndpointRecognitionCatalog(ctx context.Context) error {
	snapshotCtx, err := s.domainSnapshot(ctx)
	if err != nil {
		return err
	}
	if s.db != nil {
		snapshot := snapshotCtx.Value(domainReadKey{}).(domainReadSnapshot)
		key := snapshot.version + ":" + strconv.FormatBool(snapshot.enabled) + ":" + fingerprint.Default().Version()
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
		_, _, err = s.fillRecognitionSummary(snapshotCtx, snapshot, e)
		return err
	}
	_, _, err = s.endpointRecognitionCatalog(snapshotCtx)
	return err
}

// WarmEndpointRecognitionCatalog 为控制面预热终端识别目录汇总缓存。
func (s *DBStore) WarmEndpointRecognitionCatalog(ctx context.Context) error {
	return s.pg.WarmEndpointRecognitionCatalog(ctx)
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
