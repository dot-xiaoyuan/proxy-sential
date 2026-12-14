package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/store"
)

type statisticsResponse struct {
	body        []byte
	contentType string
	asOf        time.Time
	status      int
}
type statisticsEntry struct {
	value    statisticsResponse
	loading  chan struct{}
	touched  time.Time
	lastLoad time.Time
}
type statisticsCache struct {
	mu      sync.Mutex
	entries map[string]*statisticsEntry
}

// Statistics are produced by asynchronous ClickHouse read models. A five
// second hard failure budget made the overview unavailable whenever a normal
// rebuild briefly contended with ingest. Keep the response usable while a
// single-flight refresh catches up.
const (
	statisticsLoadLimit               = 12 * time.Second
	sharedSummaryRefreshAfter         = 20 * time.Second
	recognitionStatisticsRefreshAfter = 2 * time.Minute
	recognitionStatisticsMaxAge       = 15 * time.Minute
	recognitionStatisticsRetryDelay   = 15 * time.Second
	recognitionCatalogRetryDelay      = 500 * time.Millisecond
	recognitionCatalogRetryAttempts   = 4
)

func newStatisticsCache() *statisticsCache {
	return &statisticsCache{entries: map[string]*statisticsEntry{}}
}
func isStatisticsRoute(path string) bool {
	switch path {
	case "/overview", "/activity/overview", "/activity/reports", "/dpi/overview", "/dpi/trends", "/dpi/protocol-flows", "/dpi/fingerprint-conflicts", "/device-fingerprint-conflicts", "/device-recognition/summary", "/application-activity", "/shared-access/observations/summary", "/router-observations/summary", "/policy-decisions/shared-trend":
		return true
	}
	return false
}
func statisticsRefreshInterval(path string) time.Duration {
	switch path {
	case "/shared-access/observations/summary", "/router-observations/summary", "/policy-decisions/shared-trend":
		return sharedSummaryRefreshAfter
	}
	return 2 * time.Second
}
func statisticsKey(r *http.Request, path string) string {
	// 设备识别汇总接口在进入统计缓存前已完成登录态与 identity:read 权限校验，
	// 其返回内容仅与时间窗口有关、与具体操作者角色无关；归一化 window 并去角色化
	// 可让后台预热与不同合法权限账号共享同一份热缓存，避免首次打开或切窗口误吃 503。
	if path == "/device-recognition/summary" {
		if normalizedWindow, _, err := store.NormalizeRecognitionSummaryWindow(r.URL.Query().Get("window")); err == nil {
			return path + "?window=" + normalizedWindow
		}
		return path + "?" + r.URL.Query().Encode()
	}
	query := r.URL.Query()
	query.Del("refresh")
	switch path {
	case "/shared-access/observations/summary", "/router-observations/summary", "/policy-decisions/shared-trend":
		return path + "?" + query.Encode()
	}
	session := sessionFromContext(r.Context())
	permissions := append([]string{}, session.Permissions...)
	sort.Strings(permissions)
	// Authentication and current permission checks run before this cache. These
	// statistics are not actor-specific; network/account filters are in the URL.
	return session.Role + ":" + strings.Join(permissions, ",") + ":" + path + "?" + query.Encode()
}

func cloneDetachedStatisticsRequest(r *http.Request, ctx context.Context) *http.Request {
	urlCopy := *r.URL
	req, err := http.NewRequestWithContext(ctx, r.Method, urlCopy.String(), nil)
	if err != nil {
		return r.Clone(ctx)
	}
	req.URL = &urlCopy
	req.Host = r.Host
	req.Header = r.Header.Clone()
	return req
}

type statisticsWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (w *statisticsWriter) Header() http.Header { return w.header }
func (w *statisticsWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *statisticsWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.body.Write(p)
}
func statisticsWrite(w http.ResponseWriter, value statisticsResponse) {
	value = statisticsFreshnessResponse(value)
	w.Header().Set("Content-Type", value.contentType)
	w.Header().Set("Cache-Control", "private, no-store")
	if value.status == 200 && !value.asOf.IsZero() {
		w.Header().Set("X-Statistics-As-Of", value.asOf.UTC().Format(time.RFC3339Nano))
	}
	w.WriteHeader(value.status)
	_, _ = w.Write(value.body)
}

func statisticsWriteRoute(w http.ResponseWriter, path string, value statisticsResponse) {
	// Recognition coverage comes from a prepared catalog generation. Once that
	// generation is too old, the cached HTTP body must not outlive its source.
	if path == "/device-recognition/summary" && value.status == http.StatusOK &&
		(value.asOf.IsZero() || time.Since(value.asOf) >= recognitionStatisticsMaxAge) {
		writeError(w, http.StatusServiceUnavailable, "recognition_statistics_not_ready", "设备识别统计尚未就绪，请稍后重试")
		return
	}
	statisticsWrite(w, value)
}

func statisticsFreshnessResponse(value statisticsResponse) statisticsResponse {
	if value.status != http.StatusOK || value.asOf.IsZero() {
		return value
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(value.body, &body) != nil || body == nil {
		return value
	}
	lag := int64(time.Since(value.asOf).Seconds())
	if lag < 0 {
		lag = 0
	}
	status := "fresh"
	// Statistics are materialized in five-minute buckets. One bucket of lag is
	// normal freshness for this route.
	if lag > 600 {
		status = "stale"
	} else if lag > 300 {
		status = "delayed"
	}
	freshness := map[string]any{"status": status, "as_of": value.asOf.UTC().Format(time.RFC3339Nano), "lag_seconds": lag, "partial": false}
	if raw := body["data_freshness"]; len(raw) > 0 {
		_ = json.Unmarshal(raw, &freshness)
		freshness["status"] = status
		freshness["as_of"] = value.asOf.UTC().Format(time.RFC3339Nano)
		freshness["lag_seconds"] = lag
	}
	body["data_freshness"], _ = json.Marshal(freshness)
	value.body, _ = json.Marshal(body)
	return value
}
func (c *statisticsCache) load(r *http.Request, path string, dispatch func(http.ResponseWriter, *http.Request, string)) (result statisticsResponse) {
	defer func() {
		if recover() != nil {
			result = statisticsResponse{body: []byte(`{"code":"statistics_refresh_failed","message":"statistics refresh failed"}`), contentType: "application/json", status: 503}
		}
	}()
	started := time.Now()
	// A departing first browser must not cancel a shared statistics fill for
	// other authorized readers. The independent fill remains bounded.
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), statisticsLoadLimit)
	defer cancel()
	r = r.Clone(loadCtx)
	buffer := &statisticsWriter{header: http.Header{}}
	dispatch(buffer, r, path)
	if buffer.status == 0 {
		buffer.status = 200
	}
	result = statisticsResponse{body: append([]byte(nil), buffer.body.Bytes()...), contentType: buffer.header.Get("Content-Type"), status: buffer.status, asOf: started}
	if result.status != 200 {
		return result
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(result.body, &body) == nil && body != nil {
		for _, field := range []string{"as_of", "statistics_as_of"} {
			var stamp string
			if json.Unmarshal(body[field], &stamp) == nil {
				if parsed, err := time.Parse(time.RFC3339Nano, stamp); err == nil && parsed.Before(result.asOf) {
					result.asOf = parsed
				}
			}
		}

		body["statistics_as_of"], _ = json.Marshal(result.asOf.UTC().Format(time.RFC3339Nano))
		result.body, _ = json.Marshal(body)
	}
	return result
}
func (c *statisticsCache) serve(w http.ResponseWriter, r *http.Request, path string, dispatch func(http.ResponseWriter, *http.Request, string)) {
	if path == "/device-recognition/summary" {
		c.serveRecognitionSummary(w, r, path, dispatch)
		return
	}
	key := statisticsKey(r, path)
	forceRefresh := r.URL.Query().Get("refresh") == "true"
	refreshAfter := statisticsRefreshInterval(path)
	for {
		c.mu.Lock()
		entry := c.entries[key]
		if entry == nil {
			if len(c.entries) >= 256 {
				var oldestKey string
				var oldest time.Time
				for k, v := range c.entries {
					if v.loading == nil && (oldest.IsZero() || v.touched.Before(oldest)) {
						oldestKey, oldest = k, v.touched
					}
				}
				if oldestKey != "" {
					delete(c.entries, oldestKey)
				}
			}
			// Never grow an unbounded filter/permission cache when all entries load.
			if len(c.entries) >= 256 {
				c.mu.Unlock()
				value := c.load(r, path, dispatch)
				statisticsWriteRoute(w, path, value)
				return
			}
			entry = &statisticsEntry{}
			c.entries[key] = entry
		}
		entry.touched = time.Now()
		age := time.Since(entry.value.asOf)
		// Coalesce failed refreshes too. Otherwise every waiting reader becomes
		// the next expensive retry and a 20-client failure turns into a long queue.
		if !forceRefresh && entry.value.status >= 500 && age < time.Second {
			value := entry.value
			c.mu.Unlock()
			statisticsWriteRoute(w, path, value)
			return
		}
		if !forceRefresh && entry.value.status == 200 {
			value := entry.value
			if age >= refreshAfter && entry.loading == nil {
				entry.loading = make(chan struct{})
				baseCtx := context.WithoutCancel(r.Context())
				detachedReq := cloneDetachedStatisticsRequest(r, baseCtx)
				// Refresh with the same validated permission/filter scope, independent of
				// a browser abort. Single-flight keeps 20 clients from repeating scans.
				go func(e *statisticsEntry, bgReq *http.Request) {
					ctx, cancel := context.WithTimeout(bgReq.Context(), statisticsLoadLimit)
					defer cancel()
					value := c.load(bgReq.WithContext(ctx), path, dispatch)
					c.mu.Lock()
					if value.status == 200 {
						e.value = value
					}
					close(e.loading)
					e.loading = nil
					c.mu.Unlock()
				}(entry, detachedReq)
			}
			c.mu.Unlock()
			statisticsWriteRoute(w, path, value)
			return
		}
		if entry.loading != nil {
			done := entry.loading
			c.mu.Unlock()
			select {
			case <-done:
				forceRefresh = false
				continue
			case <-r.Context().Done():
				writeError(w, 503, "statistics_cancelled", "statistics request cancelled")
				return
			}
		}
		entry.loading = make(chan struct{})
		c.mu.Unlock()
		value := c.load(r, path, dispatch)
		c.mu.Lock()
		if value.status == 200 {
			entry.value = value
		} else if value.status >= 500 {
			if entry.value.status != 200 {
				value.asOf = time.Now()
				entry.value = value
			} else {
				value = entry.value
			}
		}
		close(entry.loading)
		entry.loading = nil
		c.mu.Unlock()
		statisticsWriteRoute(w, path, value)
		return
	}
}

// Recognition summary requires 24-hour and seven-day ClickHouse aggregates.
// Fill one cached response in the background; an HTTP reader never performs
// those scans or waits for one already in progress.
func (c *statisticsCache) serveRecognitionSummary(w http.ResponseWriter, r *http.Request, path string, dispatch func(http.ResponseWriter, *http.Request, string)) {
	key := statisticsKey(r, path)
	now := time.Now()
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*statisticsEntry)
	}
	entry := c.entries[key]
	if entry == nil {
		if len(c.entries) >= 256 {
			var oldestKey string
			var oldest time.Time
			for candidateKey, candidate := range c.entries {
				if candidate.loading == nil && (oldest.IsZero() || candidate.touched.Before(oldest)) {
					oldestKey, oldest = candidateKey, candidate.touched
				}
			}
			if oldestKey != "" {
				delete(c.entries, oldestKey)
			}
		}
		if len(c.entries) >= 256 {
			c.mu.Unlock()
			writeError(w, http.StatusServiceUnavailable, "recognition_statistics_not_ready", "设备识别统计尚未就绪，请稍后重试")
			return
		}
		entry = &statisticsEntry{}
		c.entries[key] = entry
	}
	entry.touched = now
	value := entry.value
	fresh := value.status == http.StatusOK && !value.asOf.IsZero() && now.Sub(value.asOf) < recognitionStatisticsMaxAge
	refreshDue := !fresh || now.Sub(value.asOf) >= recognitionStatisticsRefreshAfter
	loadInterval := recognitionStatisticsRetryDelay
	if fresh {
		loadInterval = recognitionStatisticsRefreshAfter
	}
	if refreshDue && entry.loading == nil && (entry.lastLoad.IsZero() || now.Sub(entry.lastLoad) >= loadInterval) {
		entry.loading = make(chan struct{})
		entry.lastLoad = now
		detachedReq := cloneDetachedStatisticsRequest(r, context.WithoutCancel(r.Context()))
		go func(bgReq *http.Request) {
			result := c.load(bgReq, path, dispatch)
			// A cold catalog starts its own bounded prewarm. Retry that explicit
			// readiness state in the same background fill; ClickHouse errors do
			// not trigger a succession of full scans.
			for attempt := 1; attempt < recognitionCatalogRetryAttempts && recognitionCatalogPending(result); attempt++ {
				time.Sleep(recognitionCatalogRetryDelay)
				result = c.load(bgReq, path, dispatch)
			}
			c.mu.Lock()
			if result.status == http.StatusOK && !result.asOf.IsZero() && time.Since(result.asOf) < recognitionStatisticsMaxAge {
				entry.value = result
			}
			close(entry.loading)
			entry.loading = nil
			c.mu.Unlock()
		}(detachedReq)
	}
	c.mu.Unlock()
	if fresh {
		statisticsWriteRoute(w, path, value)
		return
	}
	writeError(w, http.StatusServiceUnavailable, "recognition_statistics_not_ready", "设备识别统计尚未就绪，请稍后重试")
}

// warmRecognitionSummary 在控制面启动及后台保鲜周期内预热指定窗口的识别汇总响应，
// 避免总览（1h）与报表/终端（15m）在冷启动或静置超时后首次打开返回 503。
func (c *statisticsCache) warmRecognitionSummary(ctx context.Context, window string, dispatch func(http.ResponseWriter, *http.Request, string)) bool {
	if c == nil || dispatch == nil {
		return false
	}
	normalizedWindow, _, err := store.NormalizeRecognitionSummaryWindow(window)
	if err != nil {
		return false
	}
	path := "/device-recognition/summary"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/api/v1"+path+"?window="+normalizedWindow, nil)
	if err != nil {
		return false
	}
	key := statisticsKey(req, path)
	now := time.Now()
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*statisticsEntry)
	}
	entry := c.entries[key]
	if entry == nil {
		if len(c.entries) >= 256 {
			var oldestKey string
			var oldest time.Time
			for candidateKey, candidate := range c.entries {
				if candidate.loading == nil && (oldest.IsZero() || candidate.touched.Before(oldest)) {
					oldestKey, oldest = candidateKey, candidate.touched
				}
			}
			if oldestKey != "" {
				delete(c.entries, oldestKey)
			}
		}
		if len(c.entries) >= 256 {
			c.mu.Unlock()
			return false
		}
		entry = &statisticsEntry{}
		c.entries[key] = entry
	}
	entry.touched = now
	if entry.value.status == http.StatusOK && !entry.value.asOf.IsZero() && now.Sub(entry.value.asOf) < recognitionStatisticsRefreshAfter {
		c.mu.Unlock()
		return true
	}
	if entry.loading != nil {
		done := entry.loading
		c.mu.Unlock()
		select {
		case <-done:
			c.mu.Lock()
			ok := entry.value.status == http.StatusOK && !entry.value.asOf.IsZero() && time.Since(entry.value.asOf) < recognitionStatisticsMaxAge
			c.mu.Unlock()
			return ok
		case <-ctx.Done():
			return false
		}
	}
	entry.loading = make(chan struct{})
	entry.lastLoad = now
	c.mu.Unlock()

	result := c.load(req, path, dispatch)
	for attempt := 1; attempt < recognitionCatalogRetryAttempts && recognitionCatalogPending(result); attempt++ {
		select {
		case <-time.After(recognitionCatalogRetryDelay):
		case <-ctx.Done():
			c.mu.Lock()
			close(entry.loading)
			entry.loading = nil
			c.mu.Unlock()
			return false
		}
		result = c.load(req, path, dispatch)
	}
	c.mu.Lock()
	ok := result.status == http.StatusOK && !result.asOf.IsZero() && time.Since(result.asOf) < recognitionStatisticsMaxAge
	if ok {
		entry.value = result
	}
	close(entry.loading)
	entry.loading = nil
	c.mu.Unlock()
	return ok
}

func recognitionCatalogPending(result statisticsResponse) bool {
	if result.status != http.StatusInternalServerError {
		return false
	}
	var failure ErrorResponse
	if json.Unmarshal(result.body, &failure) != nil || failure.Code != "read_device_recognition_summary_failed" {
		return false
	}
	return strings.Contains(failure.Message, "recognition statistics not prepared") ||
		strings.Contains(failure.Message, "recognition statistics expired")
}
