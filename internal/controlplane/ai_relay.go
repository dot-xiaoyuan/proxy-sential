package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/airelay"
	"proxy-sentinel/internal/store"
)

const (
	aiRelayCustomIndicatorsKey = "ai_relay_custom_indicators"
	aiRelayCacheTTL            = 30 * time.Second
)

// aiRelayState 以指针挂载在 Server 上，避免 Server 浅拷贝（如只读视图复制）误拷贝互斥锁。
type aiRelayState struct {
	mu       sync.RWMutex
	writeMu  sync.Mutex // 串行化无 DB 模式自定义指标的读改写，防止并发丢失更新
	custom   []airelay.Indicator
	matcher  *airelay.Matcher
	loadedAt time.Time

	backfillMu      sync.Mutex
	backfillRunning bool
	backfillPending map[string]struct{}
	backfillMatcher *airelay.Matcher
}

func (s *Server) aiRelayCache() *aiRelayState {
	if s == nil || s.aiRelay == nil {
		return nil
	}
	return s.aiRelay
}

type aiRelayClickHouseSyncer interface {
	SyncAIRelayMatchView(context.Context, *airelay.Matcher) error
	BackfillAIRelayCustomDomains(context.Context, *airelay.Matcher, []string) error
}

func (s *Server) activeAIRelayMatcher(ctx context.Context) *airelay.Matcher {
	if s == nil {
		return airelay.Default()
	}
	st := s.aiRelayCache()
	if st != nil {
		st.mu.RLock()
		if st.matcher != nil && (s.operations == nil || s.operations.db == nil || time.Since(st.loadedAt) < aiRelayCacheTTL) {
			m := st.matcher
			st.mu.RUnlock()
			return m
		}
		st.mu.RUnlock()
	}

	if s.operations == nil || s.operations.db == nil {
		if st == nil {
			return airelay.Default()
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		m, err := airelay.Default().WithCustom(st.custom)
		if err != nil {
			m = airelay.Default()
		}
		st.matcher = m
		st.loadedAt = time.Now()
		return m
	}

	custom, err := s.loadCustomAIRelayIndicatorsFromDB(ctx)
	if err != nil {
		if st != nil {
			st.mu.RLock()
			fallback := st.matcher
			st.mu.RUnlock()
			if fallback != nil {
				return fallback
			}
		}
		return airelay.Default()
	}
	m, mergeErr := airelay.Default().WithCustom(custom)
	if mergeErr != nil {
		m = airelay.Default()
	}
	if st != nil {
		st.mu.Lock()
		st.custom = custom
		st.matcher = m
		st.loadedAt = time.Now()
		st.mu.Unlock()
	}
	return m
}

func (s *Server) loadCustomAIRelayIndicatorsFromDB(ctx context.Context) ([]airelay.Indicator, error) {
	if s == nil || s.operations == nil || s.operations.db == nil {
		return nil, nil
	}
	var raw []byte
	err := s.operations.db.QueryRowContext(ctx, `SELECT setting_value FROM control_plane_settings WHERE setting_key=$1`, aiRelayCustomIndicatorsKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var items []airelay.Indicator
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	return items, nil
}

var errAIRelayIndicatorNotFound = errors.New("自定义域名不存在")

// mutateCustomAIRelayIndicators 在 PG 事务 FOR UPDATE 行锁（或内存写锁）保护下原子执行自定义指标的读-改-写，
// 彻底消除并发新增/删除自定义 AI 中转域名时的 Lost Update 竞态。
func (s *Server) mutateCustomAIRelayIndicators(ctx context.Context, mutate func(current []airelay.Indicator) ([]airelay.Indicator, bool, error)) (*airelay.Matcher, bool, error) {
	if s.operations != nil && s.operations.db != nil {
		tx, err := s.operations.db.BeginTx(ctx, nil)
		if err != nil {
			return nil, false, err
		}
		defer tx.Rollback()

		if _, err = tx.ExecContext(ctx, `INSERT INTO control_plane_settings(setting_key,setting_value,updated_at)
VALUES($1,'[]'::jsonb,now())
ON CONFLICT(setting_key) DO NOTHING`, aiRelayCustomIndicatorsKey); err != nil {
			return nil, false, err
		}
		var raw []byte
		if err = tx.QueryRowContext(ctx, `SELECT setting_value FROM control_plane_settings WHERE setting_key=$1 FOR UPDATE`, aiRelayCustomIndicatorsKey).Scan(&raw); err != nil {
			return nil, false, err
		}
		var current []airelay.Indicator
		if len(raw) > 0 {
			if err = json.Unmarshal(raw, &current); err != nil {
				return nil, false, err
			}
		}
		next, flag, err := mutate(current)
		if err != nil {
			return nil, false, err
		}
		merged, err := airelay.Default().WithCustom(next)
		if err != nil {
			return nil, false, err
		}
		encoded, err := json.Marshal(next)
		if err != nil {
			return nil, false, err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE control_plane_settings SET setting_value=$2::jsonb,updated_at=now() WHERE setting_key=$1`, aiRelayCustomIndicatorsKey, encoded); err != nil {
			return nil, false, err
		}
		if err = tx.Commit(); err != nil {
			return nil, false, err
		}
		if st := s.aiRelayCache(); st != nil {
			st.mu.Lock()
			st.custom = append([]airelay.Indicator(nil), next...)
			st.matcher = merged
			st.loadedAt = time.Now()
			st.mu.Unlock()
		}
		return merged, flag, nil
	}

	st := s.aiRelayCache()
	if st != nil {
		st.writeMu.Lock()
		defer st.writeMu.Unlock()
	}
	var current []airelay.Indicator
	if st != nil {
		st.mu.RLock()
		current = append([]airelay.Indicator(nil), st.custom...)
		st.mu.RUnlock()
	}
	next, flag, err := mutate(current)
	if err != nil {
		return nil, false, err
	}
	merged, err := airelay.Default().WithCustom(next)
	if err != nil {
		return nil, false, err
	}
	if st != nil {
		st.mu.Lock()
		st.custom = append([]airelay.Indicator(nil), next...)
		st.matcher = merged
		st.loadedAt = time.Now()
		st.mu.Unlock()
	}
	return merged, flag, nil
}

func (s *Server) aiRelayLibraryPayload(m *airelay.Matcher) map[string]any {
	return map[string]any{
		"version":          m.Version(),
		"updated_at":       m.UpdatedAt(),
		"indicators":       m.Indicators(),
		"official_domains": m.OfficialDomains(),
		"sources":          m.Sources(),
		"custom_count":     m.CustomCount(),
	}
}

func (s *Server) syncAIRelayClickHouse(ctx context.Context, m *airelay.Matcher, backfillDomains []string) {
	syncer, ok := s.reader.(aiRelayClickHouseSyncer)
	if !ok {
		return
	}
	syncCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := syncer.SyncAIRelayMatchView(syncCtx, m); err != nil {
		log.Printf("ai_relay_mv_sync_failed err=%v", err)
	}
	if len(backfillDomains) == 0 {
		return
	}
	st := s.aiRelayCache()
	if st == nil {
		return
	}
	// 通过单飞合并队列严格限制 ClickHouse 回填并发度为 1，并纳入 s.bgWG 优雅退出。
	st.backfillMu.Lock()
	if st.backfillPending == nil {
		st.backfillPending = make(map[string]struct{}, len(backfillDomains))
	}
	for _, d := range backfillDomains {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			st.backfillPending[trimmed] = struct{}{}
		}
	}
	st.backfillMatcher = m
	if st.backfillRunning || len(st.backfillPending) == 0 {
		st.backfillMu.Unlock()
		return
	}
	st.backfillRunning = true
	st.backfillMu.Unlock()

	bgBase := s.bgCtx
	if bgBase == nil {
		bgBase = context.Background()
	}
	if s.bgWG != nil {
		s.bgWG.Add(1)
	}
	go func() {
		if s.bgWG != nil {
			defer s.bgWG.Done()
		}
		for {
			st.backfillMu.Lock()
			if len(st.backfillPending) == 0 || bgBase.Err() != nil {
				st.backfillRunning = false
				st.backfillMu.Unlock()
				return
			}
			batch := make([]string, 0, len(st.backfillPending))
			for d := range st.backfillPending {
				batch = append(batch, d)
			}
			sort.Strings(batch)
			st.backfillPending = make(map[string]struct{})
			matcher := st.backfillMatcher
			st.backfillMu.Unlock()

			backfillCtx, backfillCancel := context.WithTimeout(bgBase, 65*time.Second)
			err := syncer.BackfillAIRelayCustomDomains(backfillCtx, matcher, batch)
			backfillCancel()
			if err != nil && bgBase.Err() == nil {
				log.Printf("ai_relay_custom_backfill_failed domains=%v err=%v", batch, err)
			}
		}
	}()
}

func (s *Server) handleAIRelayIndicators(w http.ResponseWriter, r *http.Request) {
	m := s.activeAIRelayMatcher(r.Context())
	writeJSON(w, http.StatusOK, s.aiRelayLibraryPayload(m))
}

func (s *Server) handleSaveAIRelayIndicator(w http.ResponseWriter, r *http.Request) {
	var input airelay.Indicator
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	rule, err := airelay.NormalizeCustomIndicator(input, airelay.Default())
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_indicator", err.Error())
		return
	}

	merged, updated, err := s.mutateCustomAIRelayIndicators(r.Context(), func(current []airelay.Indicator) ([]airelay.Indicator, bool, error) {
		next := make([]airelay.Indicator, 0, len(current)+1)
		replaced := false
		for _, existing := range current {
			if existing.Domain == rule.Domain {
				next = append(next, rule)
				replaced = true
				continue
			}
			next = append(next, existing)
		}
		if !replaced {
			next = append(next, rule)
		}
		return next, replaced, nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ai_relay_save_failed", err.Error())
		return
	}
	action := "ai_relay.indicator_created"
	if updated {
		action = "ai_relay.indicator_updated"
	}
	s.appendAudit(r.Context(), action, rule.Domain, "succeeded")
	s.syncAIRelayClickHouse(r.Context(), merged, []string{rule.Domain})
	writeJSON(w, http.StatusOK, s.aiRelayLibraryPayload(merged))
}

func (s *Server) handleDeleteAIRelayIndicator(w http.ResponseWriter, r *http.Request, rawDomain string) {
	decoded, err := url.PathUnescape(rawDomain)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_domain", "invalid domain encoding")
		return
	}
	domain, err := airelay.NormalizeHost(decoded)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_domain", err.Error())
		return
	}
	for _, builtin := range airelay.Default().Indicators() {
		if builtin.Domain == domain {
			writeError(w, http.StatusBadRequest, "builtin_indicator_readonly", "内置 AI 中转站域名不可删除")
			return
		}
	}

	merged, _, err := s.mutateCustomAIRelayIndicators(r.Context(), func(current []airelay.Indicator) ([]airelay.Indicator, bool, error) {
		next := make([]airelay.Indicator, 0, len(current))
		removed := false
		for _, existing := range current {
			if existing.Domain == domain {
				removed = true
				continue
			}
			next = append(next, existing)
		}
		if !removed {
			return nil, false, errAIRelayIndicatorNotFound
		}
		return next, true, nil
	})
	if errors.Is(err, errAIRelayIndicatorNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "自定义域名不存在")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ai_relay_delete_failed", err.Error())
		return
	}
	s.appendAudit(r.Context(), "ai_relay.indicator_deleted", domain, "succeeded")
	s.syncAIRelayClickHouse(r.Context(), merged, nil)
	writeJSON(w, http.StatusOK, s.aiRelayLibraryPayload(merged))
}

func (s *Server) handleAIRelayUsages(w http.ResponseWriter, r *http.Request) {
	reader, ok := s.reader.(interface {
		ListAIRelayUsage(context.Context, store.AIRelayUsageQuery) (store.AIRelayUsagePage, error)
	})
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "ai_relay_unavailable", "AI relay query is unavailable")
		return
	}
	now := time.Now().UTC()
	q := store.AIRelayUsageQuery{
		From:     now.Add(-24 * time.Hour),
		To:       now,
		IP:       strings.TrimSpace(r.URL.Query().Get("ip")),
		Domain:   strings.TrimSpace(r.URL.Query().Get("domain")),
		CampusID: strings.TrimSpace(r.URL.Query().Get("campus_id")),
		SensorID: strings.TrimSpace(r.URL.Query().Get("sensor_id")),
		Cursor:   strings.TrimSpace(r.URL.Query().Get("cursor")),
		Matcher:  s.activeAIRelayMatcher(r.Context()),
	}
	var err error
	q.Limit, err = boundedInt(r.URL.Query().Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	if raw := r.URL.Query().Get("from"); raw != "" {
		q.From, err = time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_from", "from must be RFC3339")
			return
		}
	}
	if raw := r.URL.Query().Get("to"); raw != "" {
		q.To, err = time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_to", "to must be RFC3339")
			return
		}
	}
	if !q.From.Before(q.To) || q.To.After(now.Add(5*time.Minute)) || q.To.Sub(q.From) > 7*24*time.Hour || q.From.Before(now.Add(-7*24*time.Hour-5*time.Minute)) {
		writeError(w, http.StatusBadRequest, "bad_time_range", "range must be within retained 7 days")
		return
	}
	page, err := reader.ListAIRelayUsage(r.Context(), q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ai_relay_query_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, page)
}
