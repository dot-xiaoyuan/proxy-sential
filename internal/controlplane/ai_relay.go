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
	custom   []airelay.Indicator
	matcher  *airelay.Matcher
	loadedAt time.Time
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

func (s *Server) persistCustomAIRelayIndicators(ctx context.Context, items []airelay.Indicator) (*airelay.Matcher, error) {
	merged, err := airelay.Default().WithCustom(items)
	if err != nil {
		return nil, err
	}
	if s.operations != nil && s.operations.db != nil {
		raw, err := json.Marshal(items)
		if err != nil {
			return nil, err
		}
		if _, err = s.operations.db.ExecContext(ctx, `INSERT INTO control_plane_settings(setting_key,setting_value,updated_at)
VALUES($1,$2::jsonb,now())
ON CONFLICT(setting_key) DO UPDATE SET setting_value=EXCLUDED.setting_value,updated_at=now()`, aiRelayCustomIndicatorsKey, raw); err != nil {
			return nil, err
		}
	}
	if st := s.aiRelayCache(); st != nil {
		st.mu.Lock()
		st.custom = append([]airelay.Indicator(nil), items...)
		st.matcher = merged
		st.loadedAt = time.Now()
		st.mu.Unlock()
	}
	return merged, nil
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
	domainsCopy := append([]string(nil), backfillDomains...)
	bgBase := s.bgCtx
	if bgBase == nil {
		bgBase = context.Background()
	}
	go func() {
		backfillCtx, backfillCancel := context.WithTimeout(bgBase, 65*time.Second)
		defer backfillCancel()
		if err := syncer.BackfillAIRelayCustomDomains(backfillCtx, m, domainsCopy); err != nil {
			log.Printf("ai_relay_custom_backfill_failed domains=%v err=%v", domainsCopy, err)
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

	var current []airelay.Indicator
	if s.operations != nil && s.operations.db != nil {
		current, err = s.loadCustomAIRelayIndicatorsFromDB(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "ai_relay_load_failed", err.Error())
			return
		}
	} else if st := s.aiRelayCache(); st != nil {
		st.mu.RLock()
		current = append([]airelay.Indicator(nil), st.custom...)
		st.mu.RUnlock()
	}

	next := make([]airelay.Indicator, 0, len(current)+1)
	updated := false
	for _, existing := range current {
		if existing.Domain == rule.Domain {
			next = append(next, rule)
			updated = true
			continue
		}
		next = append(next, existing)
	}
	if !updated {
		next = append(next, rule)
	}

	merged, err := s.persistCustomAIRelayIndicators(r.Context(), next)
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

	var current []airelay.Indicator
	if s.operations != nil && s.operations.db != nil {
		current, err = s.loadCustomAIRelayIndicatorsFromDB(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "ai_relay_load_failed", err.Error())
			return
		}
	} else if st := s.aiRelayCache(); st != nil {
		st.mu.RLock()
		current = append([]airelay.Indicator(nil), st.custom...)
		st.mu.RUnlock()
	}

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
		writeError(w, http.StatusNotFound, "not_found", "自定义域名不存在")
		return
	}

	merged, err := s.persistCustomAIRelayIndicators(r.Context(), next)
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
