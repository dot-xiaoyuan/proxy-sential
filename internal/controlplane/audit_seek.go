package controlplane

import (
	"context"
	"net/http"
	"strings"
	"time"

	"proxy-sentinel/internal/store"
)

type auditSeekReader interface {
	ListAuditLogsSeek(context.Context, int, string, string) (store.AuditSeekPage, error)
}

type auditDetailReader interface {
	GetAuditLog(context.Context, string) (store.AuditLog, bool, error)
}

// auditUserDisplayMap 将内部 user_id（如 user-grC_3nYM1SU）映射为可读账号名（如「系统管理员 (admin)」），
// 避免审计日志列表直接裸露随机内部标识。
func (s *Server) auditUserDisplayMap(ctx context.Context) map[string]string {
	labels := map[string]string{}
	formatUser := func(username, displayName string) string {
		u := strings.TrimSpace(username)
		d := strings.TrimSpace(displayName)
		if d != "" && u != "" && !strings.EqualFold(d, u) {
			return d + " (" + u + ")"
		}
		if d != "" {
			return d
		}
		return u
	}

	if s.auth != nil && s.auth.db != nil {
		qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		rows, err := s.auth.db.QueryContext(qCtx, `SELECT user_id, username, display_name FROM local_users`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id, username, displayName string
				if rows.Scan(&id, &username, &displayName) == nil && id != "" {
					if label := formatUser(username, displayName); label != "" {
						labels[id] = label
					}
				}
			}
		}
	} else if s.auth != nil {
		s.auth.mu.Lock()
		for _, u := range s.auth.users {
			if u.ID != "" {
				if label := formatUser(u.Username, u.Name); label != "" {
					labels[u.ID] = label
				}
			}
		}
		s.auth.mu.Unlock()
	}
	return labels
}

func resolveAuditLogUserLabels(item AuditLog, userLabels map[string]string) AuditLog {
	if len(userLabels) == 0 {
		return item
	}
	if label, ok := userLabels[item.Actor]; ok {
		item.Actor = label
	}
	if label, ok := userLabels[item.Target]; ok {
		item.Target = label
	}
	return item
}

func (s *Server) handleAuditLogsSeek(w http.ResponseWriter, r *http.Request, reader auditSeekReader) {
	limit, err := boundedInt(r.URL.Query().Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	page, err := reader.ListAuditLogsSeek(ctx, limit, r.URL.Query().Get("cursor"), strings.TrimSpace(r.URL.Query().Get("q")))
	if err != nil {
		code := http.StatusServiceUnavailable
		label := "read_audit_logs_failed"
		if strings.Contains(err.Error(), "invalid audit cursor") {
			code, label = http.StatusBadRequest, "bad_cursor"
		}
		writeError(w, code, label, err.Error())
		return
	}
	userLabels := s.auditUserDisplayMap(ctx)
	items := make([]AuditLog, 0, len(page.Logs))
	for _, item := range page.Logs {
		items = append(items, resolveAuditLogUserLabels(AuditLog{
			AuditID:   item.AuditID,
			Actor:     item.Actor,
			Action:    item.Action,
			Target:    item.Target,
			Outcome:   item.Outcome,
			CreatedAt: item.CreatedAt,
		}, userLabels))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs":        items,
		"next_cursor": page.NextCursor,
		"has_more":    page.HasMore,
		"snapshot":    page.Snapshot,
	})
}

func (s *Server) handleAuditLogDirect(w http.ResponseWriter, r *http.Request, rawAuditID string, reader auditDetailReader) {
	auditID, err := store.DecodePathIP(rawAuditID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_audit_id", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	item, ok, err := reader.GetAuditLog(ctx, auditID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "read_audit_logs_failed", err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "audit log not found")
		return
	}
	userLabels := s.auditUserDisplayMap(ctx)
	writeJSON(w, http.StatusOK, resolveAuditLogUserLabels(AuditLog{
		AuditID:   item.AuditID,
		Actor:     item.Actor,
		Action:    item.Action,
		Target:    item.Target,
		Outcome:   item.Outcome,
		CreatedAt: item.CreatedAt,
	}, userLabels))
}
