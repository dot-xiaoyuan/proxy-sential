package controlplane

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"proxy-sentinel/internal/store"
)

func (s *Server) handleSharedBehavior(w http.ResponseWriter, r *http.Request, path string) {
	reader, ok := s.reader.(store.SharedBehaviorReader)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "shared_behavior_unavailable", "共享行为观察存储不可用")
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	canReadAccount := sessionHasPermission(sessionFromContext(ctx), "identity:read")
	parts := strings.Split(strings.Trim(strings.TrimPrefix(path, "/shared-access/observations"), "/"), "/")
	if len(parts) == 1 && parts[0] != "" {
		item, found, err := reader.GetSharedBehavior(ctx, parts[0])
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "shared_behavior_unavailable", "共享行为观察读取失败")
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, "shared_behavior_not_found", "共享行为观察不存在")
			return
		}
		if !canReadAccount {
			item.AccountID = ""
			item.OutletEvidence = nil
			item.SessionGeneration = ""
			item.Exemption = nil
		}
		writeJSON(w, http.StatusOK, item)
		return
	}
	if parts[0] != "" {
		writeError(w, http.StatusNotFound, "shared_behavior_not_found", "共享行为观察不存在")
		return
	}
	query := store.SharedBehaviorQuery{
		Keyword: r.URL.Query().Get("keyword"), IP: r.URL.Query().Get("ip"), Status: r.URL.Query().Get("status"),
		CoverageState: r.URL.Query().Get("coverage_state"), View: r.URL.Query().Get("view"), HistoryBasis: r.URL.Query().Get("history_basis"),
		Sort: r.URL.Query().Get("sort"), Limit: 20,
	}
	if query.View == "period" {
		query.From, _ = time.Parse(time.RFC3339Nano, r.URL.Query().Get("from"))
		query.To, _ = time.Parse(time.RFC3339Nano, r.URL.Query().Get("to"))
		query.Outcome = r.URL.Query().Get("outcome")
	}
	query.SearchAccount = (query.View == "traffic" || query.View == "period") && canReadAccount
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_pagination", "limit 必须为整数")
			return
		}
		query.Limit = parsed
	}
	if value := strings.TrimSpace(r.URL.Query().Get("page")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			writeError(w, http.StatusBadRequest, "bad_pagination", "page 必须为正整数")
			return
		}
		query.Page = parsed
	}
	if value := r.URL.Query().Get("cursor"); value != "" {
		query.Cursor = value
	}
	if value := r.URL.Query().Get("confidence_min"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_confidence", "confidence_min 必须为整数")
			return
		}
		query.ConfidenceMin = &parsed
	}
	if value := r.URL.Query().Get("confidence_max"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_confidence", "confidence_max 必须为整数")
			return
		}
		query.ConfidenceMax = &parsed
	}
	if value := strings.TrimSpace(r.URL.Query().Get("router_only")); value != "" {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_router_only", "router_only 必须为布尔值")
			return
		}
		query.RouterOnly = parsed
	}
	started := time.Now()
	page, err := reader.ListSharedBehavior(ctx, query)
	if err != nil {
		log.Printf("shared_behavior_list_failed view=%s sort=%s status=%s duration_ms=%d err=%v", query.View, query.Sort, query.Status, time.Since(started).Milliseconds(), err)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "shared_behavior_timeout", "共享行为观察查询超时，请缩小范围或稍后重试")
			return
		}
		if strings.HasPrefix(err.Error(), "invalid ") {
			writeError(w, http.StatusBadRequest, "shared_behavior_query_invalid", err.Error())
			return
		}
		writeError(w, http.StatusServiceUnavailable, "shared_behavior_unavailable", "共享行为观察读取失败")
		return
	}
	if !canReadAccount {
		for i := range page.Items {
			page.Items[i].AccountID = ""
			page.Items[i].OutletEvidence = nil
			page.Items[i].SessionGeneration = ""
			page.Items[i].Exemption = nil
		}
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleSharedDeviceProfiles(w http.ResponseWriter, r *http.Request, path string) {
	if id := strings.Trim(strings.TrimPrefix(path, "/shared-access/devices"), "/"); id != "" {
		reader, ok := s.reader.(store.SharedDeviceProfileDetailReader)
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "shared_device_profiles_unavailable", "设备档案存储不可用")
			return
		}
		ctx, cancel := contextWithRequestTimeout(r.Context())
		defer cancel()
		detail, found, err := reader.GetSharedDeviceProfile(ctx, id)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "shared_device_profiles_unavailable", "设备档案读取失败")
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, "shared_device_profile_not_found", "设备档案不存在")
			return
		}
		writeJSON(w, http.StatusOK, detail)
		return
	}
	reader, ok := s.reader.(store.SharedDeviceProfileReader)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "shared_device_profiles_unavailable", "设备档案存储不可用")
		return
	}
	q := store.SharedDeviceProfileQuery{
		Keyword: r.URL.Query().Get("keyword"), Role: r.URL.Query().Get("role"),
		IdentityState: r.URL.Query().Get("identity_state"), Limit: 20,
	}
	switch status := r.URL.Query().Get("router_status"); status {
	case "", "candidate", "likely", "confirmed":
		q.RouterStatus = status
	default:
		writeError(w, http.StatusBadRequest, "bad_filter", "router_status 仅支持 candidate、likely、confirmed")
		return
	}
	for _, param := range []struct {
		name   string
		target **bool
	}{{"current_shared", &q.CurrentShared}, {"account_conflict", &q.AccountConflict}, {"has_account", &q.HasAccount}} {
		if value := r.URL.Query().Get(param.name); value != "" {
			parsed, err := strconv.ParseBool(value)
			if err != nil {
				writeError(w, http.StatusBadRequest, "bad_filter", param.name+" 必须为布尔值")
				return
			}
			*param.target = &parsed
		}
	}
	for _, param := range []string{"limit", "cursor"} {
		if value := r.URL.Query().Get(param); value != "" {
			n, err := strconv.Atoi(value)
			if err != nil {
				writeError(w, http.StatusBadRequest, "bad_pagination", "分页参数必须为整数")
				return
			}
			if param == "limit" {
				q.Limit = n
			} else {
				q.Cursor = n
			}
		}
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	page, err := reader.ListSharedDeviceProfiles(ctx, q)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "shared_device_profiles_unavailable", "设备档案读取失败")
		return
	}
	writeJSON(w, http.StatusOK, page)
}
