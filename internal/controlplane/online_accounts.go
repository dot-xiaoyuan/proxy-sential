package controlplane

import (
	"context"
	"net/http"
	"strings"
	"time"

	"proxy-sentinel/internal/store"
)

func (s *Server) handleOnlineAccounts(w http.ResponseWriter, r *http.Request) {
	reader, ok := s.reader.(store.OnlineAccountReader)
	if !ok {
		writeJSON(w, http.StatusOK, store.OnlineAccountListResponse{
			AsOf:              time.Now().UTC().Format(time.RFC3339Nano),
			IdentityConnected: false,
			Facets:            store.OnlineAccountFacets{Brands: []string{}, DeviceTypes: []string{}},
			Items:             []store.OnlineAccountItem{},
			Page:              store.OnlineAccountPage{Page: 1, Limit: 20},
		})
		return
	}
	values := r.URL.Query()
	riskScope := strings.ToLower(strings.TrimSpace(values.Get("risk_scope")))
	switch riskScope {
	case "", "all", "confirmed", "suspected", "multi_device", "normal", "exempt":
	default:
		writeError(w, http.StatusBadRequest, "bad_online_account_query", "invalid risk_scope")
		return
	}
	page, err := boundedInt(values.Get("page"), 1, 1, 100000)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_online_account_query", "invalid page")
		return
	}
	limit, err := boundedInt(values.Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_online_account_query", "invalid limit")
		return
	}
	refresh := false
	if rawRefresh := strings.TrimSpace(values.Get("refresh")); rawRefresh != "" {
		if rawRefresh != "true" && rawRefresh != "false" {
			writeError(w, http.StatusBadRequest, "bad_online_account_query", "invalid refresh")
			return
		}
		refresh = rawRefresh == "true"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	resp, err := reader.ListOnlineAccounts(ctx, store.OnlineAccountQuery{
		RiskScope:  riskScope,
		Q:          strings.TrimSpace(values.Get("q")),
		DeviceType: strings.ToLower(strings.TrimSpace(values.Get("device_type"))),
		Brand:      strings.ToLower(strings.TrimSpace(values.Get("brand"))),
		Page:       page,
		Limit:      limit,
		Refresh:    refresh,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "online_accounts_unavailable", "认证在线账号列表暂不可用，请稍后重试")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOnlineIPs(w http.ResponseWriter, r *http.Request) {
	reader, ok := s.reader.(store.OnlineIPReader)
	if !ok {
		writeJSON(w, http.StatusOK, store.OnlineIPListResponse{
			AsOf:              time.Now().UTC().Format(time.RFC3339Nano),
			IdentityConnected: false,
			Facets:            store.OnlineAccountFacets{Brands: []string{}, DeviceTypes: []string{}},
			Items:             []store.OnlineIPItem{},
			Page:              store.OnlineAccountPage{Page: 1, Limit: 20},
		})
		return
	}
	values := r.URL.Query()
	riskScope := strings.ToLower(strings.TrimSpace(values.Get("risk_scope")))
	switch riskScope {
	case "", "all", "confirmed", "suspected", "normal", "exempt":
	default:
		writeError(w, http.StatusBadRequest, "bad_online_ip_query", "invalid risk_scope")
		return
	}
	ipFamily := strings.ToLower(strings.TrimSpace(values.Get("ip_family")))
	switch ipFamily {
	case "", "all", "ipv4", "ipv6":
	default:
		writeError(w, http.StatusBadRequest, "bad_online_ip_query", "invalid ip_family")
		return
	}
	page, err := boundedInt(values.Get("page"), 1, 1, 100000)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_online_ip_query", "invalid page")
		return
	}
	limit, err := boundedInt(values.Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_online_ip_query", "invalid limit")
		return
	}
	refresh := false
	if rawRefresh := strings.TrimSpace(values.Get("refresh")); rawRefresh != "" {
		if rawRefresh != "true" && rawRefresh != "false" {
			writeError(w, http.StatusBadRequest, "bad_online_ip_query", "invalid refresh")
			return
		}
		refresh = rawRefresh == "true"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	resp, err := reader.ListOnlineIPs(ctx, store.OnlineIPQuery{
		RiskScope:  riskScope,
		IPFamily:   ipFamily,
		Q:          strings.TrimSpace(values.Get("q")),
		DeviceType: strings.ToLower(strings.TrimSpace(values.Get("device_type"))),
		Brand:      strings.ToLower(strings.TrimSpace(values.Get("brand"))),
		Page:       page,
		Limit:      limit,
		Refresh:    refresh,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "online_ips_unavailable", "认证在线 IP 列表暂不可用，请稍后重试")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
