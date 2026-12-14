package controlplane

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"proxy-sentinel/internal/store"
)

type onlineAccountsReaderStub struct {
	store.Reader
	lastQuery store.OnlineAccountQuery
	response  store.OnlineAccountListResponse
}

func (s *onlineAccountsReaderStub) ListOnlineAccounts(_ context.Context, q store.OnlineAccountQuery) (store.OnlineAccountListResponse, error) {
	s.lastQuery = q
	return s.response, nil
}

func TestHandleOnlineAccountsFiltersAndValidation(t *testing.T) {
	stub := &onlineAccountsReaderStub{
		response: store.OnlineAccountListResponse{
			AsOf:              "2026-12-14T07:00:00Z",
			IdentityConnected: true,
			Counts:            store.OnlineAccountCounts{TotalAccounts: 2, TotalDevices: 3, Confirmed: 1},
			Facets:            store.OnlineAccountFacets{Brands: []string{"Apple"}, DeviceTypes: []string{"mobile"}},
			Items:             []store.OnlineAccountItem{{AccountID: "stu-1", DeviceCount: 2, SessionCount: 3, RiskStatus: "confirmed", IPs: []string{"10.1.1.1"}, Devices: []store.OnlineAccountDevice{}}},
			Page:              store.OnlineAccountPage{Page: 1, Limit: 20, Total: 1, HasMore: false},
		},
	}
	srv := &Server{reader: stub}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/online-accounts?risk_scope=confirmed&q=stu-1&device_type=mobile&brand=Apple&page=1&limit=20", nil)
	srv.handleOnlineAccounts(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if stub.lastQuery.RiskScope != "confirmed" || stub.lastQuery.Q != "stu-1" || stub.lastQuery.DeviceType != "mobile" || stub.lastQuery.Brand != "apple" {
		t.Fatalf("unexpected forwarded query: %+v", stub.lastQuery)
	}
	var got store.OnlineAccountListResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Counts.TotalAccounts != 2 || len(got.Items) != 1 {
		t.Fatalf("unexpected response body: err=%v got=%+v", err, got)
	}

	// 非法参数返回 400
	bad := httptest.NewRecorder()
	srv.handleOnlineAccounts(bad, httptest.NewRequest(http.MethodGet, "/api/v1/online-accounts?risk_scope=bogus", nil))
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid risk_scope, got %d", bad.Code)
	}
	if perm := requiredPermission(http.MethodGet, "/online-accounts"); perm != "identity:read" {
		t.Fatalf("permission for /online-accounts = %q, want identity:read", perm)
	}
}
