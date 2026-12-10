package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"proxy-sentinel/internal/store"
)

type stubSharedBehaviorReader struct {
	store.Reader
	listPage store.SharedBehaviorPage
	listErr  error
	gotQuery *store.SharedBehaviorQuery
}

func (s stubSharedBehaviorReader) ListSharedBehavior(_ context.Context, query store.SharedBehaviorQuery) (store.SharedBehaviorPage, error) {
	if s.gotQuery != nil {
		*s.gotQuery = query
	}
	return s.listPage, s.listErr
}

func (s stubSharedBehaviorReader) GetSharedBehavior(context.Context, string) (store.SharedBehaviorDetail, bool, error) {
	return store.SharedBehaviorDetail{}, false, nil
}

func TestHandleSharedBehaviorMapsTimeoutAndErrors(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{
			name:       "查询超时返回504而非400",
			err:        context.DeadlineExceeded,
			wantStatus: http.StatusGatewayTimeout,
			wantCode:   "shared_behavior_timeout",
		},
		{
			name:       "非法参数返回400",
			err:        errors.New("invalid shared behavior view"),
			wantStatus: http.StatusBadRequest,
			wantCode:   "shared_behavior_query_invalid",
		},
		{
			name:       "其他存储异常返回503",
			err:        errors.New("connection refused"),
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "shared_behavior_unavailable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := &Server{reader: stubSharedBehaviorReader{listErr: tc.err}}
			req := httptest.NewRequest(http.MethodGet, "/api/v1/shared-access/observations?view=current", nil)
			rec := httptest.NewRecorder()
			srv.handleSharedBehavior(rec, req, "/shared-access/observations")

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if payload["code"] != tc.wantCode {
				t.Fatalf("code = %v, want %s", payload["code"], tc.wantCode)
			}
		})
	}
}

func TestSharedBehaviorPaginationAndSortQueryParsing(t *testing.T) {
	total := 10000
	capped := true
	var captured store.SharedBehaviorQuery
	srv := &Server{reader: stubSharedBehaviorReader{
		gotQuery: &captured,
		listPage: store.SharedBehaviorPage{
			Page: store.SharedBehaviorCursorPage{
				Limit:       20,
				Page:        2,
				Total:       &total,
				TotalCapped: &capped,
				HasMore:     true,
			},
		},
	}}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/shared-access/observations?view=traffic&page=2&limit=20&sort=confidence_asc", nil)
	rec := httptest.NewRecorder()
	srv.handleSharedBehavior(rec, req, "/shared-access/observations")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if captured.Page != 2 || captured.Limit != 20 || captured.Sort != "confidence_asc" || captured.View != "traffic" {
		t.Fatalf("unexpected captured query: %+v", captured)
	}
	var payload struct {
		Page struct {
			Limit       int     `json:"limit"`
			Page        int     `json:"page"`
			Total       int     `json:"total"`
			TotalCapped bool    `json:"total_capped"`
			HasMore     bool    `json:"has_more"`
			NextCursor  *string `json:"next_cursor"`
		} `json:"page"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Page.Page != 2 || payload.Page.Total != 10000 || !payload.Page.TotalCapped || !payload.Page.HasMore || payload.Page.NextCursor != nil {
		t.Fatalf("unexpected page payload: %+v", payload.Page)
	}

	for _, badURL := range []string{
		"/api/v1/shared-access/observations?page=0",
		"/api/v1/shared-access/observations?page=-1",
		"/api/v1/shared-access/observations?page=abc",
	} {
		badReq := httptest.NewRequest(http.MethodGet, badURL, nil)
		badRec := httptest.NewRecorder()
		srv.handleSharedBehavior(badRec, badReq, "/shared-access/observations")
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("url=%s status = %d, want 400 (body=%s)", badURL, badRec.Code, badRec.Body.String())
		}
	}
}
