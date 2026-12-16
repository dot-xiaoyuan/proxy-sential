package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/streamlog"
)

func TestStreamBodiesBatchReadUsesBoundedPhysicalLocator(t *testing.T) {
	events := []normalized.Event{
		{EventID: "a", Timestamp: "2026-10-25T08:30:00Z", Type: "device"},
		{EventID: "b", Timestamp: "2026-10-25T08:30:01Z", Type: "device"},
	}
	refs := make([]StreamBodyRef, len(events))
	rows := make([]map[string]string, len(events))
	for i, event := range events {
		body, _ := json.Marshal(event)
		sum := sha256.Sum256(body)
		refs[i] = StreamBodyRef{Class: "evidence", Month: "202610", Scope: "scope-a", Key: "fresh:" + event.EventID, SHA256: hex.EncodeToString(sum[:]), BodyLayout: "v2"}
		rows[i] = map[string]string{"scope_id": refs[i].Scope, "event_key": refs[i].Key, "content_sha256": refs[i].SHA256, "body": string(body)}
	}
	queries := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		queries = append(queries, string(query))
		for _, row := range rows {
			_ = json.NewEncoder(w).Encode(row)
		}
	}))
	defer server.Close()
	ch, err := NewClickHouseStore(ClickHouseOptions{DSN: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ch.GetStreamEventsByRefs(context.Background(), refs)
	if err != nil || len(got) != 2 || got[refs[0]].EventID != "a" || got[refs[1]].EventID != "b" {
		t.Fatalf("batched evidence mismatch: got=%+v err=%v", got, err)
	}
	if len(queries) != 2 ||
		!strings.Contains(queries[0], "FROM stream_event_body_evidence_v2 PREWHERE event_key IN ('fresh:a','fresh:b') WHERE archive_month=202610 AND scope_id='scope-a' LIMIT 202") ||
		!strings.Contains(queries[0], "optimize_move_to_prewhere=0") ||
		!strings.Contains(queries[1], "PREWHERE event_key IN ('fresh:a','fresh:b') WHERE archive_month=202610 AND scope_id='scope-a' AND (event_key,content_sha256) IN") ||
		!strings.Contains(queries[1], "optimize_move_to_prewhere=0") ||
		!strings.Contains(queries[1], "LIMIT 1 BY scope_id,event_key,content_sha256") {
		t.Fatalf("body read did not use narrow metadata and exact body queries: %+v", queries)
	}
	rows[1]["content_sha256"] = strings.Repeat("f", 64)
	if _, err := ch.GetStreamEventsByRefs(context.Background(), refs); !errors.Is(err, streamlog.ErrContentConflict) || !strings.Contains(err.Error(), "stage=body.metadata kind=hash_mismatch") || !strings.Contains(err.Error(), "event_key="+refs[1].Key) {
		t.Fatalf("same key with conflicting body lacked a locator: %v", err)
	}
}

func TestStreamBodiesBatchReadSeparatesScopesBeforeKeyLookup(t *testing.T) {
	refs := make([]StreamBodyRef, 0, 2)
	rows := map[string]map[string]string{}
	for _, scope := range []string{"scope-a", "scope-b"} {
		event := normalized.Event{EventID: scope, Timestamp: "2026-10-25T08:30:00Z", Type: "device"}
		body, _ := json.Marshal(event)
		sum := sha256.Sum256(body)
		ref := StreamBodyRef{Class: "evidence", Month: "202610", Scope: scope, Key: "shared-key", SHA256: hex.EncodeToString(sum[:])}
		refs = append(refs, ref)
		rows[scope] = map[string]string{"scope_id": scope, "event_key": ref.Key, "content_sha256": ref.SHA256, "body": string(body)}
	}
	queries := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		query := string(body)
		for scope, row := range rows {
			if strings.Contains(query, "scope_id='"+scope+"'") {
				queries[scope]++
				_ = json.NewEncoder(w).Encode(row)
				return
			}
		}
		t.Errorf("body lookup did not isolate scope: %s", query)
	}))
	defer server.Close()
	ch, err := NewClickHouseStore(ClickHouseOptions{DSN: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ch.GetStreamEventsByRefs(context.Background(), refs)
	if err != nil || len(got) != 2 || got[refs[0]].EventID != "scope-a" || got[refs[1]].EventID != "scope-b" || queries["scope-a"] != 2 || queries["scope-b"] != 2 {
		t.Fatalf("scoped body read: rows=%+v calls=%+v err=%v", got, queries, err)
	}
}

func TestStreamCoverageBodyCacheKeepsMetadataAndCaseVerification(t *testing.T) {
	event := normalized.Event{EventID: "coverage", Source: "handshake-sidecar", SourceEventType: "capture_coverage", Timestamp: "2026-10-25T08:30:00Z", Subject: map[string]any{"campus_id": "campus-a"}}
	body, _ := json.Marshal(event)
	sum := sha256.Sum256(body)
	ref := StreamBodyRef{Class: "evidence", Month: "202610", Scope: "scope-a", Key: "fresh:coverage", SHA256: hex.EncodeToString(sum[:]), BodyLayout: "v2"}
	var metadataReads, bodyReads int
	var metadataQuery string
	var conflict, corrupt bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		if strings.Contains(string(query), "SELECT scope_id,event_key,content_sha256,body FROM") {
			bodyReads++
			content := string(body)
			if corrupt {
				content += " "
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"scope_id": ref.Scope, "event_key": ref.Key, "content_sha256": ref.SHA256, "body": content})
			return
		}
		metadataReads++
		metadataQuery = string(query)
		hash := ref.SHA256
		if conflict {
			hash = strings.Repeat("f", 64)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"scope_id": ref.Scope, "event_key": ref.Key, "content_sha256": hash})
	}))
	defer server.Close()
	ch, err := NewClickHouseStore(ClickHouseOptions{DSN: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		got, err := ch.GetStreamEventsByRefs(context.Background(), []StreamBodyRef{ref})
		if err != nil || got[ref].EventID != event.EventID {
			t.Fatalf("coverage read %d: %+v %v", i, got, err)
		}
	}
	if metadataReads != 2 || bodyReads != 1 {
		t.Fatalf("cache skipped archive metadata or repeated the wide body read: metadata=%d body=%d", metadataReads, bodyReads)
	}
	conflict = true
	if _, err := ch.GetStreamEventsByRefs(context.Background(), []StreamBodyRef{ref}); !errors.Is(err, streamlog.ErrContentConflict) {
		t.Fatalf("late conflicting archive row passed cache: %v", err)
	}
	conflict, corrupt = false, true
	if _, err := ch.getStreamBodiesByRefs(context.Background(), []StreamBodyRef{ref}, false); !errors.Is(err, streamlog.ErrContentConflict) {
		t.Fatalf("case path accepted changed authoritative bytes: %v", err)
	}
	if metadataReads != 4 || bodyReads != 2 || !strings.Contains(metadataQuery, "PREWHERE archive_month=202610 AND scope_id='scope-a' AND event_key IN") {
		t.Fatalf("case path reused live cache: metadata=%d body=%d", metadataReads, bodyReads)
	}
}

// TestStreamBodiesBatchReadRejectsClickHouseStreamingException 验证 ClickHouse 在 HTTP 200 流式输出后
// 追加 {"exception":"..."} 或带异常响应头时，必须返回普通查询错误而非误报 ErrContentConflict (unrequested_row)。
func TestStreamBodiesBatchReadRejectsClickHouseStreamingException(t *testing.T) {
	event := normalized.Event{EventID: "a", Timestamp: "2026-10-25T08:30:00Z", Type: "device"}
	body, _ := json.Marshal(event)
	sum := sha256.Sum256(body)
	ref := StreamBodyRef{Class: "evidence", Month: "202610", Scope: "scope-a", Key: "fresh:a", SHA256: hex.EncodeToString(sum[:]), BodyLayout: "v2"}

	for _, tc := range []struct {
		name           string
		headerCode     string
		appendExcLine  bool
		wantErrContain string
	}{
		{
			name:           "流式末尾JSON异常行",
			appendExcLine:  true,
			wantErrContain: "Code: 159",
		},
		{
			name:           "HTTP异常响应头",
			headerCode:     "159",
			wantErrContain: "code=159",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query, _ := io.ReadAll(r.Body)
				if !strings.Contains(string(query), "SELECT scope_id,event_key,content_sha256,body FROM") {
					_ = json.NewEncoder(w).Encode(map[string]string{"scope_id": ref.Scope, "event_key": ref.Key, "content_sha256": ref.SHA256})
					return
				}
				if tc.headerCode != "" {
					w.Header().Set("X-ClickHouse-Exception-Code", tc.headerCode)
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"scope_id": ref.Scope, "event_key": ref.Key, "content_sha256": ref.SHA256, "body": string(body)})
				if tc.appendExcLine {
					_, _ = w.Write([]byte(`{"exception": "Code: 159. DB::Exception: Timeout exceeded: elapsed 10050 ms, maximum: 10000 ms. (TIMEOUT_EXCEEDED)"}` + "\n"))
				}
			}))
			defer server.Close()
			ch, err := NewClickHouseStore(ClickHouseOptions{DSN: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			_, err = ch.GetStreamEventsByRefs(context.Background(), []StreamBodyRef{ref})
			if err == nil {
				t.Fatal("expected streaming timeout error, got nil")
			}
			if errors.Is(err, streamlog.ErrContentConflict) {
				t.Fatalf("ClickHouse 超时异常被误判为内容冲突: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErrContain) {
				t.Fatalf("unexpected error = %v, want substring %q", err, tc.wantErrContain)
			}
		})
	}
}
