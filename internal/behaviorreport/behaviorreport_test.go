package behaviorreport

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func testChannel(endpoint string) Channel {
	return Channel{
		ChannelID: "ncu-behavior", Name: "网络安全行为上报", EndpointURL: endpoint,
		AuthType: AuthOAuth2Client, TokenEndpoint: "", TokenMethod: http.MethodGet,
		SourceSystemIP: "10.0.0.1", SourceSystemName: "校园 DPI 系统",
		BatchSize: 100, TimeoutSeconds: 5,
		FieldMapping: map[string]string{
			"behavior_type":      "event_type",
			"account":            "account",
			"source_ip":          "ip",
			"occurred_at":        "occurred_at",
			"source_system_name": "=校园 DPI 系统",
			"target":             "target",
			"detail_protocol":    "detail.protocol",
		},
		SuccessStatusCodes: []int{200},
	}
}

func TestValidateChannelRejectsBadConfiguration(t *testing.T) {
	valid := testChannel("https://example.invalid/report")
	valid.TokenEndpoint = "https://example.invalid/token"
	if err := ValidateChannel(&valid); err != nil {
		t.Fatalf("valid channel rejected: %v", err)
	}
	invalid := []Channel{
		{ChannelID: "c", Name: "n", EndpointURL: "ftp://x", AuthType: AuthNone},
		{ChannelID: "c", Name: "n", EndpointURL: "https://x", AuthType: "kerberos"},
		{ChannelID: "c", Name: "n", EndpointURL: "https://x", AuthType: AuthOAuth2Client},
		{ChannelID: "c", Name: "n", EndpointURL: "https://x", AuthType: AuthNone, SuccessStatusCodes: []int{9999}},
	}
	for _, item := range invalid {
		candidate := item
		if err := ValidateChannel(&candidate); err == nil {
			t.Fatalf("invalid channel accepted: %+v", item)
		}
	}
}

func TestChannelRedactedHidesSecret(t *testing.T) {
	channel := testChannel("https://example.invalid/report")
	channel.Secret = "s3cret"
	channel.EncryptedSecret = "sealed"
	redacted := channel.Redacted()
	if redacted.Secret != "" || redacted.EncryptedSecret != "" || !redacted.HasSecret {
		t.Fatalf("secret leaked: %+v", redacted)
	}
}

func TestPayloadMapsFieldsAndUsesLegacyBehaviourVocabulary(t *testing.T) {
	channel := testChannel("https://example.invalid/report")
	channel.SuccessStatusCodes = []int{200}
	payload, err := channel.Payload([]Event{{
		ReportID: "r1", EventType: EventPoisonBehavior, IP: "10.155.9.9", AccountID: "u1",
		Target: "10.155.32.11", TargetType: "ip", OccurredAt: time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC),
		Detail: map[string]string{"protocol": "tcp"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if payload["behavior_type"] != "malware" {
		t.Fatalf("poison behaviour must map to the platform malware type: %+v", payload)
	}
	if payload["account"] != "u1" || payload["source_ip"] != "10.155.9.9" || payload["target"] != "10.155.32.11" {
		t.Fatalf("mapping not applied: %+v", payload)
	}
	if payload["source_system_name"] != "校园 DPI 系统" || payload["detail_protocol"] != "tcp" {
		t.Fatalf("constant and detail mappings not applied: %+v", payload)
	}
	if payload["source_system_ip"] != "10.0.0.1" {
		t.Fatalf("source system ip must fall back to the channel: %+v", payload)
	}
}

func TestPayloadBatchesMultipleEvents(t *testing.T) {
	channel := testChannel("https://example.invalid/report")
	payload, err := channel.Payload([]Event{
		{EventType: EventProxyBehavior, IP: "10.0.0.2", OccurredAt: time.Now()},
		{EventType: EventAIRelayAudit, IP: "10.0.0.3", OccurredAt: time.Now()},
	})
	if err != nil {
		t.Fatal(err)
	}
	items, ok := payload["items"].([]map[string]any)
	if !ok || len(items) != 2 {
		t.Fatalf("batch payload must carry items: %+v", payload)
	}
}

func TestSendFetchesTokenAndTreatsOnlyConfiguredCodesAsSuccess(t *testing.T) {
	var tokenCalls, reportCalls int
	var seenAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			tokenCalls++
			if r.Header.Get("X-Proxy-Sentinel-Credential") == "" {
				t.Error("token request must carry the configured credential")
			}
			_, _ = w.Write([]byte(`{"data":{"access_token":"tok-9"}}`))
		case "/report":
			reportCalls++
			seenAuth = r.Header.Get("Authorization")
			raw, _ := io.ReadAll(r.Body)
			var decoded map[string]any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Errorf("payload is not JSON: %v", err)
			}
			if decoded["behavior_type"] != "proxy" {
				t.Errorf("unexpected payload: %+v", decoded)
			}
			_, _ = w.Write([]byte(`{"id":"remote-1"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	channel := testChannel(server.URL + "/report")
	channel.TokenEndpoint = server.URL + "/token"
	sender, err := NewSender(channel, "credential")
	if err != nil {
		t.Fatal(err)
	}
	result, err := sender.Send(context.Background(), []Event{{ReportID: "r1", EventType: EventProxyBehavior, IP: "10.0.0.2", OccurredAt: time.Now()}})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if tokenCalls != 1 || reportCalls != 1 || seenAuth != "Bearer tok-9" {
		t.Fatalf("unexpected calls: token=%d report=%d auth=%q", tokenCalls, reportCalls, seenAuth)
	}
	if result.RemoteID != "remote-1" {
		t.Fatalf("remote id not captured: %+v", result)
	}
}

func TestSendClassifiesRejections(t *testing.T) {
	rejecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
	}))
	defer rejecting.Close()
	channel := testChannel(rejecting.URL)
	channel.AuthType = AuthNone
	sender, err := NewSender(channel, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sender.Send(context.Background(), []Event{{EventType: EventProxyBehavior, IP: "10.0.0.2", OccurredAt: time.Now()}}); !IsPermanent(err) {
		t.Fatalf("4xx must be permanent, got %v", err)
	}

	transient := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer transient.Close()
	channel = testChannel(transient.URL)
	channel.AuthType = AuthNone
	sender, _ = NewSender(channel, "")
	if _, err = sender.Send(context.Background(), []Event{{EventType: EventProxyBehavior, IP: "10.0.0.2", OccurredAt: time.Now()}}); err == nil || IsPermanent(err) {
		t.Fatalf("5xx must stay retryable, got %v", err)
	}
}

func TestBackoffAndIdempotencyAreStable(t *testing.T) {
	if Backoff(1) != time.Second || Backoff(2) != 2*time.Second || Backoff(60) != time.Hour {
		t.Fatalf("unexpected backoff: %v %v %v", Backoff(1), Backoff(2), Backoff(60))
	}
	first := IdempotencyKey(EventPoisonBehavior, "10.0.0.1", "10.0.0.2", "w1")
	if first != IdempotencyKey(EventPoisonBehavior, "10.0.0.1", "10.0.0.2", "w1") {
		t.Fatal("idempotency key must be stable")
	}
	if first == IdempotencyKey(EventPoisonBehavior, "10.0.0.1", "10.0.0.2", "w2") {
		t.Fatal("idempotency key must change with the window")
	}
	if first == IdempotencyKey(EventPoisonBehavior, "10.0.0.2", "10.0.0.1", "w1") {
		t.Fatal("idempotency key must preserve field position semantics")
	}
	if IdempotencyKey(EventPoisonBehavior, "a|b", "c", "w1") == IdempotencyKey(EventPoisonBehavior, "a", "b|c", "w1") {
		t.Fatal("idempotency key must not collide on delimiter characters")
	}
}

func TestSendSupportsSRunV1AndV2TopLevelAccessTokenAndBatchParsing(t *testing.T) {
	var seenMethod string
	var seenForm string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/get-access-token":
			seenMethod = r.Method
			_, _ = w.Write([]byte(`{"code":0,"message":"ok","version":"v1.6.0","data":{"access_token":"v1-tok"}}`))
		case "/api/v2/auth/get-access-token":
			raw, _ := io.ReadAll(r.Body)
			seenForm = string(raw)
			_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{"access_token":"v2-tok","lifetime":60}}`))
		case "/api/ncu/security-behavior/report":
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatalf("unmarshal request: %v", err)
			}
			if body["access_token"] != "v1-tok" && body["access_token"] != "v2-tok" {
				t.Fatalf("top-level access_token missing: %+v", body)
			}
			if items, ok := body["items"].([]any); ok {
				for _, entry := range items {
					obj, _ := entry.(map[string]any)
					if _, hasTok := obj["access_token"]; hasTok {
						t.Fatalf("items entry must NOT carry access_token: %+v", obj)
					}
				}
				storedFalse := false
				_ = storedFalse
				_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"accepted":1,"items":[{"id":12,"duplicate":false},{"id":"","duplicate":false,"stored":false,"reason":"未查询到在线账号"}]}}`))
				return
			}
			if body["behavior_type"] != "circumvention" || body["source_event_id"] != "ev-single" || body["destination_port"] != float64(443) {
				t.Fatalf("unexpected single payload: %+v", body)
			}
			_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"accepted":1,"items":[{"id":"88","duplicate":true}]}}`))
		case "/reject":
			_, _ = w.Write([]byte(`{"code":1,"message":"source_system_name 缺失"}`))
		}
	}))
	defer server.Close()

	// 1. srun4-api v1：GET 无密钥白名单 + 批量上报 + items[].id/stored=false 解析
	chV1 := Channel{
		ChannelID: "srun-v1", Name: "v1", EndpointURL: server.URL + "/api/ncu/security-behavior/report",
		AuthType: AuthOAuth2Client, TokenEndpoint: server.URL + "/api/v1/auth/get-access-token", TokenMethod: http.MethodGet,
		SourceSystemIP: "192.168.0.30", SourceSystemName: "Proxy Sentinel 防代理监测系统", BatchSize: 100, TimeoutSeconds: 5,
	}
	senderV1, err := NewSender(chV1, "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := senderV1.Send(context.Background(), []Event{
		{ReportID: "ev-1", EventType: EventProxyBehavior, IP: "192.168.0.10", AccountID: "u1", OccurredAt: time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)},
		{ReportID: "ev-2", EventType: EventPoisonBehavior, IP: "192.168.0.11", OccurredAt: time.Date(2026, 12, 11, 2, 1, 0, 0, time.UTC)},
	})
	if err != nil {
		t.Fatalf("v1 batch send: %v", err)
	}
	if seenMethod != http.MethodGet || res.Accepted != 1 || res.RemoteID != "12" || len(res.Items) != 2 {
		t.Fatalf("unexpected v1 result: method=%s res=%+v", seenMethod, res)
	}
	if res.Items[1].Stored == nil || *res.Items[1].Stored || res.Items[1].Reason != "未查询到在线账号" {
		t.Fatalf("expected stored=false and reason preserved, got %+v", res.Items[1])
	}

	// 2. srun4-api v2：POST appId/appSecret + 单条上报 + CST 时区格式化
	chV2 := chV1
	chV2.TokenEndpoint = server.URL + "/api/v2/auth/get-access-token"
	chV2.TokenMethod = http.MethodPost
	senderV2, err := NewSender(chV2, "myApp:mySecret")
	if err != nil {
		t.Fatal(err)
	}
	res2, err := senderV2.Send(context.Background(), []Event{{
		ReportID: "ev-single", EventType: EventAbnormalBehavior, IP: "192.168.0.70",
		OccurredAt: time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC),
		Detail:     map[string]string{"behavior_type": "circumvention", "domain": "api.telegram.org", "destination_port": "443", "threat_level": "medium"},
	}})
	if err != nil {
		t.Fatalf("v2 single send: %v", err)
	}
	if seenForm != "appId=myApp&appSecret=mySecret" || res2.RemoteID != "88" || !res2.Items[0].Duplicate {
		t.Fatalf("unexpected v2 result: form=%q res=%+v", seenForm, res2)
	}

	// 3. 业务码非 0 必须按失败处理，超过 100 条拒绝发送
	chReject := chV1
	chReject.AuthType = AuthNone
	chReject.EndpointURL = server.URL + "/reject"
	senderReject, _ := NewSender(chReject, "")
	if _, err = senderReject.Send(context.Background(), []Event{{ReportID: "r-bad", EventType: EventProxyBehavior, IP: "10.0.0.1", OccurredAt: time.Now()}}); !IsPermanent(err) {
		t.Fatalf("business code != 0 must fail permanently, got %v", err)
	}
	overBatch := make([]Event, DefaultBatchSize+1)
	if _, err = senderReject.Send(context.Background(), overBatch); !IsPermanent(err) {
		t.Fatalf("batch > 100 must be rejected locally, got %v", err)
	}
}
