// Package behaviorreport delivers normalized security-behaviour events to an
// external platform. It mirrors the legacy northbound reporting shape: an
// optional token fetch, a batched JSON POST and a configurable field mapping.
// Nothing here decides policy; it only reports what other components observed.
package behaviorreport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/outbound"
)

const (
	EventPoisonBehavior   = "poison_behavior"
	EventProxyBehavior    = "proxy_behavior"
	EventAIRelayAudit     = "ai_relay_audit"
	EventAbnormalBehavior = "abnormal_behavior"

	AuthNone         = "none"
	AuthBearer       = "bearer"
	AuthOAuth2Client = "oauth2_client_credentials"

	DefaultBatchSize  = 100
	DefaultTimeoutSec = 10
	MaxAttempts       = 6
	bodyLimit         = 1 << 20
)

type Channel struct {
	ChannelID          string            `json:"channel_id"`
	Name               string            `json:"name"`
	EndpointURL        string            `json:"endpoint_url"`
	TokenEndpoint      string            `json:"token_endpoint,omitempty"`
	TokenMethod        string            `json:"token_method,omitempty"`
	TokenScope         string            `json:"token_scope,omitempty"`
	AuthType           string            `json:"auth_type"`
	SourceSystemIP     string            `json:"source_system_ip,omitempty"`
	SourceSystemName   string            `json:"source_system_name,omitempty"`
	BatchSize          int               `json:"batch_size"`
	FlushIntervalSecs  int               `json:"flush_interval_seconds"`
	TimeoutSeconds     int               `json:"timeout_seconds"`
	TLSSkipVerify      bool              `json:"tls_skip_verify"`
	FieldMapping       map[string]string `json:"field_mapping"`
	SuccessStatusCodes []int             `json:"success_status_codes"`
	Enabled            bool              `json:"enabled"`
	Revision           int               `json:"revision"`

	Secret          string `json:"-"`
	EncryptedSecret string `json:"-"`
	HasSecret       bool   `json:"has_secret"`
}

// Event is one reported observation. Detail carries the raw key/value pairs the
// channel's field mapping may reference.
type Event struct {
	ReportID    string            `json:"report_id"`
	EventType   string            `json:"event_type"`
	SubjectType string            `json:"subject_type"`
	SubjectID   string            `json:"subject_id"`
	AccountID   string            `json:"account_id,omitempty"`
	IP          string            `json:"ip,omitempty"`
	Target      string            `json:"target,omitempty"`
	TargetType  string            `json:"target_type,omitempty"`
	OccurredAt  time.Time         `json:"occurred_at"`
	Detail      map[string]string `json:"detail,omitempty"`
}

func NormalizeChannel(channel *Channel) {
	if channel == nil {
		return
	}
	channel.ChannelID = strings.TrimSpace(channel.ChannelID)
	channel.Name = strings.TrimSpace(channel.Name)
	channel.EndpointURL = strings.TrimSpace(channel.EndpointURL)
	channel.TokenEndpoint = strings.TrimSpace(channel.TokenEndpoint)
	channel.TokenScope = strings.TrimSpace(channel.TokenScope)
	channel.AuthType = strings.ToLower(strings.TrimSpace(channel.AuthType))
	channel.TokenMethod = strings.ToUpper(strings.TrimSpace(channel.TokenMethod))
	if channel.AuthType == "" {
		channel.AuthType = AuthNone
	}
	if channel.TokenMethod == "" {
		channel.TokenMethod = http.MethodGet
	}
	if channel.BatchSize <= 0 {
		channel.BatchSize = DefaultBatchSize
	}
	if channel.BatchSize > DefaultBatchSize {
		channel.BatchSize = DefaultBatchSize
	}
	if channel.TimeoutSeconds <= 0 {
		channel.TimeoutSeconds = DefaultTimeoutSec
	}
	if channel.TimeoutSeconds > 120 {
		channel.TimeoutSeconds = 120
	}
	if channel.FlushIntervalSecs <= 0 {
		channel.FlushIntervalSecs = 1
	}
	if len(channel.SuccessStatusCodes) == 0 {
		channel.SuccessStatusCodes = []int{http.StatusOK}
	}
	if channel.FieldMapping == nil {
		channel.FieldMapping = map[string]string{}
	}
	if channel.Revision < 1 {
		channel.Revision = 1
	}
}

func ValidateChannel(channel *Channel) error {
	if channel == nil {
		return fmt.Errorf("上报通道不能为空")
	}
	NormalizeChannel(channel)
	if channel.ChannelID == "" || channel.Name == "" {
		return fmt.Errorf("通道标识与名称不能为空")
	}
	if len(channel.ChannelID) > 128 || len(channel.Name) > 128 {
		return fmt.Errorf("通道标识或名称过长")
	}
	endpoint, err := url.Parse(channel.EndpointURL)
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "https" && endpoint.Scheme != "http") {
		return fmt.Errorf("上报地址格式不正确")
	}
	switch channel.AuthType {
	case AuthNone, AuthBearer:
	case AuthOAuth2Client:
		token, err := url.Parse(channel.TokenEndpoint)
		if err != nil || token.Host == "" || (token.Scheme != "https" && token.Scheme != "http") {
			return fmt.Errorf("OAuth2 通道必须配置 token 地址")
		}
		if channel.TokenMethod != http.MethodGet && channel.TokenMethod != http.MethodPost {
			return fmt.Errorf("token 请求方法必须是 GET 或 POST")
		}
	default:
		return fmt.Errorf("鉴权方式不受支持")
	}
	for _, code := range channel.SuccessStatusCodes {
		if code < 100 || code > 599 {
			return fmt.Errorf("成功状态码不合法")
		}
	}
	if len(channel.FieldMapping) > 64 {
		return fmt.Errorf("字段映射条目过多")
	}
	return nil
}

func (c Channel) Redacted() Channel {
	c.HasSecret = c.HasSecret || c.EncryptedSecret != "" || c.Secret != ""
	c.Secret = ""
	c.EncryptedSecret = ""
	return c
}

// chinaTimeZone 定义平台接口约定的北京时间（UTC+8）。
var chinaTimeZone = time.FixedZone("CST", 8*3600)

// Payload 根据渠道字段映射生成单条或批量上报 JSON 报文（单条平铺，批量包裹在 items 中；access_token 由 Send 统一置于顶层）。
func (c Channel) Payload(events []Event) (map[string]any, error) {
	if len(events) == 0 {
		return map[string]any{}, nil
	}
	items := make([]map[string]any, 0, len(events))
	for _, event := range events {
		behaviorType := strings.TrimSpace(event.Detail["behavior_type"])
		if behaviorType == "" {
			behaviorType = eventTypeForReport(event.EventType)
		}
		occurredAt := event.OccurredAt
		if occurredAt.IsZero() {
			occurredAt = time.Now()
		}
		item := map[string]any{
			"behavior_type": behaviorType,
			"event_type":    behaviorType,
			"source":        "dpi",
			"occurred_at":   occurredAt.In(chinaTimeZone).Format("2006-01-02 15:04:05"),
			"source_ip":     event.IP,
		}
		if event.ReportID != "" {
			item["source_event_id"] = truncate(event.ReportID, 128)
		}
		if event.AccountID != "" {
			item["account"] = truncate(event.AccountID, 128)
		}
		// 透传文档约定的可选取证与情报标准字段
		if src := strings.TrimSpace(event.Detail["intelligence_source"]); src != "" {
			item["intelligence_source"] = src
		} else {
			item["intelligence_source"] = "DPI"
		}
		for _, field := range []string{"destination_ip", "destination_address", "domain", "ioc", "threat_level", "intelligence_type", "malware_family", "user_group"} {
			if v := strings.TrimSpace(event.Detail[field]); v != "" {
				item[field] = v
			}
		}
		if portRaw := strings.TrimSpace(event.Detail["destination_port"]); portRaw != "" {
			if port, convErr := strconv.Atoi(portRaw); convErr == nil && port >= 1 && port <= 65535 {
				item["destination_port"] = port
			}
		}
		for target, source := range c.FieldMapping {
			// access_token 严禁出现在 items 子项中，仅允许在 Send 阶段写入顶层
			if strings.EqualFold(strings.TrimSpace(target), "access_token") {
				continue
			}
			item[target] = resolveMapping(source, event)
		}
		if _, ok := item["source_system_ip"]; !ok && c.SourceSystemIP != "" {
			item["source_system_ip"] = c.SourceSystemIP
		}
		if _, ok := item["source_system_name"]; !ok && c.SourceSystemName != "" {
			item["source_system_name"] = c.SourceSystemName
		}
		items = append(items, item)
	}
	if len(items) == 1 {
		return items[0], nil
	}
	return map[string]any{"items": items}, nil
}

// eventTypeForReport 将系统内部事件类型映射为平台标准行为类型标识（仅小写字母、数字和下划线）。
func eventTypeForReport(eventType string) string {
	switch eventType {
	case EventPoisonBehavior, EventAbnormalBehavior:
		return "malware"
	case EventProxyBehavior:
		return "proxy"
	case EventAIRelayAudit:
		return "ai_relay"
	default:
		return eventType
	}
}

func resolveMapping(source string, event Event) any {
	source = strings.TrimSpace(source)
	if strings.HasPrefix(source, "=") {
		return strings.TrimPrefix(source, "=")
	}
	if strings.HasPrefix(source, "detail.") {
		return event.Detail[strings.TrimPrefix(source, "detail.")]
	}
	switch source {
	case "", "event_type":
		return eventTypeForReport(event.EventType)
	case "account", "account_id":
		return event.AccountID
	case "ip", "source_ip":
		return event.IP
	case "target":
		return event.Target
	case "target_type":
		return event.TargetType
	case "subject_id":
		return event.SubjectID
	case "report_id":
		return event.ReportID
	}
	return event.Detail[source]
}

// ItemResult 表示平台对单条上报事件的处理回执。
type ItemResult struct {
	ID        string `json:"id"`
	Duplicate bool   `json:"duplicate"`
	Stored    *bool  `json:"stored,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type Result struct {
	StatusCode int
	RemoteID   string
	Accepted   int
	Items      []ItemResult
	Body       string
}

type Sender struct {
	channel Channel
	secret  string
	client  *http.Client
}

type cachedTokenEntry struct {
	token     string
	expiresAt time.Time
}

type northboundTokenStore struct {
	mu    sync.RWMutex
	items map[string]cachedTokenEntry
}

func (s *northboundTokenStore) get(key string) (string, bool) {
	s.mu.RLock()
	entry, ok := s.items[key]
	s.mu.RUnlock()
	if !ok || !time.Now().Before(entry.expiresAt) {
		return "", false
	}
	return entry.token, true
}

func (s *northboundTokenStore) set(key, tok string, ttl time.Duration) {
	if tok == "" || ttl <= 0 {
		return
	}
	s.mu.Lock()
	s.items[key] = cachedTokenEntry{token: tok, expiresAt: time.Now().Add(ttl)}
	s.mu.Unlock()
}

func (s *northboundTokenStore) del(key string) {
	s.mu.Lock()
	delete(s.items, key)
	s.mu.Unlock()
}

var oauthTokenCache = &northboundTokenStore{items: map[string]cachedTokenEntry{}}

func NewSender(channel Channel, secret string) (*Sender, error) {
	NormalizeChannel(&channel)
	if err := ValidateChannel(&channel); err != nil {
		return nil, err
	}
	client := outbound.NewClient(time.Duration(channel.TimeoutSeconds)*time.Second, channel.TLSSkipVerify)
	return &Sender{channel: channel, secret: secret, client: client}, nil
}

// Send 发送单批行为上报请求并按 SRun 北向协议解析业务返回结果（支持顶层 access_token 与 code/accepted/items）。
func (s *Sender) Send(ctx context.Context, events []Event) (Result, error) {
	if len(events) > DefaultBatchSize {
		return Result{}, PermanentError{Err: fmt.Errorf("单次上报事件数量 %d 超过平台上限 %d", len(events), DefaultBatchSize)}
	}
	payload, err := s.channel.Payload(events)
	if err != nil {
		return Result{}, err
	}
	token, cacheKey, err := s.token(ctx)
	if err != nil {
		return Result{}, err
	}
	// 对接文档要求：access_token 必须位于请求体 JSON 顶层，且不得出现在 items[] 内部
	if token != "" {
		payload["access_token"] = token
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Result{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.channel.EndpointURL, bytes.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if len(events) == 1 && events[0].ReportID != "" {
		request.Header.Set("Idempotency-Key", events[0].ReportID)
	}
	response, err := s.client.Do(request)
	if err != nil {
		return Result{}, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, bodyLimit))
	result := Result{StatusCode: response.StatusCode, Body: string(raw)}
	if s.accepted(response.StatusCode) {
		var envelope struct {
			Code    *int   `json:"code"`
			Message string `json:"message"`
			ID      any    `json:"id"`
			Data    *struct {
				Accepted int `json:"accepted"`
				Items    []struct {
					ID        any    `json:"id"`
					Duplicate bool   `json:"duplicate"`
					Stored    *bool  `json:"stored"`
					Reason    string `json:"reason"`
				} `json:"items"`
			} `json:"data"`
		}
		if json.Unmarshal(raw, &envelope) == nil {
			if envelope.Code != nil && *envelope.Code != 0 {
				msg := strings.TrimSpace(envelope.Message)
				if msg == "" {
					msg = truncate(result.Body, 256)
				}
				errText := fmt.Errorf("平台业务拒绝 code=%d: %s", *envelope.Code, msg)
				if *envelope.Code == 401 || *envelope.Code == 20401 {
					if cacheKey != "" {
						oauthTokenCache.del(cacheKey)
					}
					return result, errText
				}
				return result, PermanentError{Err: errText}
			}
			if envelope.Data != nil {
				result.Accepted = envelope.Data.Accepted
				for _, it := range envelope.Data.Items {
					itemID := anyToString(it.ID)
					if result.RemoteID == "" && itemID != "" {
						result.RemoteID = itemID
					}
					result.Items = append(result.Items, ItemResult{
						ID:        itemID,
						Duplicate: it.Duplicate,
						Stored:    it.Stored,
						Reason:    strings.TrimSpace(it.Reason),
					})
				}
			}
			if result.RemoteID == "" {
				result.RemoteID = anyToString(envelope.ID)
			}
		}
		return result, nil
	}
	if (response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden) && cacheKey != "" {
		oauthTokenCache.del(cacheKey)
	}
	message := fmt.Errorf("平台返回 HTTP %d: %s", response.StatusCode, truncate(result.Body, 256))
	if response.StatusCode >= 400 && response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests && response.StatusCode != http.StatusUnauthorized {
		return result, PermanentError{Err: message}
	}
	return result, message
}

func anyToString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case int64:
		return strconv.FormatInt(t, 10)
	case int:
		return strconv.Itoa(t)
	default:
		return ""
	}
}

func (s *Sender) accepted(status int) bool {
	for _, code := range s.channel.SuccessStatusCodes {
		if code == status {
			return true
		}
	}
	return false
}

// parseAppCredentials 从渠道密钥中解析 SRun4 v2 接口所需的 appId 与 appSecret（支持 JSON 或 appId:appSecret 格式）。
func parseAppCredentials(secret string) (string, string, bool) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return "", "", false
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj struct {
			AppID     string `json:"appId"`
			AppSecret string `json:"appSecret"`
			SnakeID   string `json:"app_id"`
			SnakeSec  string `json:"app_secret"`
		}
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			id := strings.TrimSpace(obj.AppID)
			if id == "" {
				id = strings.TrimSpace(obj.SnakeID)
			}
			sec := strings.TrimSpace(obj.AppSecret)
			if sec == "" {
				sec = strings.TrimSpace(obj.SnakeSec)
			}
			if id != "" && sec != "" {
				return id, sec, true
			}
		}
		return "", "", false
	}
	if parts := strings.SplitN(trimmed, ":", 2); len(parts) == 2 {
		id := strings.TrimSpace(parts[0])
		sec := strings.TrimSpace(parts[1])
		if id != "" && sec != "" && !strings.ContainsAny(id, " \t\r\n") {
			return id, sec, true
		}
	}
	return "", "", false
}

// token 获取并缓存访问令牌，兼容 srun4-api v1（GET 无密钥白名单）、v2（POST appId/appSecret）与通用 OAuth2 交换。
func (s *Sender) token(ctx context.Context) (string, string, error) {
	if s.channel.AuthType == AuthNone {
		return "", "", nil
	}
	if s.channel.AuthType == AuthBearer {
		if s.secret == "" {
			return "", "", fmt.Errorf("上报通道未配置密钥")
		}
		return s.secret, "", nil
	}
	if s.channel.TokenEndpoint == "" {
		return "", "", fmt.Errorf("上报通道未配置令牌地址")
	}
	// GET 白名单模式允许无密钥；POST 模式若无密钥则报错
	if s.channel.TokenMethod == http.MethodPost && strings.TrimSpace(s.secret) == "" {
		return "", "", fmt.Errorf("上报通道未配置令牌请求密钥")
	}
	cacheKey := outbound.CacheKey(s.channel.TokenMethod, s.channel.TokenEndpoint, s.channel.TokenScope, s.secret)
	if cached, ok := oauthTokenCache.get(cacheKey); ok {
		return cached, cacheKey, nil
	}
	var request *http.Request
	var err error
	if s.channel.TokenMethod == http.MethodPost {
		form := url.Values{}
		useSRunV2 := false
		if appID, appSecret, ok := parseAppCredentials(s.secret); ok {
			form.Set("appId", appID)
			form.Set("appSecret", appSecret)
			useSRunV2 = true
		} else if s.channel.TokenScope != "" {
			form.Set("scope", s.channel.TokenScope)
		}
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, s.channel.TokenEndpoint, strings.NewReader(form.Encode()))
		if err == nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if !useSRunV2 && s.secret != "" {
				request.Header.Set("X-Proxy-Sentinel-Credential", s.secret)
			}
		}
	} else {
		endpoint := s.channel.TokenEndpoint
		if s.channel.TokenScope != "" {
			sep := "?"
			if strings.Contains(endpoint, "?") {
				sep = "&"
			}
			endpoint += sep + "scope=" + url.QueryEscape(s.channel.TokenScope)
		}
		request, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err == nil && s.secret != "" {
			request.Header.Set("X-Proxy-Sentinel-Credential", s.secret)
		}
	}
	if err != nil {
		return "", "", err
	}
	response, err := s.client.Do(request)
	if err != nil {
		return "", "", fmt.Errorf("获取上报令牌失败: %w", err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, bodyLimit))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", "", fmt.Errorf("获取上报令牌失败: HTTP %d", response.StatusCode)
	}
	token, ttl := outbound.ExtractTokenAndTTL(raw)
	if token == "" {
		return "", "", fmt.Errorf("上报令牌响应缺少令牌字段: %s", truncate(string(raw), 160))
	}
	oauthTokenCache.set(cacheKey, token, ttl)
	return token, cacheKey, nil
}

// PermanentError marks a rejection that must not be retried.
type PermanentError = outbound.PermanentError

func IsPermanent(err error) bool {
	return outbound.IsPermanent(err)
}

// Backoff is the retry delay for an attempt; bounded exponential delay.
func Backoff(attempt int) time.Duration {
	return outbound.Backoff(attempt)
}

// IdempotencyKey is stable and position-sensitive for an event type, subject,
// target and window so a replayed scan never reports the same observation twice
// while distinct parameter positions or delimiter characters never collide.
func IdempotencyKey(eventType, subject, target, window string) string {
	encoded, err := json.Marshal([]string{eventType, subject, target, window})
	if err != nil {
		return strings.Join([]string{eventType, subject, target, window}, "|")
	}
	return string(encoded)
}

func truncate(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}
