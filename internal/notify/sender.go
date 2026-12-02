package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"proxy-sentinel/internal/outbound"
)

type Request struct {
	Channel        Channel
	Secret         string
	Subject        string
	Body           string
	Variables      map[string]string
	IdempotencyKey string
}

type Result struct {
	StatusCode int
	RemoteID   string
	Response   string
}

type Sender interface {
	Send(ctx context.Context, request Request) (Result, error)
}

var smsTokenCache = outbound.NewTokenCache()

// NewSender builds the provider for a channel. An unknown channel type is a
// configuration error, never a silent no-op.
func NewSender(channel Channel) (Sender, error) {
	client := outbound.NewClient(time.Duration(channel.Config.timeout())*time.Second, channel.Config.TLSSkipVerify)
	switch channel.ChannelType {
	case ChannelTypeHTTP, "":
		return &httpSender{client: client}, nil
	case ChannelTypeSRunSMS:
		return &srunSMSSender{client: client}, nil
	case ChannelTypeWeCom:
		return &wecomSender{client: client}, nil
	case ChannelTypeDingTalk:
		return &dingtalkSender{client: client}, nil
	default:
		return nil, fmt.Errorf("unsupported notification channel type %q", channel.ChannelType)
	}
}

func applyAuth(request *http.Request, channel Channel, secret string) error {
	switch channel.AuthType {
	case AuthNone, "":
		return nil
	case AuthBearer:
		if secret == "" {
			return fmt.Errorf("通道未配置密钥")
		}
		request.Header.Set("Authorization", "Bearer "+secret)
		return nil
	case AuthBasic:
		if secret == "" {
			return fmt.Errorf("通道未配置密钥")
		}
		request.SetBasicAuth(channel.Config.ClientID, secret)
		return nil
	default:
		return fmt.Errorf("鉴权方式不受支持")
	}
}

type httpSender struct{ client *http.Client }

func (s *httpSender) Send(ctx context.Context, request Request) (Result, error) {
	payload := map[string]any{
		"subject":   request.Subject,
		"body":      request.Body,
		"variables": request.Variables,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Result{}, err
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, request.Channel.EndpointURL, bytes.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	if request.IdempotencyKey != "" {
		httpRequest.Header.Set("Idempotency-Key", request.IdempotencyKey)
	}
	for key, value := range request.Channel.Config.Headers {
		httpRequest.Header.Set(key, value)
	}
	if err := applyAuth(httpRequest, request.Channel, request.Secret); err != nil {
		return Result{}, err
	}
	return doRequest(s.client, httpRequest)
}

// wecomSender 适配企业微信群机器人 Webhook 标准 Markdown 消息体。
type wecomSender struct{ client *http.Client }

func (s *wecomSender) Send(ctx context.Context, request Request) (Result, error) {
	content := strings.TrimSpace(request.Body)
	if title := strings.TrimSpace(request.Subject); title != "" {
		content = fmt.Sprintf("### %s\n%s", title, content)
	}
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]any{
			"content": content,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Result{}, err
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, request.Channel.EndpointURL, bytes.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	for key, value := range request.Channel.Config.Headers {
		httpRequest.Header.Set(key, value)
	}
	if err := applyAuth(httpRequest, request.Channel, request.Secret); err != nil {
		return Result{}, err
	}
	return checkRobotResult(doRequest(s.client, httpRequest))
}

// dingtalkSender 适配钉钉群机器人 Webhook 标准 Markdown 消息体，并在配置加签密钥时自动附加 timestamp 与 sign。
type dingtalkSender struct{ client *http.Client }

func (s *dingtalkSender) Send(ctx context.Context, request Request) (Result, error) {
	endpoint := request.Channel.EndpointURL
	if secret := strings.TrimSpace(request.Secret); secret != "" && request.Channel.AuthType == AuthNone {
		parsed, err := url.Parse(endpoint)
		if err != nil {
			return Result{}, err
		}
		ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "\n" + secret))
		sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		q := parsed.Query()
		q.Set("timestamp", ts)
		q.Set("sign", sign)
		parsed.RawQuery = q.Encode()
		endpoint = parsed.String()
	}
	title := strings.TrimSpace(request.Subject)
	if title == "" {
		title = "网络使用提醒"
	}
	text := strings.TrimSpace(request.Body)
	if title != "" && !strings.HasPrefix(text, "#") {
		text = fmt.Sprintf("### %s\n%s", title, text)
	}
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]any{
			"title": title,
			"text":  text,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Result{}, err
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	for key, value := range request.Channel.Config.Headers {
		httpRequest.Header.Set(key, value)
	}
	if request.Channel.AuthType != AuthNone {
		if err := applyAuth(httpRequest, request.Channel, request.Secret); err != nil {
			return Result{}, err
		}
	}
	return checkRobotResult(doRequest(s.client, httpRequest))
}

func checkRobotResult(result Result, err error) (Result, error) {
	if err != nil {
		return result, err
	}
	var decoded map[string]any
	if json.Unmarshal([]byte(result.Response), &decoded) == nil {
		if code, ok := decoded["errcode"].(float64); ok && int(code) != 0 {
			msg, _ := decoded["errmsg"].(string)
			return result, PermanentError{Err: fmt.Errorf("机器人通道返回错误 errcode=%d: %s", int(code), truncate(msg, 200))}
		}
	}
	return result, nil
}

// srunSMSSender mirrors the legacy Supwisdom message-centre flow: an OAuth2
// client-credentials token followed by a messageSend POST whose body carries
// the rendered parameter block. It is an opt-in preset because the site
// endpoint and credentials are deployment facts.
type srunSMSSender struct{ client *http.Client }

func (s *srunSMSSender) Send(ctx context.Context, request Request) (Result, error) {
	token, err := s.token(ctx, request)
	if err != nil {
		return Result{}, err
	}
	parameters := map[string]string{}
	for key, value := range request.Variables {
		parameters[key] = value
	}
	parameters["content"] = request.Body
	sendTypes := request.Channel.Config.SendTypes
	if len(sendTypes) == 0 {
		sendTypes = []string{"SMS", "WECHAT"}
	}
	payload := map[string]any{
		"messageTypeCode": request.Channel.Config.MessageTypeCode,
		"sendType":        sendTypes,
		"toPersons":       request.Variables["account"],
		"data": map[string]any{
			"title":          request.Subject,
			"paramValueJson": parameters,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Result{}, err
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, request.Channel.EndpointURL, bytes.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("Authorization", "Bearer "+token)
	if request.IdempotencyKey != "" {
		httpRequest.Header.Set("Idempotency-Key", request.IdempotencyKey)
	}
	for key, value := range request.Channel.Config.Headers {
		httpRequest.Header.Set(key, value)
	}
	return doRequest(s.client, httpRequest)
}

func (s *srunSMSSender) token(ctx context.Context, request Request) (string, error) {
	clientID, clientSecret := request.Channel.Config.ClientID, request.Secret
	if clientID == "" || clientSecret == "" {
		return "", fmt.Errorf("短信通道未配置客户端凭据")
	}
	scope := strings.TrimSpace(request.Channel.TokenScope)
	cacheKey := outbound.CacheKey(request.Channel.TokenEndpoint, clientID, clientSecret, scope)
	if cached, ok := smsTokenCache.Get(cacheKey); ok {
		return cached, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if scope != "" {
		form.Set("scope", scope)
	}
	tokenRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, request.Channel.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	tokenRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenRequest.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(clientID+":"+clientSecret)))
	response, err := s.client.Do(tokenRequest)
	if err != nil {
		return "", fmt.Errorf("获取消息通道令牌失败: %w", err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, DefaultBodyLimit))
	if err != nil {
		return "", err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("获取消息通道令牌失败: HTTP %d", response.StatusCode)
	}
	token, ttl := outbound.ExtractTokenAndTTL(raw)
	if token == "" {
		return "", fmt.Errorf("消息通道令牌响应缺少 access_token")
	}
	smsTokenCache.Set(cacheKey, token, ttl)
	return token, nil
}

func firstString(source map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := source[key].(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func doRequest(client *http.Client, request *http.Request) (Result, error) {
	response, err := client.Do(request)
	if err != nil {
		return Result{}, err
	}
	defer response.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(response.Body, DefaultBodyLimit))
	result := Result{StatusCode: response.StatusCode, Response: string(raw)}
	if readErr != nil {
		return result, readErr
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var decoded map[string]any
		if json.Unmarshal(raw, &decoded) == nil {
			result.RemoteID = firstString(decoded, "messageId", "message_id", "id", "notification_id")
		}
		return result, nil
	}
	// 4xx is a permanent rejection: surface it so the caller stops retrying.
	if response.StatusCode >= 400 && response.StatusCode < 500 {
		return result, PermanentError{Err: fmt.Errorf("通道拒绝请求: HTTP %d: %s", response.StatusCode, truncate(result.Response, 256))}
	}
	return result, fmt.Errorf("通道暂时不可用: HTTP %d: %s", response.StatusCode, truncate(result.Response, 256))
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

// PermanentError marks a rejection that must not be retried (for example a 4xx
// from the channel). Transient failures stay retryable.
type PermanentError = outbound.PermanentError

func IsPermanent(err error) bool {
	return outbound.IsPermanent(err)
}

// Backoff is the retry delay for the given attempt (1-based).
func Backoff(attempt int) time.Duration {
	return outbound.Backoff(attempt)
}
