package license

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OnlineQueryResponse 为深澜自助授权服务 /query 接口响应结构。
type OnlineQueryResponse struct {
	Status int              `json:"status"` // -1 不存在, 0 正常, 1 异常(过期/撤销)
	Msg    string           `json:"msg"`
	Data   *OnlineQueryData `json:"data,omitempty"`
}

// OnlineQueryData 为 /query 接口返回的授权详情。
type OnlineQueryData struct {
	Project     string `json:"project"`
	MachineID   string `json:"machine_id"`
	LicenseCode string `json:"license_code"`
	ApplyTime   int64  `json:"apply_time"`
	ExpireTime  int64  `json:"expire_time"`
	LicenseType string `json:"license_type"`
	ServerTime  int64  `json:"server_time"`
}

// OnlineClient 访问深澜自助授权在线查询接口。
type OnlineClient struct {
	Endpoint   string
	HTTPClient *http.Client
}

// NewOnlineClient 创建在线授权校验客户端。
func NewOnlineClient(endpoint string) *OnlineClient {
	if strings.TrimSpace(endpoint) == "" {
		endpoint = DefaultOnlineQueryURL
	}
	return &OnlineClient{
		Endpoint: strings.TrimSpace(endpoint),
		HTTPClient: &http.Client{
			Timeout: 8 * time.Second,
		},
	}
}

// Query 查询远端授权状态与最新授权码。
func (c *OnlineClient) Query(ctx context.Context, project, machineID string) (OnlineQueryResponse, error) {
	if c == nil {
		return OnlineQueryResponse{}, fmt.Errorf("在线校验客户端未初始化")
	}
	parsed, err := url.Parse(c.Endpoint)
	if err != nil {
		return OnlineQueryResponse{}, fmt.Errorf("在线校验接口地址无效: %w", err)
	}
	q := parsed.Query()
	q.Set("project", strings.TrimSpace(project))
	q.Set("machine_id", strings.TrimSpace(machineID))
	parsed.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return OnlineQueryResponse{}, err
	}
	req.Header.Set("Accept", "application/json")
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return OnlineQueryResponse{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return OnlineQueryResponse{}, fmt.Errorf("读取在线授权响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return OnlineQueryResponse{}, fmt.Errorf("在线授权服务返回 HTTP %d", resp.StatusCode)
	}
	var result OnlineQueryResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return OnlineQueryResponse{}, fmt.Errorf("解析在线授权响应 JSON 失败: %w", err)
	}
	return result, nil
}
