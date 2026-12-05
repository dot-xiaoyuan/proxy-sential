package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DingTalkNotifier 负责在新标注创建时通过钉钉自定义机器人发送加签 Markdown 通知。
type DingTalkNotifier struct {
	webhookURL string
	secret     string
	appBaseURL string
	client     *http.Client
}

func NewDingTalkNotifier(webhookURL, secret, appBaseURL string) *DingTalkNotifier {
	return &DingTalkNotifier{
		webhookURL: strings.TrimSpace(webhookURL),
		secret:     strings.TrimSpace(secret),
		appBaseURL: strings.TrimRight(strings.TrimSpace(appBaseURL), "/"),
		client:     &http.Client{Timeout: 8 * time.Second},
	}
}

func (n *DingTalkNotifier) Enabled() bool {
	return n != nil && n.webhookURL != ""
}

func signDingTalkURL(rawURL, secret string, now time.Time) (string, error) {
	if secret == "" {
		return rawURL, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	ts := fmt.Sprintf("%d", now.UnixMilli())
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(ts + "\n" + secret))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// NotifyNewAnnotation 异步推送新标注通知，避免阻塞前端提交请求。
func (n *DingTalkNotifier) NotifyNewAnnotation(ann Annotation) {
	if !n.Enabled() {
		return
	}
	go func() {
		if err := n.SendAnnotation(ann); err != nil {
			log.Printf("[notify] 钉钉标注通知发送失败 (id=%s): %v", ann.ID, err)
		}
	}()
}

func (n *DingTalkNotifier) SendAnnotation(ann Annotation) error {
	if !n.Enabled() {
		return nil
	}
	base := n.appBaseURL
	if base == "" {
		base = "https://anti-proxy.demo.srun.com"
	}
	pageName := ann.PageTitle
	if pageName == "" {
		pageName = ann.RoutePath
	}
	quote := strings.ReplaceAll(strings.TrimSpace(ann.TargetText), "\n", " ")
	runes := []rune(quote)
	if len(runes) > 90 {
		quote = string(runes[:90]) + "…"
	}
	if quote == "" {
		quote = "（无文本元素）"
	}

	pinURL := fmt.Sprintf("%s/demo%s%s#review-pin=%s", base, ann.RoutePath, ann.RouteQuery, url.QueryEscape(ann.ID))
	progressURL := base + "/progress"
	author := ann.AuthorName
	if author == "" {
		author = ann.AuthorUsername
	}

	md := fmt.Sprintf(
		"### Proxy Sentinel 收到新标注\n\n"+
			"- **标注人**：%s\n"+
			"- **所在页面**：%s（`%s`）\n"+
			"- **问题类型**：%s\n"+
			"- **原文摘录**：%s\n"+
			"- **具体意见**：%s\n\n"+
			"[去页面定位图钉](%s) &nbsp;|&nbsp; [查看优化进度看板](%s)",
		author,
		pageName,
		ann.RoutePath,
		ann.Category,
		quote,
		strings.TrimSpace(ann.Comment),
		pinURL,
		progressURL,
	)

	return n.sendMarkdown("Proxy Sentinel 收到新标注", md)
}

func (n *DingTalkNotifier) sendMarkdown(title, text string) error {
	targetURL, err := signDingTalkURL(n.webhookURL, n.secret, time.Now())
	if err != nil {
		return err
	}
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"title": title,
			"text":  text,
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := n.client.Post(targetURL, "application/json; charset=utf-8", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var dtResp struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(body, &dtResp); err == nil && dtResp.ErrCode != 0 {
		return fmt.Errorf("dingtalk errcode=%d errmsg=%s", dtResp.ErrCode, dtResp.ErrMsg)
	}
	return nil
}
