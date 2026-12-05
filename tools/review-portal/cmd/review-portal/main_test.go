package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPortalEndToEndHandler(t *testing.T) {
	tmp := t.TempDir()
	websiteDir := filepath.Join(tmp, "website")
	demoDir := filepath.Join(tmp, "demo")
	if err := os.MkdirAll(websiteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(demoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(websiteDir, "index.html"), []byte("<html><body>website-home</body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(demoDir, "index.html"), []byte("<html><body><div id=\"root\"></div></body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(tmp, "snapshot.json")
	snapJSON := `{
		"schema_version": "review-snapshot/v1",
		"captured_at": "2026-12-02T03:00:00Z",
		"source": "184-test",
		"endpoints": {
			"/api/v1/overview?window=1h": {"status": 200, "body": {"pending_cases": 5}}
		}
	}`
	if err := os.WriteFile(snapPath, []byte(snapJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	dataFile := filepath.Join(tmp, "annotations.json")

	handler, err := BuildPortalHandler(PortalConfig{
		WebsiteDir:   websiteDir,
		DemoDir:      demoDir,
		SnapshotPath: snapPath,
		DataFile:     dataFile,
		AuthMode:     "dev",
		Admins:       "yuantong",
		DevUser:      "yuantong",
		DevName:      "演示管理员",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 官网公开可读
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "website-home") {
		t.Fatalf("官网访问失败: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. /demo/ 自动注入标注悬浮脚本
	req = httptest.NewRequest(http.MethodGet, "/demo/overview", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/review-assets/review-overlay.js") {
		t.Fatalf("演示 SPA 未注入标注脚本: code=%d", rec.Code)
	}

	// 3. /api/v1/session 返回演示只读会话
	req = httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "演示只读") {
		t.Fatalf("session 接口异常: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. /api/v1/overview 命中脱敏快照（带同路径回退）
	req = httptest.NewRequest(http.MethodGet, "/api/v1/overview?window=24h", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"pending_cases": 5`) {
		t.Fatalf("快照回放未命中: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. 写操作拦截
	req = httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(`{}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("写操作未被拦截: code=%d", rec.Code)
	}

	// 6. 创建标注、更新状态并导出 Markdown
	createBody := `{"route_path":"/shared-access","page_title":"共享发现与核验","target_text":"关联终端下界","category":"术语看不懂","comment":"下界这个词一线看不懂"}`
	req = httptest.NewRequest(http.MethodPost, "/review-api/annotations", bytes.NewBufferString(createBody))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建标注失败: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var created Annotation
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	patchBody := `{"status":"resolved","resolution_note":"已改为“至少发现 N 台设备”"}`
	req = httptest.NewRequest(http.MethodPatch, "/review-api/annotations/"+created.ID, bytes.NewBufferString(patchBody))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"resolved"`) {
		t.Fatalf("更新状态失败: code=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/review-api/export?format=md", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "关联终端下界") {
		t.Fatalf("导出清单失败: code=%d", rec.Code)
	}
}

func TestCASModeEnforcesAuthBoundaryAndFullFlow(t *testing.T) {
	// 模拟 Srun CAS 服务端 /serviceValidate
	expectedService := "https://anti-proxy.demo.srun.com/api/auth/cas/callback"
	mockCAS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/serviceValidate" {
			http.NotFound(w, r)
			return
		}
		service := r.URL.Query().Get("service")
		ticket := r.URL.Query().Get("ticket")
		if service != expectedService {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationFailure code="INVALID_SERVICE">service 不匹配</cas:authenticationFailure></cas:serviceResponse>`))
			return
		}
		if ticket == "ST-valid-123" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>yuantong</cas:user><cas:attributes><cas:name>袁通</cas:name><cas:email>yuantong@srun.com</cas:email><cas:department>研发部</cas:department><cas:role>admin</cas:role></cas:attributes></cas:authenticationSuccess></cas:serviceResponse>`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationFailure code="INVALID_TICKET">票据无效或不存在</cas:authenticationFailure></cas:serviceResponse>`))
	}))
	defer mockCAS.Close()

	tmp := t.TempDir()
	websiteDir := filepath.Join(tmp, "website")
	demoDir := filepath.Join(tmp, "demo")
	_ = os.MkdirAll(websiteDir, 0o755)
	_ = os.MkdirAll(demoDir, 0o755)
	_ = os.WriteFile(filepath.Join(websiteDir, "index.html"), []byte("public-home"), 0o644)
	_ = os.WriteFile(filepath.Join(demoDir, "index.html"), []byte("<html><body>demo-app</body></html>"), 0o644)

	cfg := PortalConfig{
		WebsiteDir:         websiteDir,
		DemoDir:            demoDir,
		DataFile:           filepath.Join(tmp, "annotations.json"),
		AuthMode:           "cas",
		CASBaseURL:         "https://cas.srun.com:6780",
		CASValidateBaseURL: mockCAS.URL,
		AppBaseURL:         "https://anti-proxy.demo.srun.com",
		CASLoginPath:       "/api/auth/cas/login",
		CASCallbackPath:    "/api/auth/cas/callback",
		Admins:             "yuantong",
	}
	handler, err := BuildPortalHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// 验收 0：官网公开可读，登录页包含指向 /api/auth/cas/login 的按钮
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("官网应公开可读，实际: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/api/auth/cas/login") {
		t.Fatalf("登录页应指向 /api/auth/cas/login，实际: %d", rec.Code)
	}

	// 验收 1：未登录也可浏览 /demo/ 与 /progress，但提交标注 POST 严格返回 401；走 /api/auth/cas/login 跳 CAS 服务端
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/demo/shared-access", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("未登录应允许只读浏览演示页面，实际: code=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/review-api/annotations", strings.NewReader(`{"comment":"test"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录提交标注必须返回 401，实际: code=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/cas/login?next=%2Fdemo%2Fshared-access", nil))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "https://cas.srun.com:6780/login?service=https%3A%2F%2Fanti-proxy.demo.srun.com%2Fapi%2Fauth%2Fcas%2Fcallback") {
		t.Fatalf("CAS 登录发起路由跳转异常: code=%d loc=%s", rec.Code, rec.Header().Get("Location"))
	}
	nextCookies := rec.Result().Cookies()

	// 验收 2：无效票据不能登录且返回错误页
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/cas/callback?ticket=ST-invalid", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "INVALID_TICKET") {
		t.Fatalf("无效票据应返回 401 错误页，实际: code=%d", rec.Code)
	}

	// 验收 3 & 5：合法票据验票成功、建立登录态并跳回原始页面且地址栏无 ticket
	cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/cas/callback?ticket=ST-valid-123", nil)
	for _, c := range nextCookies {
		cbReq.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, cbReq)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/demo/shared-access" {
		t.Fatalf("验票后应跳回原路径且不带 ticket，实际: code=%d loc=%s", rec.Code, rec.Header().Get("Location"))
	}
	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatalf("未签发持久化会话 Cookie")
	}

	// 验收 6：重启服务实例后，携带 Cookie 刷新仍保持已登录并保留解析出的中文姓名
	handler2, err := BuildPortalHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	meReq := httptest.NewRequest(http.MethodGet, "/review-api/me", nil)
	meReq.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	handler2.ServeHTTP(rec, meReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "袁通") || !strings.Contains(rec.Body.String(), `"is_admin":true`) {
		t.Fatalf("重启后持久化会话验证失败: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 验收 7：直接从 CAS 平台点击应用（无前置 next cookie）一步进入已登录态回 "/"
	rec = httptest.NewRecorder()
	handler2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/cas/callback?ticket=ST-valid-123", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("从 CAS 平台直达应跳回根路径，实际: code=%d loc=%s", rec.Code, rec.Header().Get("Location"))
	}

	// 验收 8：退出登录清理本地会话并跳 CAS 统一登出
	rec = httptest.NewRecorder()
	handler2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logout", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://cas.srun.com:6780/logout") {
		t.Fatalf("退出登录应跳转 CAS logout，实际: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDingTalkNotifierSignatureAndPayload(t *testing.T) {
	var gotTimestamp, gotSign, gotBody string
	mockDT := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTimestamp = r.URL.Query().Get("timestamp")
		gotSign = r.URL.Query().Get("sign")
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		gotBody = buf.String()
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer mockDT.Close()

	n := NewDingTalkNotifier(mockDT.URL+"?access_token=demo", "SEC_test_secret", "https://anti-proxy.demo.srun.com")
	err := n.SendAnnotation(Annotation{
		ID:         "ann_999",
		RoutePath:  "/shared-access",
		PageTitle:  "共享上网监测与处置",
		Category:   "术语看不懂",
		TargetText: "关联终端下界",
		Comment:    "建议改成更通俗的表述",
		AuthorName: "毛亮",
	})
	if err != nil {
		t.Fatalf("发送失败: %v", err)
	}
	if gotTimestamp == "" || gotSign == "" {
		t.Fatalf("缺少钉钉加签参数: ts=%s sign=%s", gotTimestamp, gotSign)
	}
	if !strings.Contains(gotBody, "毛亮") || !strings.Contains(gotBody, "review-pin=ann_999") {
		t.Fatalf("钉钉消息内容不符合预期: %s", gotBody)
	}
}
