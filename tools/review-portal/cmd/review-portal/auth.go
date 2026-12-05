package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "review_portal_session"
	casNextCookieName = "review_cas_next"
	sessionTTL        = 7 * 24 * time.Hour
)

// ReviewUser 表示当前登录到评审与标注门户的用户身份。
type ReviewUser struct {
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name"`
	Email       string   `json:"email,omitempty"`
	Mobile      string   `json:"mobile,omitempty"`
	Avatar      string   `json:"avatar,omitempty"`
	Role        string   `json:"role,omitempty"`
	Department  string   `json:"department,omitempty"`
	Departments []string `json:"departments,omitempty"`
	JobRole     string   `json:"job_role,omitempty"`
	IsAdmin     bool     `json:"is_admin"`
	AuthSource  string   `json:"auth_source"`
	LastLoginAt string   `json:"last_login_at,omitempty"`
}

type sessionPayload struct {
	User      ReviewUser `json:"user"`
	ExpiresAt int64      `json:"exp"`
}

// AuthConfig 包含标准 Srun CAS 与应用路由配置。
type AuthConfig struct {
	Mode               string // "dev" 或 "cas"
	CASBaseURL         string // 浏览器跳转用，如 https://cas.srun.com:6780
	CASValidateBaseURL string // 服务端验票用，默认等于 CASBaseURL（同机内网可配 http://127.0.0.1:8081）
	AppBaseURL         string // 应用主地址，如 https://anti-proxy.demo.srun.com
	CASLoginPath       string // 默认 /api/auth/cas/login
	CASCallbackPath    string // 默认 /api/auth/cas/callback
	SessionSecret      string // 可选；留空时自动持久化到 dataDir/.session_secret
	DataDir            string // 用于存放 users.json 与 .session_secret
	Admins             []string
	DevUser            string
	DevName            string
	InsecureCAS        bool
}

// AuthManager 负责标准 CAS 验票、本地用户创建/更新与签名会话持久化。
type AuthManager struct {
	cfg           AuthConfig
	admins        map[string]bool
	defaultUser   ReviewUser
	sessionSecret []byte
	httpClient    *http.Client

	mu    sync.RWMutex
	users map[string]ReviewUser
}

func NewAuthManager(cfg AuthConfig) (*AuthManager, error) {
	if cfg.Mode == "" {
		cfg.Mode = "dev"
	}
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	cfg.CASBaseURL = strings.TrimRight(strings.TrimSpace(cfg.CASBaseURL), "/")
	cfg.CASValidateBaseURL = strings.TrimRight(strings.TrimSpace(cfg.CASValidateBaseURL), "/")
	if cfg.CASValidateBaseURL == "" {
		cfg.CASValidateBaseURL = cfg.CASBaseURL
	}
	cfg.AppBaseURL = strings.TrimRight(strings.TrimSpace(cfg.AppBaseURL), "/")
	if cfg.CASLoginPath == "" {
		cfg.CASLoginPath = "/api/auth/cas/login"
	}
	if cfg.CASCallbackPath == "" {
		cfg.CASCallbackPath = "/api/auth/cas/callback"
	}
	if cfg.DevUser == "" {
		cfg.DevUser = "yuantong"
	}
	if cfg.DevName == "" {
		cfg.DevName = "本地演示管理员"
	}

	admins := make(map[string]bool, len(cfg.Admins))
	for _, a := range cfg.Admins {
		a = strings.TrimSpace(a)
		if a != "" {
			admins[strings.ToLower(a)] = true
		}
	}

	secret, err := loadOrCreateSessionSecret(cfg.SessionSecret, cfg.DataDir)
	if err != nil {
		return nil, err
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.InsecureCAS {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	m := &AuthManager{
		cfg:           cfg,
		admins:        admins,
		sessionSecret: secret,
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
		},
		defaultUser: ReviewUser{
			Username:    cfg.DevUser,
			DisplayName: cfg.DevName,
			IsAdmin:     len(admins) == 0 || admins[strings.ToLower(cfg.DevUser)],
			AuthSource:  "dev",
		},
		users: make(map[string]ReviewUser),
	}
	_ = m.loadUsers()
	return m, nil
}

func loadOrCreateSessionSecret(explicit, dataDir string) ([]byte, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return []byte(s), nil
	}
	if dataDir != "" {
		secretPath := filepath.Join(dataDir, ".session_secret")
		if raw, err := os.ReadFile(secretPath); err == nil && len(strings.TrimSpace(string(raw))) >= 16 {
			return []byte(strings.TrimSpace(string(raw))), nil
		}
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		hexSecret := hex.EncodeToString(buf)
		if err := os.MkdirAll(dataDir, 0o755); err == nil {
			_ = os.WriteFile(secretPath, []byte(hexSecret), 0o600)
		}
		return []byte(hexSecret), nil
	}
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return buf, nil
}

func (a *AuthManager) usersFilePath() string {
	if a.cfg.DataDir == "" {
		return ""
	}
	return filepath.Join(a.cfg.DataDir, "users.json")
}

func (a *AuthManager) loadUsers() error {
	p := a.usersFilePath()
	if p == "" {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	var m map[string]ReviewUser
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	a.mu.Lock()
	a.users = m
	a.mu.Unlock()
	return nil
}

func (a *AuthManager) upsertUser(u ReviewUser) ReviewUser {
	u.IsAdmin = a.isAdmin(u.Username, u.Role)
	u.LastLoginAt = time.Now().Format(time.RFC3339)

	a.mu.Lock()
	a.users[u.Username] = u
	p := a.usersFilePath()
	if p != "" {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err == nil {
			if data, err := json.MarshalIndent(a.users, "", "  "); err == nil {
				tmp := p + ".tmp"
				if os.WriteFile(tmp, data, 0o644) == nil {
					_ = os.Rename(tmp, p)
				}
			}
		}
	}
	a.mu.Unlock()
	return u
}

func (a *AuthManager) isAdmin(username, casRole string) bool {
	if len(a.admins) == 0 && a.cfg.Mode == "dev" {
		return true
	}
	if a.admins[strings.ToLower(strings.TrimSpace(username))] {
		return true
	}
	r := strings.ToLower(strings.TrimSpace(casRole))
	return r == "admin" || r == "superadmin"
}

func (a *AuthManager) serviceURL(r *http.Request) string {
	base := a.cfg.AppBaseURL
	if base == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	return strings.TrimRight(base, "/") + a.cfg.CASCallbackPath
}

func (a *AuthManager) isSecureRequest(r *http.Request) bool {
	if strings.HasPrefix(strings.ToLower(a.cfg.AppBaseURL), "https://") {
		return true
	}
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func sanitizeNextPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/"
	}
	// 仅允许站内相对路径，防止开放重定向
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "/"
	}
	return raw
}

func (a *AuthManager) signSession(u ReviewUser) (string, error) {
	payload := sessionPayload{
		User:      u,
		ExpiresAt: time.Now().Add(sessionTTL).Unix(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, a.sessionSecret)
	_, _ = mac.Write([]byte(encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + sig, nil
}

func (a *AuthManager) verifySession(token string) (*ReviewUser, bool) {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return nil, false
	}
	mac := hmac.New(sha256.New, a.sessionSecret)
	_, _ = mac.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[1]), []byte(expectedSig)) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	var payload sessionPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, false
	}
	if time.Now().Unix() > payload.ExpiresAt || payload.User.Username == "" {
		return nil, false
	}
	payload.User.IsAdmin = a.isAdmin(payload.User.Username, payload.User.Role)
	return &payload.User, true
}

func (a *AuthManager) issueSession(w http.ResponseWriter, r *http.Request, user ReviewUser) error {
	token, err := a.signSession(user)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(sessionTTL),
	})
	return nil
}

// CurrentUser 解析当前请求的用户身份；未登录返回 nil。
func (a *AuthManager) CurrentUser(r *http.Request) *ReviewUser {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if u, ok := a.verifySession(c.Value); ok {
			return u
		}
	}
	if a.cfg.Mode == "dev" {
		u := a.defaultUser
		return &u
	}
	return nil
}

// RequireAuth 保护需要登录的页面或接口。
func (a *AuthManager) RequireAuth(isAPI bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user := a.CurrentUser(r); user != nil {
			next.ServeHTTP(w, r)
			return
		}
		loginPath := a.cfg.CASLoginPath + "?next=" + url.QueryEscape(sanitizeNextPath(r.URL.RequestURI()))
		if isAPI {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":     "请先使用 Srun CAS 登录后再访问",
				"login_url": a.cfg.CASLoginPath,
			})
			return
		}
		http.Redirect(w, r, loginPath, http.StatusFound)
	})
}

// HandleCASLogin 对应 GET /api/auth/cas/login：保存原始目标路径并 302 跳转至 CAS 服务端。
func (a *AuthManager) HandleCASLogin(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	next := q.Get("redirect")
	if next == "" {
		next = q.Get("next")
	}
	if next == "" {
		next = q.Get("returnUrl")
	}
	next = sanitizeNextPath(next)

	http.SetCookie(w, &http.Cookie{
		Name:     casNextCookieName,
		Value:    url.QueryEscape(next),
		Path:     "/",
		HttpOnly: true,
		Secure:   a.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	if a.cfg.Mode == "dev" {
		http.Redirect(w, r, next, http.StatusFound)
		return
	}

	target := a.cfg.CASBaseURL + "/login?service=" + url.QueryEscape(a.serviceURL(r))
	http.Redirect(w, r, target, http.StatusFound)
}

// HandleCASCallback 对应 GET /api/auth/cas/callback：校验 ticket、解析 CAS XML、落盘用户并建立应用会话。
func (a *AuthManager) HandleCASCallback(w http.ResponseWriter, r *http.Request) {
	ticket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if ticket == "" {
		http.Redirect(w, r, a.cfg.CASLoginPath, http.StatusFound)
		return
	}

	service := a.serviceURL(r)
	user, err := a.validateCASTicket(service, ticket)
	if err != nil {
		a.renderCASErrorPage(w, "CAS 单点登录校验失败", err.Error())
		return
	}

	saved := a.upsertUser(*user)
	if err := a.issueSession(w, r, saved); err != nil {
		a.renderCASErrorPage(w, "建立登录会话失败", err.Error())
		return
	}

	// 读取并清除原始目标路径 Cookie，防止浏览器地址栏残留 ticket
	next := "/"
	if c, err := r.Cookie(casNextCookieName); err == nil && c.Value != "" {
		if unescaped, err := url.QueryUnescape(c.Value); err == nil {
			next = sanitizeNextPath(unescaped)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     casNextCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.isSecureRequest(r),
	})

	http.Redirect(w, r, next, http.StatusFound)
}

func (a *AuthManager) validateCASTicket(service, ticket string) (*ReviewUser, error) {
	if a.cfg.CASValidateBaseURL == "" {
		return nil, errors.New("未配置 CAS_BASE_URL")
	}
	validateURL := fmt.Sprintf("%s/serviceValidate?service=%s&ticket=%s",
		a.cfg.CASValidateBaseURL,
		url.QueryEscape(service),
		url.QueryEscape(ticket),
	)
	resp, err := a.httpClient.Get(validateURL)
	if err != nil {
		return nil, fmt.Errorf("无法连接 CAS 校验服务: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("读取 CAS 响应失败: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("CAS 服务返回异常状态码 HTTP %d", resp.StatusCode)
	}
	return parseCASServiceResponse(body)
}

// parseCASServiceResponse 解析标准 CAS 2.0/3.0 XML（兼容带或不带 cas: 命名空间前缀）。
func parseCASServiceResponse(data []byte) (*ReviewUser, error) {
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	var (
		inSuccess    bool
		inFailure    bool
		inAttributes bool
		failureCode  string
		failureMsg   string
		casUser      string
		attrs        = make(map[string][]string)
	)

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("解析 CAS XML 失败: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			local := t.Name.Local
			switch local {
			case "authenticationSuccess":
				inSuccess = true
			case "authenticationFailure":
				inFailure = true
				for _, attr := range t.Attr {
					if attr.Name.Local == "code" {
						failureCode = attr.Value
					}
				}
			case "attributes":
				if inSuccess {
					inAttributes = true
				}
			case "user":
				if inSuccess && !inAttributes {
					var val string
					if err := dec.DecodeElement(&val, &t); err == nil {
						casUser = strings.TrimSpace(val)
					}
				}
			default:
				if inAttributes {
					var val string
					if err := dec.DecodeElement(&val, &t); err == nil {
						val = strings.TrimSpace(val)
						if val != "" {
							key := strings.ToLower(local)
							attrs[key] = append(attrs[key], val)
						}
					}
				}
			}
		case xml.CharData:
			if inFailure {
				failureMsg += string(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "authenticationSuccess":
				inSuccess = false
			case "authenticationFailure":
				inFailure = false
			case "attributes":
				inAttributes = false
			}
		}
	}

	if failureCode != "" || strings.TrimSpace(failureMsg) != "" {
		msg := strings.TrimSpace(failureMsg)
		if failureCode != "" {
			return nil, fmt.Errorf("%s（%s）", msg, failureCode)
		}
		return nil, errors.New(msg)
	}
	if casUser == "" {
		return nil, errors.New("CAS 响应缺少 <cas:user> 字段")
	}

	firstAttr := func(keys ...string) string {
		for _, k := range keys {
			if vals := attrs[strings.ToLower(k)]; len(vals) > 0 && vals[0] != "" {
				return vals[0]
			}
		}
		return ""
	}

	displayName := firstAttr("name", "displayname", "realname", "cn", "nickname")
	if displayName == "" {
		displayName = casUser
	}

	return &ReviewUser{
		Username:    casUser,
		DisplayName: displayName,
		Email:       firstAttr("email", "mail"),
		Mobile:      firstAttr("mobile", "phone"),
		Avatar:      firstAttr("avatar", "avatarurl"),
		Role:        firstAttr("role"),
		Department:  firstAttr("department", "dept"),
		Departments: attrs["departments"],
		JobRole:     firstAttr("job_role", "jobrole", "title"),
		AuthSource:  "cas",
	}, nil
}

// HandleLoginPage 提供简洁登录引导页，点击「使用 Srun CAS 登录」统一走 /api/auth/cas/login。
// 若外层公网网关（如 OpenResty）将 302 Location 中的 CAS 域名剥离为相对路径 /login?service=...，
// 此处自动通过前端跳转将浏览器送往真正的 CAS_BASE_URL/login，避免自循环。
func (a *AuthManager) HandleLoginPage(w http.ResponseWriter, r *http.Request) {
	if svc := strings.TrimSpace(r.URL.Query().Get("service")); svc != "" && a.cfg.Mode == "cas" && a.cfg.CASBaseURL != "" {
		casTarget := a.cfg.CASBaseURL + "/login?service=" + url.QueryEscape(svc)
		renderClientRedirect(w, casTarget, "正在前往 Srun CAS 单点登录…")
		return
	}
	if a.CurrentUser(r) != nil {
		http.Redirect(w, r, "/demo/", http.StatusFound)
		return
	}
	next := sanitizeNextPath(r.URL.Query().Get("next"))
	loginHref := a.cfg.CASLoginPath + "?next=" + url.QueryEscape(next)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 — Proxy Sentinel 演示与标注门户</title><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f4ee;color:#181816;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;padding:24px;}
.card{max-width:440px;width:100%%;background:#fcfbf8;border:1px solid #e4e0d5;border-radius:16px;padding:36px 32px;text-align:center;box-shadow:0 18px 48px rgba(24,24,22,.08);}
h1{font-family:Georgia,"Songti SC",serif;font-weight:400;font-size:28px;margin:0 0 10px;}
p{color:#5b5952;font-size:14px;line-height:1.65;margin:0 0 26px;}
.btn{display:inline-block;padding:12px 26px;border-radius:999px;background:#181816;color:#fcfbf8;text-decoration:none;font-weight:600;font-size:14px;}
.btn:hover{background:#2f2e2a;}
.sub{display:block;margin-top:16px;color:#858279;font-size:13px;text-decoration:none;}
</style></head><body><div class="card">
<h1>Proxy Sentinel 协同标注</h1>
<p>请使用钉钉 Srun CAS 单点登录进入在线演示系统与优化进度看板，标注意见将自动关联您的姓名。</p>
<a class="btn" href="%s">使用 Srun CAS 登录</a>
<a class="sub" href="/">返回官网首页</a>
</div></body></html>`, html.EscapeString(loginHref))
}

func (a *AuthManager) renderCASErrorPage(w http.ResponseWriter, title, detail string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — Proxy Sentinel</title><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f4ee;color:#181816;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;padding:24px;}
.card{max-width:480px;width:100%%;background:#fcfbf8;border:1px solid #e4e0d5;border-radius:16px;padding:34px 30px;box-shadow:0 18px 48px rgba(24,24,22,.08);}
.tag{display:inline-block;padding:3px 10px;border-radius:999px;background:rgba(217,79,43,.1);color:#d94f2b;font-size:12px;font-weight:600;margin-bottom:12px;}
h1{font-family:Georgia,"Songti SC",serif;font-weight:400;font-size:26px;margin:0 0 10px;}
.err{background:#f6f4ee;border-left:3px solid #d94f2b;padding:10px 12px;border-radius:6px;font-size:13px;color:#5b5952;margin:0 0 24px;word-break:break-word;}
.actions{display:flex;gap:10px;flex-wrap:wrap;}
.btn{display:inline-block;padding:10px 20px;border-radius:999px;background:#181816;color:#fcfbf8;text-decoration:none;font-weight:600;font-size:13.5px;}
.btn-o{background:transparent;color:#181816;border:1px solid #cfc9bb;}
</style></head><body><div class="card">
<span class="tag">SSO 校验未通过</span>
<h1>%s</h1>
<div class="err">%s</div>
<div class="actions">
<a class="btn" href="%s">重新使用 Srun CAS 登录</a>
<a class="btn btn-o" href="/">返回官网首页</a>
</div></div></body></html>`,
		html.EscapeString(title),
		html.EscapeString(title),
		html.EscapeString(detail),
		html.EscapeString(a.cfg.CASLoginPath),
	)
}

// HandleDevSwitch 仅在 dev 模式下允许本地快速切换标注身份。
func (a *AuthManager) HandleDevSwitch(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Mode != "dev" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "仅本地调试模式支持切换演示身份"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		IsAdmin     *bool  `json:"is_admin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "无效的请求体"})
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		username = "colleague_01"
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = username
	}
	isAdmin := a.isAdmin(username, "")
	if req.IsAdmin != nil {
		isAdmin = *req.IsAdmin
	}
	user := ReviewUser{
		Username:    username,
		DisplayName: displayName,
		IsAdmin:     isAdmin,
		AuthSource:  "dev",
	}
	_ = a.issueSession(w, r, user)
	writeJSON(w, http.StatusOK, user)
}

// HandleLogout 退出登录：清理本应用签名会话 Cookie；CAS 模式下同步跳转 CAS 统一登出。
func (a *AuthManager) HandleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.isSecureRequest(r),
	})
	if a.cfg.Mode == "cas" && a.cfg.CASBaseURL != "" {
		if r.URL.Query().Get("direct") == "1" {
			http.Redirect(w, r, a.cfg.CASBaseURL+"/logout", http.StatusFound)
			return
		}
		renderClientRedirect(w, a.cfg.CASBaseURL+"/logout", "已退出本地会话，正在前往 Srun CAS 统一登出…")
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

func renderClientRedirect(w http.ResponseWriter, targetURL, hint string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	escaped := html.EscapeString(targetURL)
	jsURL, _ := json.Marshal(targetURL)
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="zh-CN"><head><meta charset="UTF-8"><meta http-equiv="refresh" content="0;url=%s"><title>%s</title></head><body style="font-family:-apple-system,sans-serif;background:#f6f4ee;color:#181816;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;"><p>%s <a href="%s" style="color:#d94f2b;">点击继续</a></p><script>window.location.replace(%s);</script></body></html>`,
		escaped, html.EscapeString(hint), html.EscapeString(hint), escaped, string(jsURL))
}
