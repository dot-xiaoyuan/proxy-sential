package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"flag"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

//go:embed static/*
var embeddedStatic embed.FS

type PortalConfig struct {
	ListenAddr         string
	WebsiteDir         string
	DemoDir            string
	SnapshotPath       string
	DataFile           string
	AuthMode           string
	CASBaseURL         string
	CASValidateBaseURL string
	AppBaseURL         string
	CASLoginPath       string
	CASCallbackPath    string
	SessionSecret      string
	DingTalkWebhookURL string
	DingTalkSecret     string
	Admins             string
	DevUser            string
	DevName            string
}

func main() {
	cfg := PortalConfig{}
	flag.StringVar(&cfg.ListenAddr, "listen", envOrDefault("REVIEW_PORTAL_LISTEN", ":18880"), "监听地址")
	flag.StringVar(&cfg.WebsiteDir, "website-dir", envOrDefault("REVIEW_PORTAL_WEBSITE_DIR", "website"), "官网静态文件目录")
	flag.StringVar(&cfg.DemoDir, "demo-dir", envOrDefault("REVIEW_PORTAL_DEMO_DIR", "frontend/dist-demo"), "演示版前端产物目录（使用 VITE_BASE_PATH=/demo/ 构建）")
	flag.StringVar(&cfg.SnapshotPath, "snapshot", envOrDefault("REVIEW_PORTAL_SNAPSHOT", "tools/review-portal/data/snapshot.json"), "184 脱敏快照 JSON 路径")
	flag.StringVar(&cfg.DataFile, "data-file", envOrDefault("REVIEW_PORTAL_DATA_FILE", "tools/review-portal/data/annotations.json"), "标注持久化 JSON 文件路径")
	flag.StringVar(&cfg.AuthMode, "auth-mode", envOrDefault("REVIEW_PORTAL_AUTH_MODE", "dev"), "鉴权模式：dev（本地调试免登）或 cas（钉钉标准 CAS）")
	flag.StringVar(&cfg.CASBaseURL, "cas-base-url", envOrDefault("CAS_BASE_URL", envOrDefault("REVIEW_PORTAL_CAS_BASE_URL", "https://cas.srun.com:6780")), "标准 CAS 服务地址（浏览器跳转用）")
	flag.StringVar(&cfg.CASValidateBaseURL, "cas-validate-base-url", envOrDefault("CAS_VALIDATE_BASE_URL", ""), "服务端校验 ticket 地址（默认同 CAS_BASE_URL，同机可配 http://127.0.0.1:8081）")
	flag.StringVar(&cfg.AppBaseURL, "app-base-url", envOrDefault("APP_BASE_URL", "https://anti-proxy.demo.srun.com"), "当前应用主地址")
	flag.StringVar(&cfg.CASLoginPath, "cas-login-path", envOrDefault("CAS_LOGIN_PATH", "/api/auth/cas/login"), "CAS 登录发起路由")
	flag.StringVar(&cfg.CASCallbackPath, "cas-callback-path", envOrDefault("CAS_CALLBACK_PATH", "/api/auth/cas/callback"), "CAS 回调路由")
	flag.StringVar(&cfg.SessionSecret, "session-secret", envOrDefault("REVIEW_PORTAL_SESSION_SECRET", ""), "会话签名密钥（留空自动持久化到数据目录）")
	flag.StringVar(&cfg.DingTalkWebhookURL, "dingtalk-webhook", envOrDefault("DINGTALK_WEBHOOK_URL", ""), "钉钉自定义机器人 Webhook 地址")
	flag.StringVar(&cfg.DingTalkSecret, "dingtalk-secret", envOrDefault("DINGTALK_SECRET", ""), "钉钉自定义机器人加签密钥（SEC...）")
	flag.StringVar(&cfg.Admins, "admins", envOrDefault("REVIEW_PORTAL_ADMINS", "yuantong"), "管理员用户名列表（逗号分隔）")
	flag.StringVar(&cfg.DevUser, "dev-user", envOrDefault("REVIEW_PORTAL_DEV_USER", "yuantong"), "dev 模式默认用户名")
	flag.StringVar(&cfg.DevName, "dev-name", envOrDefault("REVIEW_PORTAL_DEV_NAME", "本地演示管理员"), "dev 模式默认显示姓名")
	flag.Parse()

	handler, err := BuildPortalHandler(cfg)
	if err != nil {
		log.Fatalf("初始化评审标注门户失败: %v", err)
	}
	log.Printf("Proxy Sentinel 官网 + 在线标注门户已启动: http://127.0.0.1%s (auth=%s)", cfg.ListenAddr, cfg.AuthMode)
	if err := http.ListenAndServe(cfg.ListenAddr, handler); err != nil {
		log.Fatalf("服务退出: %v", err)
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func BuildPortalHandler(cfg PortalConfig) (http.Handler, error) {
	annotations, err := NewAnnotationStore(cfg.DataFile)
	if err != nil {
		return nil, err
	}
	snapshots := NewSnapshotStore(cfg.SnapshotPath)
	notifier := NewDingTalkNotifier(cfg.DingTalkWebhookURL, cfg.DingTalkSecret, cfg.AppBaseURL)
	auth, err := NewAuthManager(AuthConfig{
		Mode:               cfg.AuthMode,
		CASBaseURL:         cfg.CASBaseURL,
		CASValidateBaseURL: cfg.CASValidateBaseURL,
		AppBaseURL:         cfg.AppBaseURL,
		CASLoginPath:       cfg.CASLoginPath,
		CASCallbackPath:    cfg.CASCallbackPath,
		SessionSecret:      cfg.SessionSecret,
		DataDir:            filepath.Dir(cfg.DataFile),
		Admins:             strings.Split(cfg.Admins, ","),
		DevUser:            cfg.DevUser,
		DevName:            cfg.DevName,
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()

	// 1. 标准 Srun CAS 登录、回调、登录引导页与登出
	mux.HandleFunc(auth.cfg.CASLoginPath, auth.HandleCASLogin)
	mux.HandleFunc(auth.cfg.CASCallbackPath, auth.HandleCASCallback)
	mux.HandleFunc("/login", auth.HandleLoginPage)
	mux.HandleFunc("/logout", auth.HandleLogout)
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(cfg.WebsiteDir, "favicon.svg"))
	})

	// 2. 内嵌的标注悬浮层脚本与样式
	staticSub, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		return nil, err
	}
	mux.Handle("/review-assets/", http.StripPrefix("/review-assets/", http.FileServer(http.FS(staticSub))))

	// 3. 优化进度看板页（免登只读查看，管理员改状态需 CAS 登录）
	mux.HandleFunc("/progress", func(w http.ResponseWriter, r *http.Request) {
		raw, err := embeddedStatic.ReadFile("static/progress.html")
		if err != nil {
			http.Error(w, "progress page missing", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(raw)
	})

	// 4. 评审与标注 API（读取公开，新增/修改/删除标注严格要求 CAS 登录）
	mux.HandleFunc("/review-api/dev-login", auth.HandleDevSwitch)
	mux.HandleFunc("/review-api/me", func(w http.ResponseWriter, r *http.Request) {
		user := auth.CurrentUser(r)
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": user != nil,
			"user":          user,
			"auth_mode":     auth.cfg.Mode,
			"login_url":     auth.cfg.CASLoginPath,
			"snapshot":      snapshots.MetaInfo(),
		})
	})
	mux.HandleFunc("/review-api/annotations", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			items, summary := annotations.List(q.Get("route_path"), q.Get("status"), q.Get("author"))
			writeJSON(w, http.StatusOK, map[string]any{
				"items":   items,
				"summary": summary,
			})
		case http.MethodPost:
			user := auth.CurrentUser(r)
			if user == nil {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"error":     "请先使用 Srun CAS 登录后再提交标注",
					"login_url": auth.cfg.CASLoginPath,
				})
				return
			}
			var req Annotation
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
				return
			}
			req.Comment = strings.TrimSpace(req.Comment)
			if req.Comment == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请填写标注意见"})
				return
			}
			if req.RoutePath == "" {
				req.RoutePath = "/overview"
			}
			req.AuthorUsername = user.Username
			req.AuthorName = user.DisplayName
			req.Status = "open"
			created, err := annotations.Create(req)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			notifier.NotifyNewAnnotation(created)
			writeJSON(w, http.StatusCreated, created)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	})
	mux.Handle("/review-api/annotations/", auth.RequireAuth(true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := auth.CurrentUser(r)
		id := strings.TrimPrefix(r.URL.Path, "/review-api/annotations/")
		if id == "" || strings.Contains(id, "/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "标注不存在"})
			return
		}
		switch r.Method {
		case http.MethodPatch:
			var patch struct {
				Comment        *string `json:"comment"`
				Category       *string `json:"category"`
				Status         *string `json:"status"`
				ResolutionNote *string `json:"resolution_note"`
			}
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "无效的更新请求"})
				return
			}
			updated, code, err := annotations.Update(id, *user, patch)
			if err != nil {
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, updated)
		case http.MethodDelete:
			code, err := annotations.Delete(id, *user)
			if err != nil {
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	})))
	mux.HandleFunc("/review-api/export", func(w http.ResponseWriter, r *http.Request) {
		format := strings.ToLower(r.URL.Query().Get("format"))
		if format == "json" {
			items, summary := annotations.List("", "all", "")
			w.Header().Set("Content-Disposition", `attachment; filename="proxy-sentinel-annotations.json"`)
			writeJSON(w, http.StatusOK, map[string]any{"summary": summary, "items": items})
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="proxy-sentinel-annotations.md"`)
		_, _ = w.Write([]byte(annotations.ExportMarkdown()))
	})

	// 5. 演示版只读脱敏业务 API 回放（免登可看，写请求全部拦截）
	mux.Handle("/api/v1/", snapshots.ServeAPI(auth))

	// 6. 演示版前端 SPA（/demo/*，免登可浏览，点击“开始标注”时触发 CAS 登录）
	mux.HandleFunc("/demo", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/demo/", http.StatusFound)
	})
	mux.Handle("/demo/", serveDemoSPA(cfg.DemoDir))

	// 7. 官网静态页面（公开可读）
	mux.Handle("/", http.FileServer(http.Dir(cfg.WebsiteDir)))

	return mux, nil
}

func serveDemoSPA(demoDir string) http.Handler {
	const injection = "\n<link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\n<link rel=\"stylesheet\" href=\"/review-assets/review-overlay.css\">\n<script defer src=\"/review-assets/review-overlay.js\"></script>\n"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/demo/")
		rel = filepath.Clean("/" + rel)
		rel = strings.TrimPrefix(rel, "/")

		if rel != "" && rel != "index.html" {
			candidate := filepath.Join(demoDir, filepath.FromSlash(rel))
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				if ct := mime.TypeByExtension(filepath.Ext(candidate)); ct != "" {
					w.Header().Set("Content-Type", ct)
				}
				http.ServeFile(w, r, candidate)
				return
			}
		}

		indexPath := filepath.Join(demoDir, "index.html")
		raw, err := os.ReadFile(indexPath)
		if err != nil {
			http.Error(w, "演示前端尚未构建，请先在 frontend/ 执行 VITE_BASE_PATH=/demo/ pnpm build --outDir dist-demo", http.StatusServiceUnavailable)
			return
		}
		if idx := bytes.LastIndex(raw, []byte("</body>")); idx >= 0 {
			var out bytes.Buffer
			out.Write(raw[:idx])
			out.WriteString(injection)
			out.Write(raw[idx:])
			raw = out.Bytes()
		} else {
			raw = append(raw, []byte(injection)...)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(raw)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
