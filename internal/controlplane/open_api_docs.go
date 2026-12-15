package controlplane

import (
	_ "embed"
	"net/http"
	"strings"
)

//go:embed open_api_docs_assets/open-api-and-mcp-guide.md
var embeddedOpenAPIGuideMarkdown string

//go:embed open_api_docs_assets/open-api-v1.openapi.yaml
var embeddedOpenAPISpecYAML string

func requestBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto == "http" || proto == "https" {
		scheme = proto
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		host = "127.0.0.1:8088"
	}
	return scheme + "://" + host
}

func (s *Server) handleOpenAPIDocs(w http.ResponseWriter, r *http.Request, path string) {
	baseURL := requestBaseURL(r)
	switch path {
	case "/open/docs/guide.md":
		body := strings.ReplaceAll(embeddedOpenAPIGuideMarkdown, "{{BASE_URL}}", baseURL)
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="proxy-sentinel-open-api-and-mcp-guide.md"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	case "/open/docs/openapi.yaml":
		body := strings.ReplaceAll(embeddedOpenAPISpecYAML, "{{BASE_URL}}", baseURL)
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="proxy-sentinel-open-api-v1.openapi.yaml"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	default:
		writeError(w, http.StatusNotFound, "not_found", "open api document not found")
	}
}
