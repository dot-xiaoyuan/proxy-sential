package controlplane

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"proxy-sentinel/internal/license"
)

func signControlPlaneLicense(t *testing.T, priv *rsa.PrivateKey, claims license.Claims) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	k := priv.Size()
	maxChunk := k - 11
	var out []byte
	for off := 0; off < len(payload); off += maxChunk {
		end := off + maxChunk
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[off:end]
		em := make([]byte, k)
		em[0] = 0x00
		em[1] = 0x01
		psLen := k - len(chunk) - 3
		for i := 0; i < psLen; i++ {
			em[2+i] = 0xFF
		}
		em[2+psLen] = 0x00
		copy(em[3+psLen:], chunk)
		m := new(big.Int).SetBytes(em)
		c := new(big.Int).Exp(m, priv.D, priv.N)
		block := make([]byte, k)
		cb := c.Bytes()
		copy(block[k-len(cb):], cb)
		out = append(out, block...)
	}
	return base64.StdEncoding.EncodeToString(out)
}

func TestLicenseGateBlocksBusinessAPIAndAllowsActivationInReadOnlyMode(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pub: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	shadowDir := t.TempDir()
	authFile := shadowDir + "/auth.json"
	if err := BootstrapAdmin(authFile, "admin", "系统管理员", "long-password-123"); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	srv, err := NewServerWithError(Options{
		ShadowDir: shadowDir,
		AuthFile:  authFile,
		ReadOnly:  true,
		License: LicenseOptions{
			Project:      "srun-dpi",
			MachineID:    "03000200-0400-0500-0006-000700080009",
			PublicKeyPEM: pubPEM,
			StateDir:     shadowDir,
			Enforce:      true,
		},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()
	handler := srv.Handler()

	// 0. 即使未激活，管理员依然可以正常登录
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "long-password-123"})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on login when license missing, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
	var session Session
	if err := json.Unmarshal(loginRec.Body.Bytes(), &session); err != nil {
		t.Fatalf("decode login session: %v", err)
	}
	cookies := loginRec.Result().Cookies()
	addAuth := func(req *http.Request) {
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if session.CSRFToken != "" {
			req.Header.Set("X-CSRF-Token", session.CSRFToken)
		}
	}

	// 1. 未激活时核心监测接口必须被 402 阻断
	blockedCases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/overview"},
		{http.MethodGet, "/api/v1/shared-access/observations"},
		{http.MethodGet, "/api/v1/devices"},
		{http.MethodGet, "/api/v1/policy-decisions"},
		{http.MethodGet, "/api/v1/policy-executions"},
		{http.MethodGet, "/api/v1/actions"},
		{http.MethodGet, "/api/v1/ai-relay/usages"},
		{http.MethodGet, "/api/v1/behavior-anomalies"},
	}
	for _, tc := range blockedCases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		addAuth(req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusPaymentRequired {
			t.Fatalf("expected 402 for %s %s when license missing, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 1.1 在非只读生产模式下，POST /actions/execute 与 POST /policies/:id/simulate 必须同样被 402 阻断
	if licenseGateAllowedPath(http.MethodPost, "/actions/execute") {
		t.Fatal("POST /actions/execute must never bypass license gate")
	}
	if licenseGateAllowedPath(http.MethodPost, "/actions/a1/revoke") {
		t.Fatal("POST /actions/:id/revoke must never bypass license gate")
	}
	if licenseGateAllowedPath(http.MethodPost, "/policies/p1/simulate") {
		t.Fatal("POST /policies/:id/simulate must never bypass license gate")
	}
	if !licenseGateAllowedPath(http.MethodPost, "/actions/connectors") || !licenseGateAllowedPath(http.MethodPost, "/actions/connectors/c1/test") {
		t.Fatal("action connector configuration and connectivity test must bypass license gate in Tier-A")
	}
	if !licenseGateAllowedPath(http.MethodPost, "/integrations/srun4k") || !licenseGateAllowedPath(http.MethodPost, "/integrations/srun4k/c1/test") {
		t.Fatal("Srun 4K integration configuration and test must bypass license gate in Tier-A")
	}
	if !licenseGateAllowedPath(http.MethodPost, "/policies") || !licenseGateAllowedPath(http.MethodPut, "/policies/p1") {
		t.Fatal("policy pre-configuration CRUD must bypass license gate in Tier-A")
	}

	// 2. 档位 A：部署期认证对接、系统运维与规则策略配置接口必须免授权放行（绝不返回 402）
	allowedPaths := []string{
		"/api/v1/session",
		"/api/v1/license",
		"/api/v1/system/status",
		"/api/v1/integrations/srun4k",
		"/api/v1/ingest/status",
		"/api/v1/actions/connectors",
		"/api/v1/users",
		"/api/v1/organization",
		"/api/v1/policies",
		"/api/v1/whitelist",
		"/api/v1/blacklist",
		"/api/v1/rules/status",
		"/api/v1/device-fingerprint-library",
		"/api/v1/audit-logs",
		"/api/v1/notifications/channels",
		"/api/v1/behavior-reports/channels",
	}
	for _, path := range allowedPaths {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		addAuth(r)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code == http.StatusPaymentRequired {
			t.Fatalf("expected %s to bypass license gate in Tier-A deployment mode, got 402: %s", path, w.Body.String())
		}
	}

	// 3. 在全局只读观察模式下，仍允许管理员激活合法 RSA 授权码
	code := signControlPlaneLicense(t, priv, license.Claims{
		Issuer:    "srun-dpi",
		Audience:  "03000200-0400-0500-0006-000700080009",
		Subject:   "prod",
		IssuedAt:  time.Now().UTC().Unix(),
		ExpiresAt: time.Now().UTC().Add(90 * 24 * time.Hour).Unix(),
		Ext:       map[string]any{"campus": "ncu"},
	})
	body, _ := json.Marshal(map[string]string{"license_code": code})
	actReq := httptest.NewRequest(http.MethodPost, "/api/v1/license/activate", bytes.NewReader(body))
	addAuth(actReq)
	actRec := httptest.NewRecorder()
	handler.ServeHTTP(actRec, actReq)
	if actRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on license activate, got %d: %s", actRec.Code, actRec.Body.String())
	}

	// 4. 激活后业务接口立即放行
	reqAfter := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	addAuth(reqAfter)
	recAfter := httptest.NewRecorder()
	handler.ServeHTTP(recAfter, reqAfter)
	if recAfter.Code == http.StatusPaymentRequired {
		t.Fatalf("expected /overview unblocked after activation, still got 402: %s", recAfter.Body.String())
	}
}
