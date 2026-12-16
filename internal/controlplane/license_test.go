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

	// 1. 未激活时全站检测、记录、报表与部署配置接口均放行（不返回 402）
	allowedPaths := []string{
		"/api/v1/session",
		"/api/v1/license",
		"/api/v1/system/status",
		"/api/v1/overview",
		"/api/v1/shared-access/observations",
		"/api/v1/devices",
		"/api/v1/policy-decisions",
		"/api/v1/policy-executions",
		"/api/v1/actions",
		"/api/v1/ai-relay/usages",
		"/api/v1/behavior-anomalies",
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
			t.Fatalf("expected %s to remain readable when unlicensed, got 402: %s", path, w.Body.String())
		}
	}

	// 2. 仅策略执行与动作处置写接口必须被 402 阻断
	blockedMutations := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/actions/execute"},
		{http.MethodPost, "/actions/a1/revoke"},
		{http.MethodPost, "/policy-executions/e1/approve"},
		{http.MethodPost, "/policy-executions/e1/execute"},
		{http.MethodPost, "/notifications/outbox/n1/retry"},
		{http.MethodPost, "/behavior-reports/outbox/r1/retry"},
		{http.MethodPost, "/shared-access/reviews/rev-1/disconnect"},
		{http.MethodPost, "/shared-access/reviews/rev-1/disconnect-preview"},
	}
	for _, tc := range blockedMutations {
		if licenseGateAllowedPath(tc.method, tc.path) {
			t.Fatalf("%s %s must be blocked by license gate", tc.method, tc.path)
		}
	}
	// 部署期连接器测试、认证对接与策略预配置写接口保持放行
	allowedMutations := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/actions/connectors"},
		{http.MethodPost, "/actions/connectors/c1/test"},
		{http.MethodPost, "/integrations/srun4k"},
		{http.MethodPost, "/integrations/srun4k/c1/test"},
		{http.MethodPost, "/policies"},
		{http.MethodPut, "/policies/p1"},
		{http.MethodPost, "/policies/p1/simulate"},
		{http.MethodPost, "/behavior-anomalies/scan"},
	}
	for _, tc := range allowedMutations {
		if !licenseGateAllowedPath(tc.method, tc.path) {
			t.Fatalf("%s %s must remain allowed when unlicensed", tc.method, tc.path)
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

	// 4. 激活后 isLicenseBlocked 立即解除
	if srv.isLicenseBlocked() {
		t.Fatal("expected license to be unblocked immediately after valid activation")
	}
}
