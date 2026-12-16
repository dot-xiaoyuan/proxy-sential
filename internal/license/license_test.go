package license

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 文档提供的示例授权码（对应 DefaultPublicKeyPEM，iss=srun-test，aud=rrqewr，exp=1748361599）。
const docSampleRSALicense = "Nbdl8lrVoQRXy+Cqk8jwhI9n07xAQ2m9S3POp4wK4lWj/aDFXbYAQmVx3/J+v1LXA6RhWUwvST/kglwTri1HD7e1lj132z11Tg9Yf1Xz+SgG1j3eN6+xpWo8HuftUb2RKH28l1+Mtzvk+UalVuyOifLQpE8hJaoSfO1FiQXrJ9b/F31Ljcv4BLFBbIQu+KdmsX3zgpw8eRXWz+CMtW42ywnVSxIgWv9bKEhgqRrFFLO+NHPaHPyh24UGQsV1qb4iYaF9apuovoyY8kc8S44foQtW/NxxIFHuK51nHzxmBT7EzaTqwlU5OXsAFsMeKHPd4loIRpAisFP4mAHOVyloUg=="

// signTestRSALicense 使用私钥执行与 OpenSSL openssl_private_encrypt 一致的 PKCS#1 v1.5 type 1 加密，供单测生成授权码。
func signTestRSALicense(t *testing.T, priv *rsa.PrivateKey, claims Claims) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	k := priv.Size()
	maxChunk := k - 11
	var cipherAll []byte
	for offset := 0; offset < len(payload); offset += maxChunk {
		end := offset + maxChunk
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[offset:end]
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
		cipherAll = append(cipherAll, block...)
	}
	return base64.StdEncoding.EncodeToString(cipherAll)
}

func generateTestKeyPair(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pub: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	return priv, pubPEM
}

func TestDecryptDocSampleRSALicense(t *testing.T) {
	pub, err := ParseRSAPublicKey(DefaultPublicKeyPEM)
	if err != nil {
		t.Fatalf("parse default public key: %v", err)
	}
	// 文档示例到期时间 1748361599 (2025-05-27 15:59:59 UTC)，用其之前的时间验证通过
	beforeExp := time.Unix(1748000000, 0).UTC()
	claims, err := VerifyRSALicense(pub, docSampleRSALicense, "srun-test", "rrqewr", beforeExp)
	if err != nil {
		t.Fatalf("verify doc sample license failed: %v", err)
	}
	if claims.Issuer != "srun-test" || claims.Audience != "rrqewr" || claims.Subject != "test" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.ExpiresAt != 1748361599 || claims.IssuedAt != 1747722297 {
		t.Fatalf("unexpected timestamps: %+v", claims)
	}
	dx, ok := claims.Ext["dx"].([]any)
	if !ok || len(dx) != 2 || dx[0] != "1" || dx[1] != "2" {
		t.Fatalf("unexpected ext: %+v", claims.Ext)
	}

	// 验证超过到期时间应返回 ErrExpired
	afterExp := time.Unix(1748361600, 0).UTC()
	if _, err := VerifyRSALicense(pub, docSampleRSALicense, "srun-test", "rrqewr", afterExp); err == nil {
		t.Fatal("expected expired error")
	}
}

func TestVerifyGenericLicenseAndPermanent(t *testing.T) {
	// 文档通用算法示例
	now := time.Date(2023, 11, 20, 12, 0, 0, 0, time.Local)
	claims, err := VerifyGenericLicense("cf604c25-eb9b-53eb-a9f0-fe1410231127", "abcdefg", "srun-test", "123456", now)
	if err != nil {
		t.Fatalf("verify doc generic license failed: %v", err)
	}
	if claims.Permanent() {
		t.Fatal("expected non-permanent license")
	}

	// 永久有效 000000
	sum := md5.Sum([]byte("123456:srun-dpi:000000:my-salt"))
	permCode := hex.EncodeToString(sum[:])[:26] + "000000"
	permClaims, err := VerifyGenericLicense(permCode, "my-salt", "srun-dpi", "123456", time.Now())
	if err != nil {
		t.Fatalf("verify permanent generic license failed: %v", err)
	}
	if !permClaims.Permanent() {
		t.Fatal("expected permanent license")
	}
}

func TestManagerLifecycleAndClockGuard(t *testing.T) {
	priv, pubPEM := generateTestKeyPair(t)
	stateDir := t.TempDir()
	current := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	mgr, err := NewManager(context.Background(), Config{
		Project:           "srun-dpi",
		MachineIDOverride: "03000200-0400-0500-0006-000700080009",
		PublicKeyPEM:      pubPEM,
		StateDir:          stateDir,
		Enforce:           true,
		BuildUnix:         current.Add(-24 * time.Hour).Unix(),
		Now:               func() time.Time { return current },
	})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	// 初始未激活：必须阻断
	st := mgr.Status()
	if st.Valid || !st.Blocked || st.State != StateMissing {
		t.Fatalf("expected missing & blocked, got %+v", st)
	}
	if !strings.HasPrefix(st.QRURL, "https://applink.dingtalk.com/page/link?url=") {
		t.Fatalf("unexpected qr url: %s", st.QRURL)
	}

	// 激活 10 天后到期的授权 -> 应进入 expiring_soon 预警但不阻断
	code := signTestRSALicense(t, priv, Claims{
		Issuer:    "srun-dpi",
		Audience:  "03000200-0400-0500-0006-000700080009",
		Subject:   "prod",
		IssuedAt:  current.Unix(),
		ExpiresAt: current.Add(10 * 24 * time.Hour).Unix(),
		Ext:       map[string]any{"max_users": 50000},
	})
	st, err = mgr.Activate(context.Background(), code, "admin")
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if !st.Valid || st.Blocked || st.State != StateExpiringSoon || !st.Warning || st.DaysRemaining == nil || *st.DaysRemaining != 10 {
		t.Fatalf("expected expiring_soon valid state, got %+v", st)
	}

	// 模拟系统时间回拨 2 小时 -> 应触发时钟篡改阻断
	current = current.Add(-2 * time.Hour)
	st = mgr.TickClock(context.Background())
	if st.Valid || !st.Blocked || st.State != StateClockTampered || st.ClockStatus != ClockRollback {
		t.Fatalf("expected clock rollback block, got %+v", st)
	}

	// 恢复时钟并测试删除本地时间标记文件 -> 应触发 tampered 阻断
	current = current.Add(3 * time.Hour)
	_ = mgr.TickClock(context.Background())
	if err := os.Remove(filepath.Join(stateDir, "license-clock.stamp")); err != nil {
		t.Fatalf("remove clock stamp: %v", err)
	}
	st = mgr.TickClock(context.Background())
	if st.Valid || !st.Blocked || st.State != StateClockTampered || st.ClockStatus != ClockTampered {
		t.Fatalf("expected clock tampered block on deleted stamp, got %+v", st)
	}
}

func TestManagerOnlineSyncAndRevocation(t *testing.T) {
	priv, pubPEM := generateTestKeyPair(t)
	stateDir := t.TempDir()
	current := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	validCode := signTestRSALicense(t, priv, Claims{
		Issuer:    "srun-dpi",
		Audience:  "machine-abc",
		Subject:   "prod",
		IssuedAt:  current.Unix(),
		ExpiresAt: 0, // 永久授权
	})

	mode := "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("project") != "srun-dpi" || r.URL.Query().Get("machine_id") != "machine-abc" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "ok":
			_ = json.NewEncoder(w).Encode(OnlineQueryResponse{
				Status: 0,
				Msg:    "授权有效",
				Data: &OnlineQueryData{
					Project:     "srun-dpi",
					MachineID:   "machine-abc",
					LicenseCode: validCode,
					LicenseType: "prod",
					ServerTime:  current.Unix(),
				},
			})
		case "revoked":
			_ = json.NewEncoder(w).Encode(OnlineQueryResponse{
				Status: 1,
				Msg:    "授权已被管理员撤销",
				Data: &OnlineQueryData{
					Project:    "srun-dpi",
					MachineID:  "machine-abc",
					ServerTime: current.Add(time.Minute).Unix(),
				},
			})
		}
	}))
	defer srv.Close()

	mgr, err := NewManager(context.Background(), Config{
		Project:            "srun-dpi",
		MachineIDOverride:  "machine-abc",
		PublicKeyPEM:       pubPEM,
		StateDir:           stateDir,
		Enforce:            true,
		OnlineCheckEnabled: true,
		OnlineEndpoint:     srv.URL,
		Now:                func() time.Time { return current },
	})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	// 1. 在线拉取激活永久授权
	st, err := mgr.SyncOnline(context.Background(), "admin")
	if err != nil {
		t.Fatalf("sync online ok: %v", err)
	}
	if !st.Valid || st.Blocked || !st.Permanent || st.State != StateValid {
		t.Fatalf("expected valid permanent license, got %+v", st)
	}

	// 2. 服务端撤销 -> 立即阻断
	mode = "revoked"
	st, err = mgr.SyncOnline(context.Background(), "cron")
	if err != nil {
		t.Fatalf("sync online revoked: %v", err)
	}
	if st.Valid || !st.Blocked || st.State != StateRevoked {
		t.Fatalf("expected revoked blocked state, got %+v", st)
	}

	// 3. 即使重启并断网，撤销状态持久化依然生效
	srv.Close()
	mgr2, err := NewManager(context.Background(), Config{
		Project:            "srun-dpi",
		MachineIDOverride:  "machine-abc",
		PublicKeyPEM:       pubPEM,
		StateDir:           stateDir,
		Enforce:            true,
		OnlineCheckEnabled: true,
		OnlineEndpoint:     srv.URL,
		Now:                func() time.Time { return current.Add(2 * time.Minute) },
	})
	if err != nil {
		t.Fatalf("reload manager: %v", err)
	}
	st2 := mgr2.Status()
	if st2.Valid || !st2.Blocked || st2.State != StateRevoked {
		t.Fatalf("expected persisted revoked state, got %+v", st2)
	}
}

func TestFormatClockStampMatchesDoc(t *testing.T) {
	// 文档示例：md5('1717487962.abcdefg') == a06de98fc28e45bf38a9a5f27630cd03
	got := FormatClockStamp(1717487962, "abcdefg")
	want := "1717487962.a06de98fc28e45bf38a9a5f27630cd03"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	ts, err := ParseClockStamp(got, "abcdefg")
	if err != nil || ts != 1717487962 {
		t.Fatalf("parse clock stamp failed: ts=%d err=%v", ts, err)
	}
}

func TestIsValidHardwareIDFiltersPlaceholderUUIDs(t *testing.T) {
	invalid := []string{
		"",
		"   ",
		"Not Settable",
		"To Be Filled By O.E.M.",
		"Default string",
		"03000200-0400-0500-0006-000700080009",
		"03000200-0400-0500-0006-000700080009\n",
		"00020003-0004-0005-0006-000700080009",
		"00000000-0000-0000-0000-000000000000",
		"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
		"11111111-1111-1111-1111-111111111111",
		"12345678-1234-1234-1234-1234567890ab",
	}
	for _, id := range invalid {
		if isValidHardwareID(id) {
			t.Fatalf("expected placeholder hardware ID %q to be rejected", id)
		}
	}
	valid := []string{
		"177b8b44a79d4853b01a1385630307ab",
		"91e1b7883c984ee4a6733535bf65ebcd",
		"550e8400-e29b-41d4-a716-446655440000",
	}
	for _, id := range valid {
		if !isValidHardwareID(id) {
			t.Fatalf("expected valid hardware ID %q to be accepted", id)
		}
	}
}

func TestNewManagerRefreshesPlaceholderMachineID(t *testing.T) {
	stateDir := t.TempDir()
	fp := &FilePersistence{Path: filepath.Join(stateDir, "license-state.json")}
	if err := fp.SaveLicenseRecord(context.Background(), Record{
		Project:   "srun-dpi",
		MachineID: "03000200-0400-0500-0006-000700080009",
	}); err != nil {
		t.Fatalf("seed placeholder record: %v", err)
	}
	mgr, err := NewManager(context.Background(), Config{
		Project:           "srun-dpi",
		MachineIDOverride: "177b8b44a79d4853b01a1385630307ab",
		StateDir:          stateDir,
		Persistence:       fp,
	})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	if st := mgr.Status(); st.MachineID != "177b8b44a79d4853b01a1385630307ab" {
		t.Fatalf("status machine_id = %q, want real machine id", st.MachineID)
	}
	reloaded, err := fp.LoadLicenseRecord(context.Background())
	if err != nil || reloaded == nil {
		t.Fatalf("reload record: %v", err)
	}
	if reloaded.MachineID != "177b8b44a79d4853b01a1385630307ab" {
		t.Fatalf("persisted machine_id = %q, want refreshed real machine id", reloaded.MachineID)
	}
}

type failingLicensePersistence struct {
	saveErr error
}

func (f *failingLicensePersistence) LoadLicenseRecord(context.Context) (*Record, error) {
	return nil, nil
}

func (f *failingLicensePersistence) SaveLicenseRecord(context.Context, Record) error {
	return f.saveErr
}

func TestActivatePersistenceFailureDoesNotMutateMemoryState(t *testing.T) {
	priv, pubPEM := generateTestKeyPair(t)
	now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	mgr, err := NewManager(context.Background(), Config{
		Project:           "srun-dpi",
		MachineIDOverride: "177b8b44a79d4853b01a1385630307ab",
		PublicKeyPEM:      pubPEM,
		StateDir:          t.TempDir(),
		Enforce:           true,
		Persistence:       &failingLicensePersistence{saveErr: errors.New("disk full")},
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	code := signTestRSALicense(t, priv, Claims{
		Issuer:    "srun-dpi",
		Audience:  "177b8b44a79d4853b01a1385630307ab",
		Subject:   "prod",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(30 * 24 * time.Hour).Unix(),
	})
	st, actErr := mgr.Activate(context.Background(), code, "admin")
	if actErr == nil {
		t.Fatal("expected persistence failure error from Activate")
	}
	if st.Valid || !st.Blocked || st.State != StateMissing {
		t.Fatalf("expected Activate failure to keep state missing/blocked, got %+v", st)
	}
	after := mgr.Status()
	if after.Valid || !after.Blocked || after.State != StateMissing {
		t.Fatalf("memory state mutated after persistence failure: %+v", after)
	}
}
