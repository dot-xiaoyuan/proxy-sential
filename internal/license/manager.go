package license

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultWarningDays 为到期前预警天数（15 天）。
	DefaultWarningDays = 15
	// DefaultOnlineSyncInterval 为联网定时校验周期。
	DefaultOnlineSyncInterval = 6 * time.Hour
)

// State 枚举授权运行状态。
type State string

const (
	StateValid         State = "valid"
	StateExpiringSoon  State = "expiring_soon"
	StateMissing       State = "missing"
	StateExpired       State = "expired"
	StateRevoked       State = "revoked"
	StateInvalid       State = "invalid"
	StateClockTampered State = "clock_tampered"
)

// Record 为持久化存储的授权记录。
type Record struct {
	Project         string `json:"project"`
	MachineID       string `json:"machine_id"`
	LicenseCode     string `json:"license_code"`
	Algorithm       string `json:"algorithm"`
	LicenseType     string `json:"license_type"`
	Revoked         bool   `json:"revoked"`
	RevokedReason   string `json:"revoked_reason,omitempty"`
	ClockStamp      string `json:"clock_stamp,omitempty"`
	ActivatedAt     string `json:"activated_at,omitempty"`
	ActivatedBy     string `json:"activated_by,omitempty"`
	LastOnlineSync  string `json:"last_online_sync,omitempty"`
	LastOnlineState string `json:"last_online_state,omitempty"`
	LastOnlineError string `json:"last_online_error,omitempty"`
	LastServerUnix  int64  `json:"last_server_unix,omitempty"`
}

// Persistence 抽象授权状态的持久化存储（可由 PostgreSQL 或本地状态文件实现）。
type Persistence interface {
	LoadLicenseRecord(ctx context.Context) (*Record, error)
	SaveLicenseRecord(ctx context.Context, record Record) error
}

// FilePersistence 将授权记录保存在本地状态目录（无数据库或离线单测回退使用）。
type FilePersistence struct {
	Path string
}

// LoadLicenseRecord 读取本地 JSON 授权状态文件。
func (f *FilePersistence) LoadLicenseRecord(_ context.Context) (*Record, error) {
	if f == nil || strings.TrimSpace(f.Path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(f.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// SaveLicenseRecord 原子写入本地 JSON 授权状态文件。
func (f *FilePersistence) SaveLicenseRecord(_ context.Context, record Record) error {
	if f == nil || strings.TrimSpace(f.Path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.Path)
}

// Config 定义 License 管理器运行参数。
type Config struct {
	Project            string
	MachineIDOverride  string
	PublicKeyPEM       string
	LegacySalt         string
	StateDir           string
	Enforce            bool
	OnlineCheckEnabled bool
	OnlineEndpoint     string
	WarningDays        int
	ClockTolerance     time.Duration
	ClockSalt          string
	BuildUnix          int64
	Persistence        Persistence
	Now                func() time.Time
}

// Status 为向管理端、API 拦截器及健康检查暴露的授权视图。
type Status struct {
	Enforced           bool           `json:"enforced"`
	Valid              bool           `json:"valid"`
	Blocked            bool           `json:"blocked"`
	State              State          `json:"state"`
	Reason             string         `json:"reason,omitempty"`
	Project            string         `json:"project"`
	MachineID          string         `json:"machine_id"`
	MachineIDSource    string         `json:"machine_id_source"`
	Algorithm          string         `json:"algorithm,omitempty"`
	LicenseType        string         `json:"license_type,omitempty"`
	IssuedAt           string         `json:"issued_at,omitempty"`
	ExpiresAt          string         `json:"expires_at,omitempty"`
	Permanent          bool           `json:"permanent"`
	DaysRemaining      *int           `json:"days_remaining,omitempty"`
	Warning            bool           `json:"warning"`
	WarningDays        int            `json:"warning_days"`
	Ext                map[string]any `json:"ext,omitempty"`
	QRURL              string         `json:"qr_url"`
	OnlineCheckEnabled bool           `json:"online_check_enabled"`
	OnlineStatus       string         `json:"online_status"`
	LastOnlineSyncAt   string         `json:"last_online_sync_at,omitempty"`
	LastOnlineError    string         `json:"last_online_error,omitempty"`
	ActivatedAt        string         `json:"activated_at,omitempty"`
	ActivatedBy        string         `json:"activated_by,omitempty"`
	ClockStatus        ClockStatus    `json:"clock_status"`
	CheckedAt          string         `json:"checked_at"`
}

// Manager 管理本机授权状态、离线验签、在线同步/撤销与防时间回拨检查。
type Manager struct {
	mu                 sync.RWMutex
	project            string
	machineID          string
	machineIDSource    string
	pubKey             *rsa.PublicKey
	legacySalt         string
	enforce            bool
	onlineCheckEnabled bool
	warningDays        int
	persistence        Persistence
	online             *OnlineClient
	clock              *ClockGuard
	now                func() time.Time
	record             Record
}

// NewManager 初始化授权管理器并加载已有授权状态。
func NewManager(ctx context.Context, cfg Config) (*Manager, error) {
	project := strings.TrimSpace(cfg.Project)
	if project == "" {
		project = DefaultProject
	}
	pubPEM := strings.TrimSpace(cfg.PublicKeyPEM)
	if pubPEM == "" {
		pubPEM = DefaultPublicKeyPEM
	}
	pubKey, err := ParseRSAPublicKey(pubPEM)
	if err != nil {
		return nil, fmt.Errorf("初始化授权公钥失败: %w", err)
	}
	machine, err := ResolveMachineID(cfg.MachineIDOverride, cfg.StateDir)
	if err != nil {
		return nil, err
	}
	warningDays := cfg.WarningDays
	if warningDays <= 0 {
		warningDays = DefaultWarningDays
	}
	persistence := cfg.Persistence
	if persistence == nil && strings.TrimSpace(cfg.StateDir) != "" {
		persistence = &FilePersistence{Path: filepath.Join(cfg.StateDir, "license-state.json")}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	clockGuard := NewClockGuard(cfg.StateDir, cfg.ClockSalt, cfg.BuildUnix, cfg.ClockTolerance)

	mgr := &Manager{
		project:            project,
		machineID:          machine.ID,
		machineIDSource:    machine.Source,
		pubKey:             pubKey,
		legacySalt:         strings.TrimSpace(cfg.LegacySalt),
		enforce:            cfg.Enforce,
		onlineCheckEnabled: cfg.OnlineCheckEnabled,
		warningDays:        warningDays,
		persistence:        persistence,
		online:             NewOnlineClient(cfg.OnlineEndpoint),
		clock:              clockGuard,
		now:                nowFn,
		record: Record{
			Project:   project,
			MachineID: machine.ID,
		},
	}

	if persistence != nil {
		if loaded, loadErr := persistence.LoadLicenseRecord(ctx); loadErr == nil && loaded != nil {
			mgr.record = *loaded
			if mgr.record.Project == "" {
				mgr.record.Project = project
			}
			// 未激活或旧记录保存的是无效/占位主板 UUID 时，自动刷新并落库为当前真实唯一机器码。
			if mgr.record.MachineID == "" || !isValidHardwareID(mgr.record.MachineID) || strings.TrimSpace(mgr.record.LicenseCode) == "" {
				if mgr.record.MachineID != machine.ID {
					mgr.record.MachineID = machine.ID
					mgr.persistBestEffortLocked(ctx)
				}
			}
		}
	}

	// 启动时做一次时钟高水位推进
	mgr.advanceClockLocked(ctx, 0)
	return mgr, nil
}

// Status 返回当前实时评估后的授权状态。
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.evaluateLocked(m.now())
}

// IsBlocked 返回当前控制面是否应当阻断业务操作与自动处置。
func (m *Manager) IsBlocked() bool {
	st := m.Status()
	return st.Blocked
}

// TickClock 推进并持久化防回拨时间高水位（可由后台定时器调用）。
func (m *Manager) TickClock(ctx context.Context) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.advanceClockLocked(ctx, 0)
	return m.evaluateLocked(m.now())
}

// Activate 校验并激活一个新的授权码（支持 RSA 主算法及可选通用算法兼容）。
func (m *Manager) Activate(ctx context.Context, licenseCode, actor string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	trimmed := strings.TrimSpace(licenseCode)
	if trimmed == "" {
		return m.evaluateLocked(m.now()), errors.New("授权码不能为空")
	}
	now := m.now()

	// 先检查时钟篡改，避免在倒拨时钟环境下激活过期码
	clockStatus, clockDetail, nextStamp := m.clock.CheckAndAdvance(now, m.record.ClockStamp, m.record.LastServerUnix)
	if clockStatus != ClockOK {
		return m.evaluateLocked(now), errors.New(clockDetail)
	}

	claims, err := m.verifyCodeLocked(trimmed, now)
	if err != nil {
		return m.evaluateLocked(now), err
	}

	// 在副本上构建候选记录，确保持久化失败时内存态保持原状不发生脏写入。
	candidate := m.record
	candidate.ClockStamp = nextStamp
	candidate.Project = m.project
	candidate.MachineID = m.machineID
	candidate.LicenseCode = trimmed
	candidate.Algorithm = claims.Algorithm
	candidate.LicenseType = claims.Subject
	candidate.Revoked = false
	candidate.RevokedReason = ""
	candidate.ActivatedAt = now.UTC().Format(time.RFC3339)
	candidate.ActivatedBy = strings.TrimSpace(actor)
	if candidate.ActivatedBy == "" {
		candidate.ActivatedBy = "admin"
	}

	if m.persistence != nil {
		if saveErr := m.persistence.SaveLicenseRecord(ctx, candidate); saveErr != nil {
			return m.evaluateLocked(now), fmt.Errorf("保存授权信息失败: %w", saveErr)
		}
	}
	m.record = candidate
	return m.evaluateLocked(now), nil
}

// SyncOnline 调用深澜自助授权在线校验接口，同步授权或感知远程撤销。
// 纯内网/网络不可达时返回明确状态并保留本地离线授权，不会清空已激活的有效本地授权。
func (m *Manager) SyncOnline(ctx context.Context, actor string) (Status, error) {
	m.mu.Lock()
	project := m.project
	machineID := m.machineID
	onlineClient := m.online
	m.mu.Unlock()

	resp, err := onlineClient.Query(ctx, project, machineID)

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	m.record.LastOnlineSync = now.UTC().Format(time.RFC3339)
	if err != nil {
		m.record.LastOnlineState = "unreachable"
		m.record.LastOnlineError = err.Error()
		m.persistBestEffortLocked(ctx)
		return m.evaluateLocked(now), err
	}

	m.record.LastOnlineError = ""
	var serverUnix int64
	if resp.Data != nil && resp.Data.ServerTime > 0 {
		serverUnix = resp.Data.ServerTime
		if serverUnix > m.record.LastServerUnix {
			m.record.LastServerUnix = serverUnix
		}
	}
	m.advanceClockLocked(ctx, serverUnix)

	switch resp.Status {
	case 0:
		m.record.LastOnlineState = "ok"
		m.record.Revoked = false
		m.record.RevokedReason = ""
		if resp.Data != nil && strings.TrimSpace(resp.Data.LicenseCode) != "" {
			code := strings.TrimSpace(resp.Data.LicenseCode)
			evalTime := now
			if serverUnix > evalTime.Unix() {
				evalTime = time.Unix(serverUnix, 0).UTC()
			}
			claims, verifyErr := m.verifyCodeLocked(code, evalTime)
			if verifyErr != nil {
				m.record.LastOnlineError = fmt.Sprintf("云端下发授权码验签失败: %v", verifyErr)
				m.persistBestEffortLocked(ctx)
				return m.evaluateLocked(now), verifyErr
			}
			m.record.LicenseCode = code
			m.record.Algorithm = claims.Algorithm
			m.record.LicenseType = claims.Subject
			if m.record.LicenseType == "" {
				m.record.LicenseType = strings.TrimSpace(resp.Data.LicenseType)
			}
			m.record.ActivatedAt = now.UTC().Format(time.RFC3339)
			if strings.TrimSpace(actor) != "" {
				m.record.ActivatedBy = strings.TrimSpace(actor)
			} else {
				m.record.ActivatedBy = "online-sync"
			}
		}
		m.persistBestEffortLocked(ctx)
		return m.evaluateLocked(now), nil

	case 1:
		// 服务端明确返回过期或撤销
		m.record.LastOnlineState = "revoked"
		m.record.Revoked = true
		reason := strings.TrimSpace(resp.Msg)
		if reason == "" {
			reason = "授权已被自助授权平台撤销或禁用"
		}
		m.record.RevokedReason = reason
		m.persistBestEffortLocked(ctx)
		return m.evaluateLocked(now), nil

	case -1:
		m.record.LastOnlineState = "not_found"
		if strings.TrimSpace(resp.Msg) != "" {
			m.record.LastOnlineError = strings.TrimSpace(resp.Msg)
		}
		m.persistBestEffortLocked(ctx)
		return m.evaluateLocked(now), nil

	default:
		m.record.LastOnlineState = "unreachable"
		m.record.LastOnlineError = fmt.Sprintf("未知在线授权状态码: %d (%s)", resp.Status, resp.Msg)
		m.persistBestEffortLocked(ctx)
		return m.evaluateLocked(now), errors.New(m.record.LastOnlineError)
	}
}

func (m *Manager) verifyCodeLocked(code string, now time.Time) (Claims, error) {
	if looksLikeGenericCode(code) && m.legacySalt != "" {
		return VerifyGenericLicense(code, m.legacySalt, m.project, m.machineID, now)
	}
	return VerifyRSALicense(m.pubKey, code, m.project, m.machineID, now)
}

func (m *Manager) advanceClockLocked(ctx context.Context, serverUnix int64) {
	now := m.now()
	if serverUnix < m.record.LastServerUnix {
		serverUnix = m.record.LastServerUnix
	}
	status, _, nextStamp := m.clock.CheckAndAdvance(now, m.record.ClockStamp, serverUnix)
	if status == ClockOK && nextStamp != "" && nextStamp != m.record.ClockStamp {
		m.record.ClockStamp = nextStamp
		m.persistBestEffortLocked(ctx)
	}
}

func (m *Manager) persistBestEffortLocked(ctx context.Context) {
	if m.persistence == nil {
		return
	}
	_ = m.persistence.SaveLicenseRecord(ctx, m.record)
}

func (m *Manager) evaluateLocked(now time.Time) Status {
	st := Status{
		Enforced:           m.enforce,
		Project:            m.project,
		MachineID:          m.machineID,
		MachineIDSource:    m.machineIDSource,
		QRURL:              BuildDingTalkQRURL(m.project, m.machineID),
		WarningDays:        m.warningDays,
		OnlineCheckEnabled: m.onlineCheckEnabled,
		OnlineStatus:       m.record.LastOnlineState,
		LastOnlineSyncAt:   m.record.LastOnlineSync,
		LastOnlineError:    m.record.LastOnlineError,
		ActivatedAt:        m.record.ActivatedAt,
		ActivatedBy:        m.record.ActivatedBy,
		ClockStatus:        m.clock.status,
		CheckedAt:          now.UTC().Format(time.RFC3339),
	}
	if st.OnlineStatus == "" {
		if m.onlineCheckEnabled {
			st.OnlineStatus = "pending"
		} else {
			st.OnlineStatus = "disabled"
		}
	}

	// 1. 时钟防篡改校验优先
	if m.clock.status != ClockOK {
		st.State = StateClockTampered
		st.Valid = false
		st.Reason = m.clock.detail
		st.Blocked = m.enforce
		return st
	}

	// 2. 在线撤销标志优先阻断
	if m.record.Revoked {
		st.State = StateRevoked
		st.Valid = false
		st.Reason = m.record.RevokedReason
		if st.Reason == "" {
			st.Reason = "当前授权已被自助授权平台撤销"
		}
		st.Blocked = m.enforce
		return st
	}

	// 3. 检查是否存在本地授权码
	if strings.TrimSpace(m.record.LicenseCode) == "" {
		st.State = StateMissing
		st.Valid = false
		st.Reason = "系统尚未激活授权，请扫码申请或导入授权码"
		st.Blocked = m.enforce
		return st
	}

	// 4. 实时离线验签（防止时间推进后过期）
	evalTime := now
	if m.record.LastServerUnix > evalTime.Unix() {
		evalTime = time.Unix(m.record.LastServerUnix, 0).UTC()
	}
	claims, err := m.verifyCodeLocked(m.record.LicenseCode, evalTime)
	st.Algorithm = claims.Algorithm
	if st.Algorithm == "" {
		st.Algorithm = m.record.Algorithm
	}
	st.LicenseType = claims.Subject
	if st.LicenseType == "" {
		st.LicenseType = m.record.LicenseType
	}
	if !claims.IssueTime().IsZero() {
		st.IssuedAt = claims.IssueTime().Format(time.RFC3339)
	}
	st.Permanent = claims.Permanent()
	if !claims.ExpireTime().IsZero() {
		st.ExpiresAt = claims.ExpireTime().Format(time.RFC3339)
	}
	if len(claims.Ext) > 0 {
		st.Ext = claims.Ext
	}

	if err != nil {
		if errors.Is(err, ErrExpired) {
			st.State = StateExpired
			st.Reason = "当前授权已过期，请重新申请授权码"
		} else {
			st.State = StateInvalid
			st.Reason = err.Error()
		}
		st.Valid = false
		st.Blocked = m.enforce
		return st
	}

	st.Valid = true
	st.Blocked = false
	st.State = StateValid

	// 5. 计算剩余天数与临期 15 天预警
	if !claims.Permanent() {
		remaining := claims.ExpireTime().Sub(evalTime)
		days := int(math.Ceil(remaining.Hours() / 24))
		if days < 0 {
			days = 0
		}
		st.DaysRemaining = &days
		if days <= m.warningDays {
			st.Warning = true
			st.State = StateExpiringSoon
			st.Reason = fmt.Sprintf("授权将在 %d 天内到期，请及时续期", days)
		}
	}
	return st
}
