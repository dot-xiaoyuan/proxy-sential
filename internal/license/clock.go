package license

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// BuildTimestamp 由打包脚本在构建正式发布包时通过 -ldflags "-X proxy-sentinel/internal/license.BuildTimestamp=..." 注入。
var BuildTimestamp = ""

const (
	// DefaultClockTolerance 为防止正常 NTP 校时微调误伤而预留的时钟回拨容差。
	DefaultClockTolerance = 5 * time.Minute
	defaultClockSalt      = "ps-clock-guard-v1-srun-dpi"
)

// ClockStatus 描述防时钟篡改检测状态。
type ClockStatus string

const (
	ClockOK       ClockStatus = "ok"
	ClockRollback ClockStatus = "rollback"
	ClockTampered ClockStatus = "tampered"
)

// ClockGuard 实现文档中的防修改系统时间逻辑：
// 1. 构建时初始化时间基线（BuildTimestamp）防首启前倒拨；
// 2. 运行期以 "<unix>.<md5(unix.salt)>" 签名持久化高水位时间；
// 3. 检测回拨超过容差或时间标记被人为篡改/删除。
type ClockGuard struct {
	stampPath      string
	salt           string
	buildUnix      int64
	tolerance      time.Duration
	requireStamp   bool
	lastKnownUnix  int64
	status         ClockStatus
	detail         string
}

// NewClockGuard 创建时钟防篡改守卫。
func NewClockGuard(stateDir, salt string, buildUnix int64, tolerance time.Duration) *ClockGuard {
	if strings.TrimSpace(salt) == "" {
		salt = defaultClockSalt
	}
	if tolerance <= 0 {
		tolerance = DefaultClockTolerance
	}
	if buildUnix <= 0 && strings.TrimSpace(BuildTimestamp) != "" {
		if parsed, err := strconv.ParseInt(strings.TrimSpace(BuildTimestamp), 10, 64); err == nil && parsed > 0 {
			buildUnix = parsed
		}
	}
	var stampPath string
	if strings.TrimSpace(stateDir) != "" {
		stampPath = filepath.Join(stateDir, "license-clock.stamp")
	}
	return &ClockGuard{
		stampPath: stampPath,
		salt:      salt,
		buildUnix: buildUnix,
		tolerance: tolerance,
		status:    ClockOK,
	}
}

// FormatClockStamp 按文档规则生成 "<timestamp>.<md5(timestamp.salt)>" 签名标记。
func FormatClockStamp(ts int64, salt string) string {
	if strings.TrimSpace(salt) == "" {
		salt = defaultClockSalt
	}
	raw := fmt.Sprintf("%d.%s", ts, salt)
	sum := md5.Sum([]byte(raw))
	return fmt.Sprintf("%d.%s", ts, hex.EncodeToString(sum[:]))
}

// ParseClockStamp 解析并验签时间标记字符串。
func ParseClockStamp(encoded, salt string) (int64, error) {
	if strings.TrimSpace(salt) == "" {
		salt = defaultClockSalt
	}
	trimmed := strings.TrimSpace(encoded)
	parts := strings.Split(trimmed, ".")
	if len(parts) != 2 {
		return 0, errors.New("时间标记格式无效")
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || ts <= 0 {
		return 0, errors.New("时间标记时间戳非法")
	}
	expected := FormatClockStamp(ts, salt)
	if trimmed != expected {
		return 0, errors.New("时间标记签名已被篡改")
	}
	return ts, nil
}

// CheckAndAdvance 检查当前系统时间（以及可选的外部高水位时间）是否回拨或标记被篡改，
// 校验通过后推进并持久化最新高水位时间标记。
func (g *ClockGuard) CheckAndAdvance(now time.Time, persistedStamp string, serverUnix int64) (ClockStatus, string, string) {
	nowUnix := now.Unix()
	tolSec := int64(g.tolerance.Seconds())

	// 1. 校验构建时间基线（防止首次运行前将系统时钟大幅回拨到发布日之前）
	if g.buildUnix > 0 && nowUnix+tolSec < g.buildUnix {
		g.status = ClockRollback
		g.detail = fmt.Sprintf("系统时间早于程序构建基线时间（当前 %s，构建 %s）",
			time.Unix(nowUnix, 0).UTC().Format(time.RFC3339),
			time.Unix(g.buildUnix, 0).UTC().Format(time.RFC3339))
		return g.status, g.detail, persistedStamp
	}

	// 2. 读取本地文件标记与外部持久化标记，取可信最大值；如签名损坏或已要求存在却丢失则判定篡改
	var highWater int64
	if g.lastKnownUnix > highWater {
		highWater = g.lastKnownUnix
	}
	if g.buildUnix > highWater {
		highWater = g.buildUnix
	}

	if strings.TrimSpace(persistedStamp) != "" {
		ts, err := ParseClockStamp(persistedStamp, g.salt)
		if err != nil {
			g.status = ClockTampered
			g.detail = "持久化时间标记签名异常，疑似被人为修改"
			return g.status, g.detail, persistedStamp
		}
		if ts > highWater {
			highWater = ts
		}
		g.requireStamp = true
	}

	if g.stampPath != "" {
		data, err := os.ReadFile(g.stampPath)
		if err == nil {
			ts, parseErr := ParseClockStamp(string(data), g.salt)
			if parseErr != nil {
				g.status = ClockTampered
				g.detail = "本地时间标记文件签名异常，疑似被人为修改"
				return g.status, g.detail, persistedStamp
			}
			if ts > highWater {
				highWater = ts
			}
			g.requireStamp = true
		} else if os.IsNotExist(err) && g.requireStamp {
			// 已存在持久化标记或历史运行标记，但本地标记文件被人为删除
			g.status = ClockTampered
			g.detail = "本地时间标记文件缺失，疑似被人为清理"
			return g.status, g.detail, persistedStamp
		}
	}

	// 3. 若有服务端权威时间，纳入高水位检查
	if serverUnix > highWater {
		highWater = serverUnix
	}

	// 4. 校验系统时间是否倒流超过容差
	if highWater > 0 && nowUnix+tolSec < highWater {
		g.status = ClockRollback
		g.detail = fmt.Sprintf("检测到系统时间回拨（当前 %s，高水位 %s）",
			time.Unix(nowUnix, 0).UTC().Format(time.RFC3339),
			time.Unix(highWater, 0).UTC().Format(time.RFC3339))
		return g.status, g.detail, persistedStamp
	}

	// 5. 推进高水位并落盘签名
	nextHigh := highWater
	if nowUnix > nextHigh {
		nextHigh = nowUnix
	}
	if serverUnix > nextHigh {
		nextHigh = serverUnix
	}
	g.lastKnownUnix = nextHigh
	g.status = ClockOK
	g.detail = ""
	nextStamp := FormatClockStamp(nextHigh, g.salt)
	if g.stampPath != "" {
		if err := os.MkdirAll(filepath.Dir(g.stampPath), 0o700); err == nil {
			_ = os.WriteFile(g.stampPath, []byte(nextStamp+"\n"), 0o600)
			g.requireStamp = true
		}
	}
	return g.status, g.detail, nextStamp
}
