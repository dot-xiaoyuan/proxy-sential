package license

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// DefaultOnlineQueryURL 为深澜自助授权服务在线校验接口地址。
	DefaultOnlineQueryURL = "https://license.srun.com/query"
	// DefaultPortalBaseURL 为深澜自助授权服务入口地址（用于新版钉钉扫码二维码）。
	DefaultPortalBaseURL = "https://license.srun.com"
)

// MachineIDResult 描述本机机器码解析结果及其来源。
type MachineIDResult struct {
	ID     string
	Source string
}

// ResolveMachineID 获取当前设备的稳定唯一机器码（前后自动去空白）。
// Linux 上优先读取 /sys/class/dmi/id/product_uuid 或 dmidecode -t system 的 UUID，
// 以完全兼容老版 srun-dpi 授权码；无 DMI 权限或非 Linux 环境降级至 /etc/machine-id 或持久化 UUID。
func ResolveMachineID(override, stateDir string) (MachineIDResult, error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return MachineIDResult{ID: trimmed, Source: "override"}, nil
	}

	if runtime.GOOS == "linux" {
		if id := readTrimmedFile("/sys/class/dmi/id/product_uuid"); isValidHardwareID(id) {
			return MachineIDResult{ID: id, Source: "dmi_product_uuid"}, nil
		}
		if id := readDMIDecodeUUID(); isValidHardwareID(id) {
			return MachineIDResult{ID: id, Source: "dmidecode"}, nil
		}
		if id := readTrimmedFile("/etc/machine-id"); isValidHardwareID(id) {
			return MachineIDResult{ID: id, Source: "etc_machine_id"}, nil
		}
		if id := readTrimmedFile("/var/lib/dbus/machine-id"); isValidHardwareID(id) {
			return MachineIDResult{ID: id, Source: "dbus_machine_id"}, nil
		}
	}

	if stateDir != "" {
		path := filepath.Join(stateDir, "license-machine-id")
		if id := readTrimmedFile(path); isValidHardwareID(id) {
			return MachineIDResult{ID: id, Source: "persisted_uuid"}, nil
		}
		generated, err := generateUUIDv4()
		if err != nil {
			return MachineIDResult{}, err
		}
		if err := os.MkdirAll(stateDir, 0o700); err == nil {
			_ = os.WriteFile(path, []byte(generated+"\n"), 0o600)
		}
		return MachineIDResult{ID: generated, Source: "persisted_uuid"}, nil
	}

	// 开发或纯内存环境降级到主机名派生或随机稳定值
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		return MachineIDResult{ID: strings.TrimSpace(host), Source: "hostname"}, nil
	}
	return MachineIDResult{}, errors.New("无法获取当前设备机器码")
}

// BuildDingTalkQRURL 生成文档推荐的新版钉钉直扫授权二维码链接。
func BuildDingTalkQRURL(project, machineID string) string {
	project = strings.TrimSpace(project)
	machineID = strings.TrimSpace(machineID)
	target := fmt.Sprintf("%s?project=%s&machine_id=%s",
		DefaultPortalBaseURL,
		url.QueryEscape(project),
		url.QueryEscape(machineID),
	)
	return "https://applink.dingtalk.com/page/link?url=" + url.QueryEscape(target)
}

func readTrimmedFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func readDMIDecodeUUID() string {
	out, err := exec.Command("dmidecode", "-t", "system").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToUpper(trimmed), "UUID:") {
			continue
		}
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) == 2 {
			return strings.TrimSpace(parts[1])
		}
	}
	return ""
}

// placeholderHardwareUUIDHex 记录常见主板 BIOS 未烧录时返回的出厂占位 UUID（去横杠、全小写）。
var placeholderHardwareUUIDHex = map[string]struct{}{
	"03000200040005000006000700080009": {}, // AMI / 通用白牌主板小端序占位 UUID
	"00020003000400050006000700080009": {}, // AMI / 通用白牌主板大端序占位 UUID
	"123456781234123412341234567890ab": {},
	"123456781234567890abcd1234567890": {},
	"0123456789abcdef0123456789abcdef": {},
}

func isValidHardwareID(id string) bool {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "not settable", "not present", "none", "unknown", "n/a", "default string", "to be filled by o.e.m.":
		return false
	}
	compact := strings.ReplaceAll(lower, "-", "")
	if _, isPlaceholder := placeholderHardwareUUIDHex[compact]; isPlaceholder {
		return false
	}
	// 过滤全 0、全 f、全 1 等单一重复字符构成的无效 UUID（如 00000000-... / ffffffff-...）
	if len(compact) == 32 && isAllSameHexChar(compact) {
		return false
	}
	return true
}

func isAllSameHexChar(s string) bool {
	if s == "" {
		return false
	}
	first := s[0]
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex || c != first {
			return false
		}
	}
	return true
}

func generateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("生成兜底机器码失败: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", encoded[0:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:32]), nil
}
