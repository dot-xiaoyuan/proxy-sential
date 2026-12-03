package normalized

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

// ParseCaptureInterfaces 解析单个或逗号分隔的多网卡采集配置，去重并按字典序排序。
// 每个网卡名仅允许 ASCII 字母、数字以及 . _ : -，防止空项或空白字符混入。
func ParseCaptureInterfaces(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("capture interface is empty")
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if name == "" {
			return nil, fmt.Errorf("capture interface list contains an empty entry: %q", raw)
		}
		if !isSafeCaptureInterfaceName(name) {
			return nil, fmt.Errorf("invalid capture interface name %q", name)
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("capture interface is empty")
	}
	sort.Strings(out)
	return out, nil
}

// CanonicalCaptureInterface 返回规范化（去重、字典序逗号拼接）后的逻辑网卡标识及物理网卡切片。
// 单网卡如 "bond0" 保持原样返回。
func CanonicalCaptureInterface(raw string) (string, []string, error) {
	list, err := ParseCaptureInterfaces(raw)
	if err != nil {
		return "", nil, err
	}
	return strings.Join(list, ","), list, nil
}

// InterfaceNamesMatch 比较两个单网卡或逗号分隔多网卡标识是否指向同一组物理网卡。
func InterfaceNamesMatch(a, b string) bool {
	if a == b {
		return true
	}
	ca, _, errA := CanonicalCaptureInterface(a)
	cb, _, errB := CanonicalCaptureInterface(b)
	if errA != nil || errB != nil {
		return false
	}
	return ca == cb
}

func isSafeCaptureInterfaceName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// CaptureScope is a controlled collector binding, not data supplied by packets.
// ValidFrom prevents a new mapping from assigning earlier captured traffic.
type CaptureScope struct {
	UserCIDRs           []string  `json:"user_cidrs,omitempty"`
	SchemaVersion       string    `json:"schema_version"`
	SensorID            string    `json:"sensor_id"`
	CollectorInstanceID string    `json:"collector_instance_id"`
	CampusID            string    `json:"campus_id"`
	AccessDomain        string    `json:"access_domain"`
	InterfaceName       string    `json:"interface_name,omitempty"`
	ValidFrom           time.Time `json:"valid_from"`
	ValidUntil          time.Time `json:"valid_until"`
}

func (s *CaptureScope) ID() string {
	if s == nil {
		return ""
	}
	raw, _ := json.Marshal(s)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

func LoadCaptureScope(path string) (*CaptureScope, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return nil, err
	}
	if len(b) > 65536 {
		return nil, fmt.Errorf("capture scope exceeds 64 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var s CaptureScope
	if err = dec.Decode(&s); err != nil {
		return nil, err
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("trailing capture scope content")
	}
	if s.SchemaVersion != "capture-scope/v1" || s.ValidFrom.IsZero() || s.ValidUntil.IsZero() || !s.ValidUntil.After(s.ValidFrom) {
		return nil, fmt.Errorf("invalid capture scope version or validity interval")
	}
	for _, v := range []string{s.SensorID, s.CollectorInstanceID, s.CampusID, s.AccessDomain} {
		if v == "" || strings.TrimSpace(v) != v {
			return nil, fmt.Errorf("capture scope fields must be nonempty and trimmed")
		}
	}
	if s.InterfaceName != "" {
		if strings.TrimSpace(s.InterfaceName) != s.InterfaceName {
			return nil, fmt.Errorf("capture interface must be trimmed")
		}
		if _, err := ParseCaptureInterfaces(s.InterfaceName); err != nil {
			return nil, fmt.Errorf("invalid capture interface: %w", err)
		}
	}
	for _, cidr := range s.UserCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix != prefix.Masked() || prefix.Bits() == 0 {
			return nil, fmt.Errorf("capture user network must be an explicit canonical CIDR")
		}
	}
	return &s, nil
}
// MatchesInterface 判断传入的采集接口（单网卡或逗号分隔多网卡）是否符合当前 CaptureScope 的网卡约束。
func (s *CaptureScope) MatchesInterface(iface string) bool {
	if s == nil || s.InterfaceName == "" {
		return true
	}
	return InterfaceNamesMatch(s.InterfaceName, iface)
}

func (s *CaptureScope) Apply(event Event) Event {
	if s == nil {
		return event
	}
	clone := func(m map[string]any) map[string]any {
		n := make(map[string]any, len(m)+2)
		for k, v := range m {
			n[k] = v
		}
		return n
	}
	event.Observer = clone(event.Observer)
	event.Subject = clone(event.Subject)
	event.Payload = clone(event.Payload)
	fail := func(reason string) Event { event.Observer["capture_scope_issue"] = reason; return event }
	sensor, _ := event.Observer["sensor_id"].(string)
	instance, _ := event.Observer["collector_instance_id"].(string)
	if sensor != s.SensorID || instance != s.CollectorInstanceID {
		return fail("capture_scope_collector_mismatch")
	}
	if s.InterfaceName != "" {
		iface, _ := event.Observer["interface"].(string)
		if !s.MatchesInterface(iface) {
			return fail("capture_scope_interface_mismatch")
		}
	}
	at, err := time.Parse(time.RFC3339Nano, event.Timestamp)
	if err != nil || at.Before(s.ValidFrom) || !at.Before(s.ValidUntil) {
		return fail("capture_scope_outside_validity")
	}
	campus, _ := event.Subject["campus_id"].(string)
	domain, _ := event.Payload["access_domain"].(string)
	if campus != "" && campus != s.CampusID || domain != "" && domain != s.AccessDomain {
		return fail("capture_scope_conflict")
	}
	event.Subject["campus_id"] = s.CampusID
	event.Payload["access_domain"] = s.AccessDomain
	event.Observer["capture_scope_id"] = s.ID()
	return event
}

// Direction requires a controlled user-side network. Private addresses alone
// cannot prove direction at a mirrored interface.
func (s *CaptureScope) Direction(source, destination string) string {
	src, err := netip.ParseAddr(source)
	if err != nil {
		return "unknown"
	}
	dst, err := netip.ParseAddr(destination)
	if err != nil {
		return "unknown"
	}
	return s.DirectionAddr(src, dst)
}

// DirectionAddr is the allocation-free capture hot-path equivalent of
// Direction. Packet collectors already have binary addresses and must not
// stringify and parse every mirrored packet at hundreds of thousands pps.
func (s *CaptureScope) DirectionAddr(src, dst netip.Addr) string {
	if s == nil || len(s.UserCIDRs) == 0 || !src.IsValid() || !dst.IsValid() {
		return "unknown"
	}
	inSource, inDestination := false, false
	for _, cidr := range s.UserCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return "unknown"
		}
		inSource = inSource || prefix.Contains(src.Unmap())
		inDestination = inDestination || prefix.Contains(dst.Unmap())
	}
	if inSource && inDestination {
		return "internal"
	}
	if inSource {
		return "outbound"
	}
	if inDestination {
		return "inbound"
	}
	return "unknown"
}
