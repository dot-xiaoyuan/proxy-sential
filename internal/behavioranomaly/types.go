package behavioranomaly

import (
	"math"
	"net/netip"
	"strings"
	"time"
)

// Category 定义四大异常上网行为分类。
type Category string

const (
	CategoryC2Tunnel      Category = "c2_tunnel"       // 失陷主机与 C2/隐蔽通道
	CategoryMalwareMining Category = "malware_mining"  // 恶意通联与挖矿
	CategoryBaselineAbuse Category = "baseline_abuse"  // 账号基线偏离与突发滥用
	CategoryCompliance    Category = "compliance_risk" // 高风险合规与内容外联
)

// Severity 定义异常告警严重等级。
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// FindingStatus 定义异常线索的研判处置状态（仅用于研判与加白，不触发自动下线/封禁）。
type FindingStatus string

const (
	StatusOpen          FindingStatus = "open"
	StatusConfirmed     FindingStatus = "confirmed"
	StatusFalsePositive FindingStatus = "false_positive"
	StatusWhitelisted   FindingStatus = "whitelisted"
)

// RuleType 定义自定义规则或情报条目类型。
type RuleType string

const (
	RuleTypeIntelDomain     RuleType = "intel_domain"     // 恶意/矿池/穿透/高危域名后缀或关键字
	RuleTypeHighRiskPort    RuleType = "high_risk_port"   // 高危目的端口
	RuleTypeWhitelistDomain RuleType = "whitelist_domain" // 噪声排除域名后缀
	RuleTypeWhitelistIP     RuleType = "whitelist_ip"     // 噪声排除源 IP/网段
)

// CustomRule 表示可持久化、可导入、可一键误报加白的规则条目。
type CustomRule struct {
	RuleID    string   `json:"rule_id"`
	RuleType  RuleType `json:"rule_type"`
	Category  Category `json:"category,omitempty"`
	Severity  Severity `json:"severity,omitempty"`
	Value     string   `json:"value"`
	Label     string   `json:"label"`
	Source    string   `json:"source"` // builtin | custom | false_positive
	Enabled   bool     `json:"enabled"`
	CreatedAt string   `json:"created_at,omitempty"`
	CreatedBy string   `json:"created_by,omitempty"`
}

// Config 控制异常上网行为分析引擎的阈值与可选通知/上报开关。
type Config struct {
	Enabled                   bool    `json:"enabled"`
	ScanIntervalMinutes       int     `json:"scan_interval_minutes"`
	LookbackHours             int     `json:"lookback_hours"`
	BeaconMinCount            int     `json:"beacon_min_count"`
	BeaconMinSpanHours        float64 `json:"beacon_min_span_hours"`
	BeaconMaxCV               float64 `json:"beacon_max_cv"`
	DNSTunnelMinSubdomains    int     `json:"dns_tunnel_min_subdomains"`
	DNSTunnelMinEntropy       float64 `json:"dns_tunnel_min_entropy"`
	DNSTunnelMinLabelLen      int     `json:"dns_tunnel_min_label_len"`
	BaselineMinActiveHours    int     `json:"baseline_min_active_hours"`
	BaselineMinPeakHits       int     `json:"baseline_min_peak_hits"`
	BaselineBurstRatio        float64 `json:"baseline_burst_ratio"`
	LateNightMinHits         int     `json:"late_night_min_hits"`
	LateNightMinRatio        float64 `json:"late_night_min_ratio"`
	PortFanoutThreshold      int     `json:"port_fanout_threshold"`
	MiningPortMinBuckets     int     `json:"mining_port_min_buckets"`
	MiningPortMaxDstIPs      int     `json:"mining_port_max_dst_ips"`
	EnableOverseasMedia      bool    `json:"enable_overseas_media"`
	NotifyHighRisk           bool    `json:"notify_high_risk"`
	ReportHighRiskNorthbound bool    `json:"report_high_risk_northbound"`
}

// DefaultConfig 返回经 184 校园网真实流量校准后的默认配置。
func DefaultConfig() Config {
	return Config{
		Enabled:                  true,
		ScanIntervalMinutes:      15,
		LookbackHours:            24,
		BeaconMinCount:           24,
		BeaconMinSpanHours:       3.0,
		BeaconMaxCV:              0.15,
		DNSTunnelMinSubdomains:   30,
		DNSTunnelMinEntropy:      3.6,
		DNSTunnelMinLabelLen:     20,
		BaselineMinActiveHours:   12,
		BaselineMinPeakHits:      400,
		BaselineBurstRatio:       10.0,
		LateNightMinHits:         1500,
		LateNightMinRatio:        0.65,
		PortFanoutThreshold:      1000,
		MiningPortMinBuckets:     6,
		MiningPortMaxDstIPs:      3,
		EnableOverseasMedia:      true,
		NotifyHighRisk:           false,
		ReportHighRiskNorthbound: false,
	}
}

// Normalize 清洗并补齐配置合理边界。
func (c Config) Normalize() Config {
	def := DefaultConfig()
	if c.ScanIntervalMinutes < 5 {
		c.ScanIntervalMinutes = def.ScanIntervalMinutes
	}
	if c.ScanIntervalMinutes > 1440 {
		c.ScanIntervalMinutes = 1440
	}
	if c.LookbackHours < 1 {
		c.LookbackHours = def.LookbackHours
	}
	if c.LookbackHours > 168 {
		c.LookbackHours = 168
	}
	if c.BeaconMinCount < 10 {
		c.BeaconMinCount = def.BeaconMinCount
	}
	if c.BeaconMinSpanHours <= 0 {
		c.BeaconMinSpanHours = def.BeaconMinSpanHours
	}
	if c.BeaconMaxCV <= 0 || c.BeaconMaxCV > 0.8 {
		c.BeaconMaxCV = def.BeaconMaxCV
	}
	if c.DNSTunnelMinSubdomains < 10 {
		c.DNSTunnelMinSubdomains = def.DNSTunnelMinSubdomains
	}
	if c.DNSTunnelMinEntropy <= 0 {
		c.DNSTunnelMinEntropy = def.DNSTunnelMinEntropy
	}
	if c.DNSTunnelMinLabelLen < 12 {
		c.DNSTunnelMinLabelLen = def.DNSTunnelMinLabelLen
	}
	if c.BaselineMinActiveHours < 4 {
		c.BaselineMinActiveHours = def.BaselineMinActiveHours
	}
	if c.BaselineMinPeakHits < 50 {
		c.BaselineMinPeakHits = def.BaselineMinPeakHits
	}
	if c.BaselineBurstRatio < 2.0 {
		c.BaselineBurstRatio = def.BaselineBurstRatio
	}
	if c.LateNightMinHits < 100 {
		c.LateNightMinHits = def.LateNightMinHits
	}
	if c.LateNightMinRatio <= 0 || c.LateNightMinRatio > 1 {
		c.LateNightMinRatio = def.LateNightMinRatio
	}
	if c.PortFanoutThreshold < 100 {
		c.PortFanoutThreshold = def.PortFanoutThreshold
	}
	if c.MiningPortMinBuckets < 2 {
		c.MiningPortMinBuckets = def.MiningPortMinBuckets
	}
	if c.MiningPortMinBuckets > 144 {
		c.MiningPortMinBuckets = 144
	}
	if c.MiningPortMaxDstIPs < 1 {
		c.MiningPortMaxDstIPs = def.MiningPortMaxDstIPs
	}
	if c.MiningPortMaxDstIPs > 20 {
		c.MiningPortMaxDstIPs = 20
	}
	return c
}

// Finding 为一条可解释的异常上网行为研判线索。
type Finding struct {
	FindingID    string         `json:"finding_id"`
	BucketDate   string         `json:"bucket_date"`
	SubjectIP    string         `json:"subject_ip"`
	AccountID    string         `json:"account_id,omitempty"`
	CampusID     string         `json:"campus_id,omitempty"`
	SensorID     string         `json:"sensor_id,omitempty"`
	Category     Category       `json:"category"`
	RuleKey      string         `json:"rule_key"`
	RuleName     string         `json:"rule_name"`
	Severity     Severity       `json:"severity"`
	Score        int            `json:"score"`
	Status       FindingStatus  `json:"status"`
	Title        string         `json:"title"`
	Summary      string         `json:"summary"`
	PrimaryValue string         `json:"primary_value,omitempty"` // 便于一键加白（域名或端口）
	Evidence     []string       `json:"evidence"`
	Metrics      map[string]any `json:"metrics"`
	FirstSeen    string         `json:"first_seen"`
	LastSeen     string         `json:"last_seen"`
	UpdatedAt    string         `json:"updated_at"`
	ReviewedBy   string         `json:"reviewed_by,omitempty"`
	ReviewNote   string         `json:"review_note,omitempty"`
}

// DomainObservation 表示来自 ClickHouse 聚合的域名访问候选。
type DomainObservation struct {
	SubjectIP string
	CampusID  string
	SensorID  string
	Domain    string
	Hits      int64
	FirstSeen time.Time
	LastSeen  time.Time
}

// SubdomainBurstObservation 表示单一根域下高频多子域访问候选（用于 DNS 隧道 / DGA 评分）。
type SubdomainBurstObservation struct {
	SubjectIP             string
	CampusID              string
	SensorID              string
	SampleDomains         []string
	TotalReqs             int64
	UniqueSubdomains      int64
	AvgLength             float64
	MaxLabelLen           int
	CampusPrevalenceIPs7d int64
	HostUniqueRoots24h    int64
	FirstSeen             time.Time
	LastSeen              time.Time
}

// BeaconObservation 表示 RITA 风格的周期心跳候选（含 MADM、连续占空比、7 天全校流行度与主机域名多样性）。
type BeaconObservation struct {
	SubjectIP             string
	CampusID              string
	SensorID              string
	Domain                string
	Count                 int64
	SpanHours             float64
	ContinuityRatio       float64 // 有效周期总时长占观测总跨度比例（0~1），用于剔除长时间断档的伪持续心跳
	AvgIntervalS          float64
	MedianIntervalS       float64
	MADMIntervalS         float64
	StdIntervalS          float64
	CV                    float64
	CampusPrevalenceIPs7d int64
	HostUniqueRoots24h    int64
	FirstSeen             time.Time
	LastSeen              time.Time
}

// BaselineObservation 表示 7 天个人历史基线偏离与深夜活跃候选。
type BaselineObservation struct {
	SubjectIP       string
	CampusID        string
	SensorID        string
	ActiveHours     int
	MedianHits      float64
	P90Hits         float64
	Last24PeakHits  int64
	LateNightHits   int64
	Last24TotalHits int64
	FirstSeen       time.Time
	LastSeen        time.Time
}

// PortObservation 表示高危端口或极端端口扇出观测。
type PortObservation struct {
	SubjectIP          string
	CampusID           string
	SensorID           string
	Proto              string
	DstPort            int
	Buckets10m         int64
	UniquePorts24h     int64
	HostUniquePorts24h int64
	DstIPChecked       bool
	UniqueDstIPs       int64
	SampleDstIPs       []string
	SamplePorts        []int
	FirstSeen          time.Time
	LastSeen           time.Time
}

// ObservationBatch 为单轮评估所需的聚合输入集合。
type ObservationBatch struct {
	Now             time.Time
	DomainHits      []DomainObservation
	SubdomainBursts []SubdomainBurstObservation
	Beacons         []BeaconObservation
	Baselines       []BaselineObservation
	RiskPorts       []PortObservation
	PortFanouts     []PortObservation
}

// ShannonEntropy 计算字符串的香农信息熵（bits/char），用于识别 DGA/DNS 隧道随机子域。
func ShannonEntropy(s string) float64 {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

var multiPartPublicSuffixes = map[string]struct{}{
	"com.cn": {}, "edu.cn": {}, "gov.cn": {}, "org.cn": {}, "net.cn": {}, "ac.cn": {},
	"co.uk": {}, "org.uk": {}, "ac.uk": {}, "co.jp": {}, "ne.jp": {}, "or.jp": {},
	"com.hk": {}, "com.tw": {}, "edu.tw": {}, "com.au": {}, "com.sg": {}, "com.br": {},
}

// EffectiveRootDomain 提取规范化的 eTLD+1 根域名（正确处理 .com.cn/.edu.cn 等二级公共后缀，并原样保留裸 IP 地址）。
func EffectiveRootDomain(domain string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return ""
	}
	// 若本身是 IPv4/IPv6 地址，直接原样返回，避免按点截断成 "116.117"
	if _, err := netip.ParseAddr(strings.Trim(d, "[]")); err == nil {
		return strings.Trim(d, "[]")
	}
	parts := strings.Split(d, ".")
	if len(parts) <= 2 {
		return d
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if _, ok := multiPartPublicSuffixes[lastTwo]; ok && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + lastTwo
	}
	return lastTwo
}
