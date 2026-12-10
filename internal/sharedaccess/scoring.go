package sharedaccess

import (
	"fmt"
	"strings"
	"time"
)

const (
	// SharedScoringSignalTTLPath 表示 TTL 跳数特征评分信号。
	SharedScoringSignalTTLPath = "ttl_path"
	// SharedScoringSignalTLSStack 表示 TLS 指纹特征评分信号。
	SharedScoringSignalTLSStack = "tls_stack"
	// SharedScoringSignalTCPStack 表示 TCP 协议栈特征评分信号。
	SharedScoringSignalTCPStack = "tcp_stack"
	// SharedScoringSignalUAOS 表示操作系统 UA 特征评分信号。
	SharedScoringSignalUAOS = "ua_os"
	// SharedScoringSignalDHCPStack 表示 DHCP 协议栈特征评分信号。
	SharedScoringSignalDHCPStack = "dhcp_stack"
	// SharedScoringSignalRouterIdentity 表示路由器画像佐证评分信号。
	SharedScoringSignalRouterIdentity = "router_identity"
	// SharedScoringSignalIEEE1905Association 表示 EasyMesh/1905 关联评分信号。
	SharedScoringSignalIEEE1905Association = "ieee1905_association"
)

// BehaviorScoringSignal 定义单项共享评分来源的开关、权重与元信息。
type BehaviorScoringSignal struct {
	Key           string `json:"key"`
	Label         string `json:"label"`
	Category      string `json:"category"`
	Enabled       bool   `json:"enabled"`
	Weight        int    `json:"weight"`
	DefaultWeight int    `json:"default_weight"`
	MinWeight     int    `json:"min_weight"`
	MaxWeight     int    `json:"max_weight"`
	Description   string `json:"description"`
}

// BehaviorScoringConfig 表示共享评分规则配置的完整快照。
type BehaviorScoringConfig struct {
	Version   int                     `json:"version"`
	UpdatedAt string                  `json:"updated_at,omitempty"`
	UpdatedBy string                  `json:"updated_by,omitempty"`
	Signals   []BehaviorScoringSignal `json:"signals"`
}

// BehaviorScoringSignalUpdate 表示对单个评分来源的局部或全量更新项。
type BehaviorScoringSignalUpdate struct {
	Key     string `json:"key"`
	Enabled *bool  `json:"enabled,omitempty"`
	Weight  *int   `json:"weight,omitempty"`
}

func defaultBehaviorScoringSignals() []BehaviorScoringSignal {
	return []BehaviorScoringSignal{
		{
			Key:           SharedScoringSignalTTLPath,
			Label:         "TTL 跳数特征",
			Category:      "protocol",
			Enabled:       true,
			Weight:        35,
			DefaultWeight: 35,
			MinWeight:     0,
			MaxWeight:     100,
			Description:   "同一方向反复共现不同推测初始 TTL 簇，提示存在多跳转发或跨终端接入",
		},
		{
			Key:           SharedScoringSignalTLSStack,
			Label:         "TLS 指纹特征",
			Category:      "protocol",
			Enabled:       true,
			Weight:        30,
			DefaultWeight: 30,
			MinWeight:     0,
			MaxWeight:     100,
			Description:   "同一 IP 反复共现多个不同的 TLS 客户端指纹特征",
		},
		{
			Key:           SharedScoringSignalTCPStack,
			Label:         "TCP 协议栈特征",
			Category:      "protocol",
			Enabled:       true,
			Weight:        30,
			DefaultWeight: 30,
			MinWeight:     0,
			MaxWeight:     100,
			Description:   "同一 IP 反复共现多个不同的 TCP SYN 协议栈参数组合",
		},
		{
			Key:           SharedScoringSignalUAOS,
			Label:         "操作系统 UA 特征",
			Category:      "protocol",
			Enabled:       true,
			Weight:        30,
			DefaultWeight: 30,
			MinWeight:     0,
			MaxWeight:     100,
			Description:   "同一 IP 反复共现多个不同操作系统的 User-Agent 特征",
		},
		{
			Key:           SharedScoringSignalDHCPStack,
			Label:         "DHCP 协议栈特征",
			Category:      "protocol",
			Enabled:       true,
			Weight:        25,
			DefaultWeight: 25,
			MinWeight:     0,
			MaxWeight:     100,
			Description:   "同一 IP 反复共现多个不同的 DHCP 协议栈特征",
		},
		{
			Key:           SharedScoringSignalRouterIdentity,
			Label:         "路由器画像佐证",
			Category:      "device",
			Enabled:       true,
			Weight:        30,
			DefaultWeight: 30,
			MinWeight:     0,
			MaxWeight:     100,
			Description:   "被动识别到路由器角色画像（已确认按全额权重加分，较可信按 2/3 比例加分）",
		},
		{
			Key:           SharedScoringSignalIEEE1905Association,
			Label:         "EasyMesh/1905 关联",
			Category:      "device",
			Enabled:       true,
			Weight:        90,
			DefaultWeight: 90,
			MinWeight:     0,
			MaxWeight:     100,
			Description:   "IEEE 1905.1/EasyMesh 当前关联状态直接确认多个终端接入同一设备",
		},
	}
}

// DefaultBehaviorScoringConfig 返回与既有硬编码权重一致的默认共享评分配置。
func DefaultBehaviorScoringConfig() BehaviorScoringConfig {
	return BehaviorScoringConfig{
		Version: 1,
		Signals: defaultBehaviorScoringSignals(),
	}
}

// NormalizeBehaviorScoringConfig 补全缺失信号、修正越界权重并保持标准信号顺序与元信息。
func NormalizeBehaviorScoringConfig(cfg BehaviorScoringConfig) BehaviorScoringConfig {
	out := DefaultBehaviorScoringConfig()
	if cfg.Version >= 1 {
		out.Version = cfg.Version
	}
	out.UpdatedAt = strings.TrimSpace(cfg.UpdatedAt)
	out.UpdatedBy = strings.TrimSpace(cfg.UpdatedBy)
	if len(cfg.Signals) == 0 {
		return out
	}
	byKey := make(map[string]BehaviorScoringSignal, len(cfg.Signals))
	for _, item := range cfg.Signals {
		key := strings.TrimSpace(item.Key)
		if key != "" {
			byKey[key] = item
		}
	}
	for i := range out.Signals {
		override, ok := byKey[out.Signals[i].Key]
		if !ok {
			continue
		}
		out.Signals[i].Enabled = override.Enabled
		weight := override.Weight
		if weight < out.Signals[i].MinWeight {
			weight = out.Signals[i].MinWeight
		}
		if weight > out.Signals[i].MaxWeight {
			weight = out.Signals[i].MaxWeight
		}
		out.Signals[i].Weight = weight
	}
	return out
}

// Signal 根据信号键查询规范化后的评分配置。
func (c BehaviorScoringConfig) Signal(key string) (BehaviorScoringSignal, bool) {
	normalized := NormalizeBehaviorScoringConfig(c)
	for _, item := range normalized.Signals {
		if item.Key == key {
			return item, true
		}
	}
	return BehaviorScoringSignal{}, false
}

// ApplyUpdates 校验并应用局部或全量评分信号更新，返回更新后的完整配置快照。
func (c BehaviorScoringConfig) ApplyUpdates(updates []BehaviorScoringSignalUpdate, updatedBy string, now time.Time) (BehaviorScoringConfig, error) {
	if len(updates) == 0 {
		return BehaviorScoringConfig{}, fmt.Errorf("请至少提供一项评分信号配置")
	}
	next := NormalizeBehaviorScoringConfig(c)
	indexByKey := make(map[string]int, len(next.Signals))
	for i, item := range next.Signals {
		indexByKey[item.Key] = i
	}
	seen := make(map[string]bool, len(updates))
	for _, update := range updates {
		key := strings.TrimSpace(update.Key)
		idx, ok := indexByKey[key]
		if !ok {
			return BehaviorScoringConfig{}, fmt.Errorf("未知的评分信号键: %s", update.Key)
		}
		if seen[key] {
			return BehaviorScoringConfig{}, fmt.Errorf("存在重复的评分信号键: %s", key)
		}
		seen[key] = true
		if update.Enabled == nil && update.Weight == nil {
			return BehaviorScoringConfig{}, fmt.Errorf("评分信号 %s 缺少 enabled 或 weight 更新字段", key)
		}
		if update.Enabled != nil {
			next.Signals[idx].Enabled = *update.Enabled
		}
		if update.Weight != nil {
			if *update.Weight < next.Signals[idx].MinWeight || *update.Weight > next.Signals[idx].MaxWeight {
				return BehaviorScoringConfig{}, fmt.Errorf("评分信号 %s 的权重必须在 %d 到 %d 之间", key, next.Signals[idx].MinWeight, next.Signals[idx].MaxWeight)
			}
			next.Signals[idx].Weight = *update.Weight
		}
	}
	next.Version++
	if now.IsZero() {
		now = time.Now().UTC()
	}
	next.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
	actor := strings.TrimSpace(updatedBy)
	if actor == "" {
		actor = "system"
	}
	next.UpdatedBy = actor
	return next, nil
}

// ResetBehaviorScoringConfig 恢复全部评分信号到默认开关与权重，并记录重置版本号与操作者。
func ResetBehaviorScoringConfig(current BehaviorScoringConfig, updatedBy string, now time.Time) BehaviorScoringConfig {
	normalized := NormalizeBehaviorScoringConfig(current)
	next := DefaultBehaviorScoringConfig()
	next.Version = normalized.Version + 1
	if now.IsZero() {
		now = time.Now().UTC()
	}
	next.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
	actor := strings.TrimSpace(updatedBy)
	if actor == "" {
		actor = "system"
	}
	next.UpdatedBy = actor
	return next
}

// routerIdentityScore 根据路由器画像状态与自定义权重计算加分，
// 保持已确认全额加分、较可信按 2/3 比例缩放且不超过已确认分值。
func routerIdentityScore(weight int, status, role string) (int, string, bool) {
	if weight < 0 {
		weight = 0
	}
	if weight > 100 {
		weight = 100
	}
	switch status {
	case "confirmed":
		return weight, "已确认路由器画像与当前访问特征一致", true
	case "likely":
		if role == "router" {
			likelyWeight := (weight*2 + 1) / 3
			if likelyWeight > weight {
				likelyWeight = weight
			}
			return likelyWeight, "较可信路由器画像与当前访问特征一致", true
		}
	}
	return 0, "", false
}
