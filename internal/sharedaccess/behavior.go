package sharedaccess

import (
	"encoding/json"
	"proxy-sentinel/internal/policy"
	"sort"
	"time"
)

const BehaviorRuleVersion = "shared-behavior/v15"

type BehaviorRouterContext struct {
	RoleValueExcerpt string `json:"role_value_excerpt,omitempty"`
	RoleRuleVersion  string `json:"role_rule_version,omitempty"`
	RoleSource       string `json:"role_source,omitempty"`
	RoleInput        string `json:"role_input,omitempty"`
	RoleEventID      string `json:"role_event_id,omitempty"`
	RoleEvidenceID   string `json:"role_evidence_id,omitempty"`
	RoleRule         string `json:"role_rule,omitempty"`
	AssessmentID     string `json:"assessment_id,omitempty"`
	Brand            string `json:"brand,omitempty"`
	Model            string `json:"model,omitempty"`
	Role             string `json:"role,omitempty"`
	Status           string `json:"status,omitempty"`
	Confidence       int    `json:"confidence,omitempty"`
	// BrandAttribution is a vendor-specific control-plane identity. It may
	// corroborate diverse client stacks but never proves a gateway by itself.
	BrandAttribution bool `json:"brand_attribution,omitempty"`
}

type BehaviorScoreComponent struct {
	Signal      string `json:"signal"`
	Score       int    `json:"score"`
	Explanation string `json:"explanation"`
}

// KnownDevice is a conservative downstream identity derived from an explicit
// hardware model in passive application metadata. Generic operating systems,
// TLS fingerprints, and application names are intentionally excluded because
// they cannot be counted as physical devices.
type KnownDevice struct {
	IdentityID   string    `json:"identity_id"`
	Brand        string    `json:"brand,omitempty"`
	Model        string    `json:"model"`
	OSFamily     string    `json:"os_family,omitempty"`
	DeviceType   string    `json:"device_type,omitempty"`
	Observations int       `json:"observations"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}

type BehaviorAssessment struct {
	CaseID            string                 `json:"case_id,omitempty"`
	ActionID          string                 `json:"action_id,omitempty"`
	ConfirmationBasis string                 `json:"confirmation_basis,omitempty"`
	SessionGeneration string                 `json:"session_generation,omitempty"`
	ReviewReason      string                 `json:"review_reason,omitempty"`
	Exemption         *policy.WhitelistEntry `json:"whitelist_match,omitempty"`
	DecisionID        string                 `json:"decision_id,omitempty"`

	OutletEvidence          json.RawMessage                     `json:"authenticated_outlet,omitempty"`
	Current                 bool                                `json:"current"`
	ObservationID           string                              `json:"observation_id"`
	GenerationID            string                              `json:"generation_id,omitempty"`
	SensorID                string                              `json:"sensor_id"`
	CampusID                string                              `json:"campus_id,omitempty"`
	AccessDomain            string                              `json:"access_domain,omitempty"`
	IP                      string                              `json:"ip"`
	AccountID               string                              `json:"account_id,omitempty"`
	EndpointID              string                              `json:"endpoint_id,omitempty"`
	Status                  string                              `json:"status"`
	Confidence              int                                 `json:"confidence"`
	SignalGroups            []string                            `json:"signal_groups"`
	Reasons                 []string                            `json:"reasons"`
	Conflicts               []string                            `json:"conflicts"`
	CoverageState           string                              `json:"coverage_state"`
	RuleVersion             string                              `json:"rule_version"`
	FirstSeen               time.Time                           `json:"first_seen"`
	LastSeen                time.Time                           `json:"last_seen"`
	WindowStart             time.Time                           `json:"window_start"`
	WindowEnd               time.Time                           `json:"window_end"`
	ExpiresAt               time.Time                           `json:"expires_at"`
	Router                  BehaviorRouterContext               `json:"router"`
	ScoreComponents         []BehaviorScoreComponent            `json:"score_components"`
	FeatureSamples          map[string]map[string]FeatureSample `json:"feature_samples"`
	EventIDs                []string                            `json:"event_ids"`
	KnownDeviceCount        int                                 `json:"known_device_count"`
	KnownDeviceBasis        string                              `json:"known_device_basis,omitempty"`
	KnownDeviceWindow       string                              `json:"known_device_window,omitempty"`
	KnownDevices            []KnownDevice                       `json:"known_devices"`
	StrongAnchor            string                              `json:"strong_anchor,omitempty"`
	DeviceLowerBound        int                                 `json:"device_lower_bound"`
	ReferenceDeviceCount24h int                                 `json:"reference_device_count_24h,omitempty"`
	LatestPolicyID          string                              `json:"latest_policy_id,omitempty"`
	LatestDecisionResult    string                              `json:"latest_decision_result,omitempty"`
	LatestActionType        string                              `json:"latest_action_type,omitempty"`
	LatestActionStatus      string                              `json:"latest_action_status,omitempty"`
	LatestActionMode        string                              `json:"latest_action_mode,omitempty"`
	LatestActionAt          string                              `json:"latest_action_at,omitempty"`
}

// AssessBehavior deliberately separates observable NAT/shared-gateway behavior
// from account attribution. A result can be reviewed without becoming eligible
// for enforcement; policy code still requires authoritative identity and all
// existing shared-access gates.
func AssessBehavior(id, endpointID string, w Window, router BehaviorRouterContext, minBound ...int) (BehaviorAssessment, bool) {
	return AssessBehaviorWithConfig(id, endpointID, w, router, DefaultBehaviorScoringConfig(), minBound...)
}

// AssessBehaviorWithConfig 使用指定的动态评分配置评估共享网关行为。
// 当某个信号被关闭（enabled=false）时，该信号不参与计分，也不计入 SignalGroups 与有效特征组计数；
// 无 EasyMesh/1905 关联依据时无论自定义权重如何配置，均维持 candidate 与 59 分上限不变式。
func AssessBehaviorWithConfig(id, endpointID string, w Window, router BehaviorRouterContext, scoring BehaviorScoringConfig, minBound ...int) (BehaviorAssessment, bool) {
	scoring = NormalizeBehaviorScoringConfig(scoring)
	signalCfg := func(key string) BehaviorScoringSignal {
		sig, _ := scoring.Signal(key)
		return sig
	}

	bound := 2
	if len(minBound) > 0 && minBound[0] >= 1 {
		bound = minBound[0]
	}
	result := BehaviorAssessment{
		ObservationID: id, SensorID: w.SensorID, CampusID: w.CampusID, AccessDomain: w.AccessDomain,
		IP: w.IP, EndpointID: endpointID, Status: "candidate", RuleVersion: BehaviorRuleVersion,
		WindowStart: w.From, WindowEnd: w.To, FirstSeen: w.From, LastSeen: w.LastObservedAt,
		ExpiresAt: w.To.Add(30 * 24 * time.Hour), Router: router, FeatureSamples: w.Samples,
		EventIDs: append([]string{}, w.EventIDs...), Conflicts: append([]string{}, w.Conflicts...),
		SignalGroups: []string{}, Reasons: []string{}, ScoreComponents: []BehaviorScoreComponent{},
		KnownDevices: []KnownDevice{},
	}
	if w.CoverageVerified && w.Complete && len(w.Conflicts) == 0 {
		result.CoverageState = "verified"
	} else if len(w.EventIDs) > 0 {
		result.CoverageState = "partial"
	} else {
		result.CoverageState = "unknown"
	}
	ieeeCfg := signalCfg(SharedScoringSignalIEEE1905Association)
	routerCfg := signalCfg(SharedScoringSignalRouterIdentity)
	if ieeeCfg.Enabled && diversity(w.AssociatedClients) >= bound {
		result.Confidence = ieeeCfg.Weight
		result.SignalGroups = append(result.SignalGroups, SharedScoringSignalIEEE1905Association)
		result.ScoreComponents = append(result.ScoreComponents, BehaviorScoreComponent{
			Signal: SharedScoringSignalIEEE1905Association, Score: ieeeCfg.Weight,
			Explanation: "IEEE 1905.1/EasyMesh 当前关联状态确认多个终端接入同一设备",
		})
		if routerCfg.Enabled && (router.Status == "confirmed" || router.Status == "likely") && router.Role == "router" {
			result.SignalGroups = append(result.SignalGroups, SharedScoringSignalRouterIdentity)
			result.ScoreComponents = append(result.ScoreComponents, BehaviorScoreComponent{
				Signal: SharedScoringSignalRouterIdentity, Score: 0, Explanation: "被动路由器画像与 EasyMesh 接入设备一致",
			})
		}
		sort.Strings(result.SignalGroups)
		if result.CoverageState != "verified" {
			if result.Confidence > 59 {
				result.Confidence = 59
			}
			result.Conflicts = append(result.Conflicts, "capture_coverage_incomplete")
			result.Reasons = append(result.Reasons, "EasyMesh 关联可见，但采集连续性尚未验证")
			return result, true
		}
		result.Status = "candidate"
		result.StrongAnchor = SharedScoringSignalIEEE1905Association
		result.DeviceLowerBound = diversity(w.AssociatedClients)
		result.Reasons = append(result.Reasons, "同一接入设备关联多个终端，等待核对认证出口")
		return result, true
	}
	// Application-declared models and stack variants cannot prove physical clients.
	type signal struct {
		name        string
		values      []string
		explanation string
	}
	signals := []signal{
		{SharedScoringSignalUAOS, w.UAOS, "同一出口反复共现多个操作系统 User-Agent"},
		{SharedScoringSignalTTLPath, w.TTLPaths, "同一方向反复共现不同推测初始 TTL 簇；仍需核验真实多终端接入"},
		{SharedScoringSignalTCPStack, w.TCPStacks, "同一出口反复共现多个 TCP SYN 协议栈指纹"},
		{SharedScoringSignalTLSStack, w.TLSStacks, "同一出口反复共现多个 TLS 客户端指纹"},
		{SharedScoringSignalDHCPStack, w.DHCPProfiles, "同一出口反复共现多个 DHCP 协议栈"},
	}
	behaviorGroups := 0
	enabledGroup := map[string]bool{}
	for _, item := range signals {
		cfg := signalCfg(item.name)
		if !cfg.Enabled {
			continue
		}
		if diversity(item.values) < 2 || !w.repeatedTogether(item.name, item.values) {
			continue
		}
		behaviorGroups++
		enabledGroup[item.name] = true
		// TLS and TCP fingerprints vary across applications and operating-system
		// updates on one endpoint. They corroborate sharing, but do not by
		// themselves prove that multiple endpoint identities sit behind an IP.
		result.Confidence += cfg.Weight
		result.SignalGroups = append(result.SignalGroups, item.name)
		result.ScoreComponents = append(result.ScoreComponents, BehaviorScoreComponent{Signal: item.name, Score: cfg.Weight, Explanation: item.explanation})
	}
	// The dedicated collector is kernel-filtered to payload-free initial SYNs.
	// Its repeated TCP stack coexistence is useful as an operational lead, but
	// it cannot establish physical device count or become likely/confirmed by
	// itself. Ordinary packet-sidecar/application diversity keeps the stricter
	// multi-family gate below.
	dedicatedTCPClue := enabledGroup[SharedScoringSignalTCPStack] &&
		HasCapability(w.Sources, CapabilityDedicatedSynStack) &&
		diversity(w.TCPStacks) >= 3
	if behaviorGroups == 1 && dedicatedTCPClue {
		result.Status = "candidate"
		if result.Confidence > 40 {
			result.Confidence = 40
		}
		result.Reasons = append(result.Reasons, "专用 SYN 采集器发现同一出口反复共现多个 TCP 协议栈，仅作为共享复核候选")
		return result, true
	}
	if router.BrandAttribution && router.Brand != "" && behaviorGroups >= 2 {
		result.SignalGroups = append(result.SignalGroups, "vendor_gateway_identity")
		result.ScoreComponents = append(result.ScoreComponents, BehaviorScoreComponent{
			Signal: "vendor_gateway_identity", Score: 0,
			Explanation: "专属厂商控制面身份仅作为协议栈差异的路由设备佐证",
		})
	}
	// 至少需命中两类已启用的独立信号，且必须包含 ua_os、ttl_path 或 dhcp_stack 之一，
	// 防止仅由单端多应用引发的 tls_stack + tcp_stack 误报。
	hasAnchorProtocol := enabledGroup[SharedScoringSignalUAOS] || enabledGroup[SharedScoringSignalTTLPath] || enabledGroup[SharedScoringSignalDHCPStack]
	if behaviorGroups < 2 || !hasAnchorProtocol {
		return BehaviorAssessment{}, false
	}
	if routerCfg.Enabled {
		if score, explanation, matched := routerIdentityScore(routerCfg.Weight, router.Status, router.Role); matched {
			result.Confidence += score
			result.SignalGroups = append(result.SignalGroups, SharedScoringSignalRouterIdentity)
			result.ScoreComponents = append(result.ScoreComponents, BehaviorScoreComponent{
				Signal:      SharedScoringSignalRouterIdentity,
				Score:       score,
				Explanation: explanation,
			})
		}
	}
	if result.Confidence > 100 {
		result.Confidence = 100
	}
	sort.Strings(result.SignalGroups)
	if result.CoverageState != "verified" {
		if result.Confidence > 59 {
			result.Confidence = 59
		}
		result.Conflicts = append(result.Conflicts, "capture_coverage_incomplete")
		result.Reasons = append(result.Reasons, "采集链路尚未证明完整，仅保留候选观察")
		return result, true
	}
	// Router identity and protocol diversity never establish downstream clients.
	// Keep weak observations below the discovery confirmation threshold.
	result.Status = "candidate"
	if result.Confidence > 59 {
		result.Confidence = 59
	}
	result.Reasons = []string{"协议差异仅供复核，缺少当前窗口的多终端接入证据"}
	return result, true
}
