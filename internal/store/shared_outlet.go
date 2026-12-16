package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"proxy-sentinel/internal/fingerprint"
	"proxy-sentinel/internal/policy"
	"proxy-sentinel/internal/sharedaccess"
)

// The indexed snapshot locates an address. Replaying that address' authentication
// events independently catches logouts and reassignments after the snapshot.
type outletBinding struct {
	IP        string    `json:"ip"`
	MAC       string    `json:"gateway_mac"`
	Account   string    `json:"account_id"`
	Session   string    `json:"session_id"`
	Source    string    `json:"source"`
	Sensor    string    `json:"sensor_id"`
	Campus    string    `json:"campus_id"`
	Domain    string    `json:"access_domain"`
	VLAN      string    `json:"vlan,omitempty"`
	Started   time.Time `json:"started_at"`
	Confirmed time.Time `json:"last_confirmed_at"`
	Snapshots []string  `json:"identity_snapshot_ids,omitempty"`
}

func uniqueOutletSession(w sharedaccess.Window, cfg sharedaccess.Config, sessions []policy.Session) *outletBinding {
	if w.From.Equal(w.To) && !w.From.IsZero() {
		w.From = w.From.Add(-time.Nanosecond)
	}
	account := sharedaccess.ObservationAccount(w, cfg, sessions)
	m, err := cfg.Mapping(w)
	if err != nil || account == "" {
		return nil
	}
	var binding *outletBinding
	for _, s := range sessions {
		if s.IP != w.IP || s.Source != m.Source || s.SensorID != m.IdentitySensorID || s.AccessDomain != m.IdentityAccessDomain || s.CampusID != m.IdentityCampusID || s.StartedAt.After(w.To) || (!s.EndedAt.IsZero() && !s.EndedAt.After(w.From)) {
			continue
		}
		mac, err := net.ParseMAC(s.MAC)
		if err != nil || !validUnicastMAC(mac.String()) || s.AccountID != account || s.ID == "" || s.IdentityIssue != "" || s.BindingConflict {
			return nil
		}
		if binding != nil && (binding.MAC != mac.String() || binding.Session != s.ID || binding.VLAN != s.VLAN) {
			return nil
		}
		binding = &outletBinding{IP: w.IP, MAC: mac.String(), Account: account, Session: s.ID, Source: s.Source, Sensor: s.SensorID, Campus: s.CampusID, Domain: s.AccessDomain, VLAN: s.VLAN, Started: s.StartedAt, Confirmed: s.ConfirmedAt, Snapshots: s.IdentitySnapshotIDs}
	}
	return binding
}

type outletLocator struct {
	ip, mac, vlan, account string
	period                 int
}

// A gateway can have multiple addresses. Ambiguous matches are kept out of the
// IP-keyed work queue. Absence and conflict must remain distinguishable at the
// DHCP fallback boundary.
func (s *DBStore) locateOutlet(ctx context.Context, m sharedaccess.IdentityMapping, ip, mac string) (outletLocator, bool, error) {
	pred := "p.ip=$5"
	key := ip
	if mac != "" {
		pred = "regexp_replace(lower(coalesce(p.document->>'mac','')),'[^0-9a-f]','','g')=$5"
		key = strings.ReplaceAll(strings.ToLower(mac), ":", "")
	}
	rows, err := s.pg.db.QueryContext(ctx, `SELECT p.ip,coalesce(p.document->>'mac',''),coalesce(p.document->>'vlan',''),coalesce(nullif(p.document->>'reconcile_interval_seconds','')::int,0),coalesce(p.account_id,'')
 FROM account_identity_session_projection p WHERE p.source=$1 AND p.sensor_id=$2 AND p.campus_id=$3 AND p.access_domain=$4 AND `+pred+`
 AND coalesce(p.document->>'ended_at','')='' AND coalesce(p.document->>'mac','')<>'' LIMIT 2`, m.Source, m.IdentitySensorID, m.IdentityCampusID, m.IdentityAccessDomain, key)
	if err != nil {
		return outletLocator{}, false, err
	}
	defer rows.Close()
	var found outletLocator
	count := 0
	for rows.Next() {
		count++
		if err = rows.Scan(&found.ip, &found.mac, &found.vlan, &found.period, &found.account); err != nil {
			return outletLocator{}, false, err
		}
	}
	if err = rows.Err(); err != nil {
		return outletLocator{}, false, err
	}
	hw, err := net.ParseMAC(found.mac)
	if count != 1 || err != nil || !validUnicastMAC(hw.String()) || found.period < 1 || found.period > 86400 {
		return outletLocator{}, count > 0, nil
	}
	found.mac = hw.String()
	return found, true, nil
}

func (s *DBStore) verifyOutlet(ctx context.Context, cfg sharedaccess.Config, w sharedaccess.Window, m sharedaccess.IdentityMapping, l outletLocator) (*outletBinding, string, error) {
	if l.ip == "" {
		return nil, "", nil
	}
	// The same authority timeline gates attribution and policy. A later queue
	// change cannot invalidate a covered packet or fill a gap in its history.
	w.IP = l.ip
	sessions, err := s.SharedIdentitySessions(ctx, m, w.IP, w.From, w.To, l.period)
	if err != nil {
		return nil, "", err
	}
	for _, session := range sessions {
		if session.IdentityIssue != "" {
			return nil, session.IdentityIssue, nil
		}
	}
	binding := uniqueOutletSession(w, cfg, sessions)
	if binding != nil && binding.MAC == l.mac && binding.VLAN == l.vlan {
		return binding, "", nil
	}
	return nil, "", nil
}

func routerRoleReviewReason(r sharedaccess.BehaviorRouterContext) string {
	if r.RoleSource == "dhcp" && r.Model != "" {
		switch r.RoleInput {
		case "hostname":
			return "型号仅来自 DHCP 主机名，缺少独立路由器角色证据"
		case "":
			return "DHCP 型号记录缺少匹配字段，无法确认路由器角色"
		}
	}
	return "路由器角色证据不足"
}

func (s *DBStore) outletRouter(ctx context.Context, w sharedaccess.Window, l outletLocator) (sharedaccess.BehaviorRouterContext, error) {
	var r sharedaccess.BehaviorRouterContext
	at := w.To
	if w.Activity != nil {
		at = w.Activity.At
	}
	authVLAN := ""
	if authHasVLAN(l.vlan) {
		authVLAN = strings.TrimSpace(l.vlan)
	}
	err := s.pg.db.QueryRowContext(ctx, `SELECT r.assessment_id,r.role,r.status,r.confidence,r.brand,r.model,
 CASE WHEN f.explicit_role THEN f.evidence_id ELSE '' END,f.rule_id,f.source_family,f.input,f.event_id,f.value_excerpt,f.rule_version
 FROM router_assessments r JOIN LATERAL (
 SELECT f.evidence_id,f.rule_id,f.rule_version,left(coalesce(f.data->>'raw_value',''),512) AS value_excerpt,f.source_family,coalesce(f.data->>'model','') AS model,coalesce(f.data->>'input','') AS input,coalesce(f.data->'event_ids'->>0,'') AS event_id,
 (f.rule_id IN ('ssdp-advertised-internet-gateway','first-hop-redundancy-router-role') OR
 (f.data->>'strength'='strong' AND coalesce(f.data->>'model','')<>'' AND
 (f.source_family='dhcp' AND f.data->>'input'='vendor_class' OR f.source_family IN ('lldp','cdp','snmp_management','ssdp') AND f.data->>'input' IN ('lldp_system_description','cdp_platform','cdp_software','http_server','software') OR f.source_family='http_management' AND f.data->>'input' IN ('http_server','http_title')))) IS TRUE AS explicit_role
 FROM router_evidence_facts f WHERE f.assessment_id=r.assessment_id AND f.data->>'sensor_id'=$3 AND f.data->>'role'='router'
 AND lower(f.mac)=lower(r.mac) AND f.data->>'association_quality' IN ('mac','endpoint')
 AND (f.vlan='' OR $4='' OR f.vlan=$4 OR f.vlan=$5) AND f.first_seen<=$2 AND f.expires_at>$2 AND NOT f.conflict AND NOT f.exclusion AND f.score>0
 AND f.source_family NOT IN ('shared_gateway_behavior','client_fingerprint','weak_stack') AND coalesce(f.data->>'brand_reference_only','false')<>'true'
 ORDER BY explicit_role DESC,f.score DESC,f.last_seen DESC,f.evidence_id LIMIT 1) f ON true
 WHERE r.device_key='mac:'||$1 AND r.mac<>'' AND r.role='router'
 AND (r.status IN ('likely','confirmed') OR f.model<>'' OR f.explicit_role)
 AND NOT r.ambiguous AND NOT r.brand_reference_only AND NOT r.infrastructure AND r.expires_at>$2 AND r.first_seen<=$2
 AND NOT EXISTS (SELECT 1 FROM router_evidence_facts x WHERE x.assessment_id=r.assessment_id AND (x.conflict OR x.exclusion)
 AND coalesce(x.data->>'conflict_code','')<>'ordinary_endpoint' AND x.first_seen<=$2 AND x.expires_at>$2)
 ORDER BY f.explicit_role DESC,r.status_rank DESC,r.confidence DESC,r.assessment_id LIMIT 1`, l.mac, at, w.SensorID, authVLAN, strconv.Itoa(int(w.ClientVLAN))).Scan(&r.AssessmentID, &r.Role, &r.Status, &r.Confidence, &r.Brand, &r.Model, &r.RoleEvidenceID, &r.RoleRule, &r.RoleSource, &r.RoleInput, &r.RoleEventID, &r.RoleValueExcerpt, &r.RoleRuleVersion)
	if err == sql.ErrNoRows {
		return r, nil
	}
	return r, err
}

const (
	outletMissingBinding  = "缺少同窗认证绑定"
	outletBindingConflict = "认证绑定冲突或无效"
	outletMirrorMismatch  = "镜像 MAC 或 VLAN 与认证出口不符"
	outletUncovered       = "认证源记录未覆盖镜像证据时段"
	outletChangesPending  = "证据时段内的认证变更待处理"
	outletIndexPending    = "证据时段内的认证快照索引待完成"
)

func outletBindingReviewReason(issue string) string {
	switch issue {
	case "identity_source_interrupted", "identity_window_uncovered":
		return outletUncovered
	case "identity_processing_pending":
		return outletChangesPending
	case "identity_snapshot_index_pending":
		return outletIndexPending
	case "identity_snapshot_capture_conflict":
		return outletBindingConflict
	case "":
		return outletMissingBinding
	default:
		return "认证会话未覆盖证据时窗或身份源有缺口"
	}
}

func (s *DBStore) assessOutlet(ctx context.Context, cfg sharedaccess.Config, window *sharedaccess.Window, item sharedaccess.BehaviorAssessment) (sharedaccess.BehaviorAssessment, error) {
	w := *window
	m, err := cfg.Mapping(w)
	if err != nil || !item.Current || len(w.EventIDs) == 0 || (w.Activity == nil && len(w.TLSStacks) == 0 && w.GatewayMAC == "") {
		return item, nil
	}
	secondary := w.HasRepeatedFeature("ttl_path") && w.HasRepeatedFeature("tls_stack")
	l, exists, err := s.locateOutlet(ctx, m, w.IP, "")
	if err != nil {
		return item, err
	}
	observed := l
	if w.Activity != nil {
		observed.mac = w.Activity.MAC
	}
	var r sharedaccess.BehaviorRouterContext
	if observed.mac != "" {
		r, err = s.outletRouter(ctx, w, observed)
		if err != nil {
			return item, err
		}
	}
	if r.AssessmentID != "" {
		item.Router = r
		item.EndpointID = "mac:" + observed.mac
		item.Confidence = max(item.Confidence, min(59, r.Confidence))
		if !slices.Contains(item.SignalGroups, "router_identity") {
			item.SignalGroups = append(item.SignalGroups, "router_identity")
		}
		item.ScoreComponents = append(item.ScoreComponents, sharedaccess.BehaviorScoreComponent{Signal: "router_identity", Score: min(59, r.Confidence), Explanation: "镜像源 MAC 对应路由器画像"})
	} else if !secondary && w.StrongAnchor == "" {
		return item, nil
	}
	if l.ip == "" {
		item.ReviewReason = outletMissingBinding
		if exists {
			item.ReviewReason = outletBindingConflict
		}
		return item, nil
	}
	if w.MixedClientVLAN || !outletVLANMatches(m.Source, l.vlan, w.ClientOuterVLAN, w.ClientVLAN) || w.GatewayMAC != "" && w.GatewayMAC != l.mac || w.Activity != nil && w.Activity.MAC != l.mac {
		item.ReviewReason = outletMirrorMismatch
		return item, nil
	}
	identityWindow := w
	if r.AssessmentID != "" && w.Activity != nil {
		identityWindow.From, identityWindow.To, identityWindow.LastObservedAt = w.Activity.At, w.Activity.At, w.Activity.At
	}
	b, issue, err := s.verifyOutlet(ctx, cfg, identityWindow, m, l)
	if err != nil || b == nil {
		reason := outletBindingReviewReason(issue)
		if err == nil && l.account != "" {
			// 展示与处置分层：4K 快照已有唯一在线账号时保留展示标识，同时保持零自动处置。
			item.AccountID = l.account
			item.EndpointID = "mac:" + l.mac
			if issue == "identity_source_interrupted" || issue == "identity_window_uncovered" {
				reason = "认证同步曾有短暂波动，暂不自动处置"
			} else {
				reason = reason + "，暂不自动处置"
			}
		}
		item.ReviewReason = reason
		return item, err
	}
	item.AccountID = b.Account
	item.EndpointID = "mac:" + b.MAC
	item.OutletEvidence, _ = json.Marshal(b)
	if r.AssessmentID != "" {
		// B3 通道：当 DHCP 强路由器型号来自主机名时，若同时满足认证 MAC 的 OUI 厂商一致、
		// 非普通终端/无线网卡且同窗已触发双 TTL+多 TLS 共享行为，则补齐角色证据放通认证路由器确认。
		if r.RoleEvidenceID == "" && r.RoleSource == "dhcp" && r.RoleInput == "hostname" && r.Model != "" && r.RoleEventID != "" &&
			secondary && w.Activity != nil && (!authHasVLAN(l.vlan) || w.Activity.VLAN != 0) &&
			dhcpRouterBrandMatchesOUI(r.Brand, b.MAC) {
			ordinary, checkErr := s.isOrdinaryEndpointOrWirelessNIC(ctx, b.MAC)
			if checkErr == nil && !ordinary {
				if eid, eidErr := s.dhcpCorroboratedEvidenceID(ctx, r.AssessmentID, w.SensorID, b.MAC, w.Activity.At); eidErr == nil && eid != "" {
					r.RoleEvidenceID = eid
					item.Router = r
				}
			}
		}
		switch {
		case r.RoleEvidenceID == "":
			item.ReviewReason = routerRoleReviewReason(r)
		case r.RoleEventID == "":
			item.ReviewReason = "路由器角色证据缺少原始事件引用"
		case w.Activity == nil:
			item.ReviewReason = "缺少认证出口的镜像活动"
		case authHasVLAN(l.vlan) && w.Activity.VLAN == 0:
			item.ReviewReason = "镜像活动缺少认证出口的 VLAN 标签"
		default:
			item.ReviewReason = "镜像活动与路由器证据待核验"
			window.RouterProof = &sharedaccess.RouterProof{AssessmentID: r.AssessmentID, RoleEvidenceID: r.RoleEvidenceID, RuleID: r.RoleRule, Account: b.Account, Session: b.Session, MAC: b.MAC}
			window.ID = policy.StableID(w.ID, r.AssessmentID, r.RoleEvidenceID, b.Account, b.Session, w.Activity.EventID)
			item.ObservationID = window.ID
		}
		item.Reasons = append([]string{"认证出口有镜像活动，认证 MAC 对应路由器画像"}, item.Reasons...)
	}
	// B4 通道：对于长在线无 DHCP/SSDP 报文的家用路由器，当未生成 RouterProof 但当前窗口具备
	// 重复双 TTL+多 TLS 共享特征与同会话活动包时，结合 IEEE OUI 与同会话跨日持久频次进行零误报交叉确认。
	if window.RouterProof == nil && secondary && w.Activity != nil && (!authHasVLAN(l.vlan) || w.Activity.VLAN != 0) {
		if proof, err := s.evaluatePersistentNATProof(ctx, *window, b); err == nil && proof != nil {
			window.PersistentProof = proof
			window.ID = policy.StableID(w.ID, proof.Basis, b.Account, b.Session, w.Activity.EventID)
			item.ObservationID = window.ID
			if proof.Basis == sharedaccess.PersistentRouterOUINAT {
				if !slices.Contains(item.SignalGroups, "router_identity") {
					item.SignalGroups = append(item.SignalGroups, "router_identity")
				}
				if item.Router.Role == "" {
					item.Router.Role = "router"
				}
				if item.Router.Brand == "" {
					item.Router.Brand = proof.MatchedBrand
				}
				item.ReviewReason = "纯路由厂商持久共享特征待核验"
			} else {
				item.ReviewReason = "跨日双 TTL 持久共享特征待核验"
			}
		}
	}
	return item, nil
}

func (s *DBStore) lookupGatewayBinding(ctx context.Context, cfg sharedaccess.Config, w sharedaccess.Window, mac string) (*outletBinding, bool, error) {
	m, err := cfg.Mapping(w)
	if err != nil {
		return nil, false, nil
	}
	l, exists, err := s.locateOutlet(ctx, m, w.IP, mac)
	if err != nil || !exists || l.ip == "" {
		return nil, exists, err
	}
	binding, _, err := s.verifyOutlet(ctx, cfg, w, m, l)
	return binding, true, err
}

// An authenticated school gateway can also advertise IGD or have mesh clients.
// Consult the registered MAC and the active role evidence before either verdict.
func (s *DBStore) excludeInfrastructureOutlet(ctx context.Context, w *sharedaccess.Window, item *sharedaccess.BehaviorAssessment) error {
	mac, at := w.GatewayMAC, w.To
	if w.RouterProof != nil && w.Activity != nil {
		mac, at = w.RouterProof.MAC, w.Activity.At
	} else if w.PersistentProof != nil && w.Activity != nil {
		mac, at = w.PersistentProof.MAC, w.Activity.At
	}
	if mac == "" {
		return nil
	}
	var owned bool
	err := s.pg.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM endpoint_entities
 WHERE (endpoint_id='mac:'||$1 OR primary_mac IN ($1,upper($1))) AND merge_status='active'
 AND registration_status='registered' AND ownership_class='infrastructure')
 OR EXISTS(SELECT 1 FROM router_assessments r JOIN router_evidence_facts f USING(assessment_id)
 WHERE r.device_key='mac:'||$1 AND r.infrastructure AND f.data->>'infrastructure'='true'
 AND f.data->>'sensor_id'=$2 AND f.first_seen<=$3 AND f.expires_at>$3)`, strings.ToLower(mac), w.SensorID, at).Scan(&owned)
	if err != nil || !owned {
		return err
	}
	w.Conflicts = append(w.Conflicts, "infrastructure_ownership")
	w.RouterProof = nil
	w.PersistentProof = nil
	item.Conflicts = w.Conflicts
	item.Status, item.ConfirmationBasis, item.ReviewReason = "candidate", "", "出口具有基础设施归属证据"
	return nil
}

var lookupOUIVendor = func(mac string) string {
	return strings.TrimSpace(fingerprint.Default().Identify(mac).Vendor)
}

// classifyRouterOUIVendor 将 MAC 对应的 IEEE OUI 厂商归类为纯路由厂商（pure_router）或双栖路由厂商（dual_router）。
// 普通 PC/手机/芯片网卡厂商（Intel/Realtek/Apple/OPPO/vivo 等）返回空分类，不进入持久 NAT 晋升通道。
func classifyRouterOUIVendor(mac string) (vendor, brand, kind string) {
	vendor = lookupOUIVendor(mac)
	if vendor == "" {
		return "", "", ""
	}
	lower := strings.ToLower(vendor)
	pureVendors := []struct {
		brand   string
		needles []string
	}{
		{"TP-Link", []string{"tp-link", "tp link"}},
		{"Phicomm", []string{"phicomm"}},
		{"Mercury", []string{"mercury communication"}},
		{"Tenda", []string{"tenda technology", "shenzhen tenda"}},
		{"FAST", []string{"shenzhen fast technologies"}},
		{"D-Link", []string{"d-link", "dlink"}},
		{"NETGEAR", []string{"netgear"}},
		{"Linksys", []string{"linksys"}},
		{"GL.iNet", []string{"gl technologies", "gl.inet"}},
		{"Mercusys", []string{"mercusys"}},
		{"MikroTik", []string{"mikrotik"}},
		{"DrayTek", []string{"draytek"}},
		{"iKuai", []string{"ikuai"}},
		{"TOTOLINK", []string{"totolink", "zioncom"}},
		{"Sagemcom", []string{"sagemcom"}},
	}
	for _, item := range pureVendors {
		for _, needle := range item.needles {
			if strings.Contains(lower, needle) {
				return vendor, item.brand, "pure_router"
			}
		}
	}
	dualVendors := []struct {
		brand   string
		needles []string
	}{
		{"Xiaomi", []string{"xiaomi"}},
		{"Huawei", []string{"huawei"}},
		{"ASUS", []string{"asustek", "asus"}},
		{"ZTE", []string{"zte"}},
		{"Ruijie", []string{"ruijie"}},
		{"H3C", []string{"new h3c", "hangzhou h3c", "h3c"}},
		{"China Mobile", []string{"china mobile"}},
	}
	for _, item := range dualVendors {
		for _, needle := range item.needles {
			if strings.Contains(lower, needle) {
				return vendor, item.brand, "dual_router"
			}
		}
	}
	return vendor, "", ""
}

// dhcpRouterBrandMatchesOUI 核验 DHCP 主机名识别出的路由器品牌与认证 MAC 的 IEEE OUI 厂商是否一致，
// 防止普通终端人为修改主机名为路由器型号时触发误报。
func dhcpRouterBrandMatchesOUI(routerBrand, mac string) bool {
	rb := strings.ToLower(strings.TrimSpace(routerBrand))
	if rb == "" {
		return false
	}
	_, ouiBrand, kind := classifyRouterOUIVendor(mac)
	if kind == "" || ouiBrand == "" {
		return false
	}
	return strings.EqualFold(rb, ouiBrand)
}

func (s *DBStore) dhcpCorroboratedEvidenceID(ctx context.Context, assessmentID, sensorID, mac string, at time.Time) (string, error) {
	var eid string
	err := s.pg.db.QueryRowContext(ctx, `SELECT f.evidence_id
 FROM router_evidence_facts f
 WHERE f.assessment_id=$1 AND f.data->>'sensor_id'=$2 AND lower(f.mac)=lower($3)
  AND f.source_family='dhcp' AND f.data->>'input'='hostname' AND f.data->>'role'='router'
  AND f.data->>'strength'='strong' AND coalesce(f.data->>'model','')<>''
  AND f.first_seen<=$4 AND f.expires_at>$4 AND NOT f.conflict AND NOT f.exclusion AND f.score>0
  AND coalesce(f.data->>'brand_reference_only','false')<>'true'
 ORDER BY f.score DESC,f.last_seen DESC,f.evidence_id LIMIT 1`, assessmentID, sensorID, mac, at).Scan(&eid)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return eid, err
}

// isOrdinaryEndpointOrWirelessNIC 查验认证 MAC 在终端画像表中是否已明确识别为普通终端或无线网卡，
// 作为纯路由/双栖路由持久确认通道的零误报护栏。
func (s *DBStore) isOrdinaryEndpointOrWirelessNIC(ctx context.Context, mac string) (bool, error) {
	var role, summaryText string
	err := s.pg.db.QueryRowContext(ctx, `SELECT lower(coalesce(role,'')),lower(coalesce(summary::text,''))
 FROM endpoint_recognition_summary WHERE endpoint_id=$1`, "mac:"+strings.ToLower(strings.TrimSpace(mac))).Scan(&role, &summaryText)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	switch role {
	case "desktop", "mobile", "tablet", "laptop", "phone", "printer", "camera", "iot", "media_device", "server", "virtual_machine", "switch", "firewall", "access_point", "ap":
		return true, nil
	}
	for _, marker := range []string{"wireless adapter", "wi-fi adapter", "wifi adapter", "usb wireless", "usb wifi", "pcie wireless", "pcie wifi", "无线网卡", "usb网卡", "pcie网卡", "tl-wn", "tl-wdn", "tl-xdn", "archer tx", "archer tbe", "archer txe"} {
		if strings.Contains(summaryText, marker) {
			return true, nil
		}
	}
	return false, nil
}

// projectedSessionStartedAt 按主键点查 account_identity_session_projection，获取当前连续认证会话的
// 真实原始上线时间（避免 30 分钟全量快照回放将 b.Started 截断为最近一次快照时间，从而卡死跨时段统计）。
func (s *DBStore) projectedSessionStartedAt(ctx context.Context, b *outletBinding) (time.Time, error) {
	if b == nil || b.Source == "" || b.Sensor == "" || b.Campus == "" || b.Domain == "" || b.Session == "" || b.IP == "" || b.Account == "" {
		return time.Time{}, nil
	}
	var raw string
	err := s.pg.db.QueryRowContext(ctx, `SELECT coalesce(nullif(document->>'started_at',''), nullif(document->>'first_confirmed_at',''), '')
 FROM account_identity_session_projection
 WHERE source=$1 AND sensor_id=$2 AND campus_id=$3 AND access_domain=$4
  AND session_id=$5 AND ip=$6 AND account_id=$7`,
		b.Source, b.Sensor, b.Campus, b.Domain, b.Session, b.IP, b.Account).Scan(&raw)
	if err == sql.ErrNoRows {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	if ts, parseErr := time.Parse(time.RFC3339Nano, raw); parseErr == nil {
		return ts.UTC(), nil
	}
	if ts, parseErr := time.Parse(time.RFC3339, raw); parseErr == nil {
		return ts.UTC(), nil
	}
	return time.Time{}, nil
}

// evaluatePersistentNATProof 针对长在线无 DHCP/SSDP 报文的认证出口，仅走 shared_findings_account_observed_idx
// 部分索引（毫秒级，严禁回查 32GB shared_behavior_observations）统计同认证会话近 7 天共享频次，
// 结合 IEEE OUI 与双初始 TTL 簇交叉核验生成可审计的 PersistentNATProof。
func (s *DBStore) evaluatePersistentNATProof(ctx context.Context, w sharedaccess.Window, b *outletBinding) (*sharedaccess.PersistentNATProof, error) {
	if b == nil || w.Activity == nil {
		return nil, nil
	}
	vendor, brand, kind := classifyRouterOUIVendor(b.MAC)
	if kind == "" {
		return nil, nil
	}
	crossTTL := w.HasCrossTTL64And128()
	// 双栖路由厂商 OUI 通道严格要求当前窗口同方向反复共现 64+128 双初始 TTL 簇。
	if kind == "dual_router" && !crossTTL {
		return nil, nil
	}
	ordinary, err := s.isOrdinaryEndpointOrWirelessNIC(ctx, b.MAC)
	if err != nil || ordinary {
		return nil, err
	}
	since := w.Activity.At.Add(-7 * 24 * time.Hour)
	sessionStarted := b.Started
	// SharedIdentitySessions 回放快照窗时会把 StartedAt 截断到最近一次全量快照时间（如 30m 前）；
	// 此处按 6 列主键点查同会话原始 started_at，既恢复长在线会话的 7 天回溯窗，又严格保留换会话截断护栏。
	if !sessionStarted.IsZero() && sessionStarted.After(since) {
		projectedStarted, projErr := s.projectedSessionStartedAt(ctx, b)
		if projErr != nil {
			return nil, projErr
		}
		if !projectedStarted.IsZero() && projectedStarted.Before(sessionStarted) {
			sessionStarted = projectedStarted
		}
	}
	// 严格限定在当前连续认证会话生命周期内，杜绝动态 IP 换人或前后串行登录被拼合。
	if !sessionStarted.IsZero() && sessionStarted.After(since) {
		since = sessionStarted
	}
	var cnt, days, hours int
	var hasCurDay, hasCurHour bool
	err = s.pg.db.QueryRowContext(ctx, `SELECT count(*),
 count(DISTINCT date_trunc('day', observed_at)),
 count(DISTINCT date_trunc('hour', observed_at)),
 coalesce(bool_or(date_trunc('day', observed_at)=date_trunc('day', $4::timestamptz)), false),
 coalesce(bool_or(date_trunc('hour', observed_at)=date_trunc('hour', $4::timestamptz)), false)
 FROM shared_access_findings
 WHERE account_id<>'' AND account_id=$1 AND ip=$2::inet AND observed_at>=$3
  AND outcome IN ('candidate','confirmed','router_pending')`, b.Account, b.IP, since, w.Activity.At).Scan(&cnt, &days, &hours, &hasCurDay, &hasCurHour)
	if err != nil {
		return nil, err
	}
	totalCnt := cnt + 1
	totalDays := days
	if !hasCurDay {
		totalDays++
	}
	totalHours := hours
	if !hasCurHour {
		totalHours++
	}
	basis := sharedaccess.PersistentRouterOUINAT
	if kind == "dual_router" {
		basis = sharedaccess.PersistentCrossTTLNAT
	}
	proof := &sharedaccess.PersistentNATProof{
		Basis:          basis,
		Account:        b.Account,
		Session:        b.Session,
		MAC:            b.MAC,
		OUIVendor:      vendor,
		MatchedBrand:   brand,
		ObservedCount:  totalCnt,
		ObservedDays:   totalDays,
		ObservedHours:  totalHours,
		CrossTTL64_128: crossTTL,
	}
	candidate := w
	candidate.PersistentProof = proof
	if !candidate.HasPersistentNATProof() {
		return nil, nil
	}
	return proof, nil
}

// authHasVLAN 判断认证会话是否上报了有效 VLAN 编号；
// 深澜 4K 等认证源在三层接入或未配置 VLAN 场景下常上报 "0"，应视为无 VLAN 而非有效编号。
func authHasVLAN(auth string) bool {
	trimmed := strings.TrimSpace(auth)
	return trimmed != "" && trimmed != "0"
}

// NCU encodes a QinQ pair as outer*10000+inner. A single visible tag
// cannot establish the missing outer domain of a double-tagged binding.
func outletVLANMatches(source, auth string, outer, inner uint16) bool {
	if !authHasVLAN(auth) || inner == 0 {
		return true
	}
	value, err := strconv.Atoi(strings.TrimSpace(auth))
	if err != nil || value <= 0 {
		return false
	}
	if source == "ncu-srun4k" && value >= 10000 {
		return outer != 0 && value/10000 == int(outer) && value%10000 == int(inner)
	}
	return value == int(inner)
}

// AuthenticatedRouterSamplingKeys reads only active session coordinates.
// These hints affect output selection. Evidence and attribution are rechecked
// against event time by the shared-observation worker.
func (s *PostgresStore) AuthenticatedRouterSamplingKeys(ctx context.Context, sensor, campus, domain string) (map[sharedaccess.OutletKey]struct{}, error) {
	// 通过两段 MATERIALIZED CTE 锁定执行计划：先按映射与活跃路由器缩窄到数百条目标，再通过索引核验路由器证据与基础设施排除，
	// 最后走 account_identity_projection_current_mac_lookup 精确关联在线会话，避免统计失真触发百万级笛卡尔嵌套循环或全表扫描。
	rows, err := s.db.QueryContext(ctx, `WITH active_routers AS MATERIALIZED (
SELECT m.identity_source,m.identity_sensor_id,m.identity_campus_id,m.identity_access_domain,
 m.sensor_id,r.assessment_id,r.mac,replace(lower(r.mac),':','') AS mac_hex
FROM shared_observation_mappings m
JOIN router_assessments r ON r.role='router' AND r.mac<>'' AND r.expires_at>now()
 AND NOT r.infrastructure AND NOT r.ambiguous AND NOT r.brand_reference_only
WHERE m.active AND m.valid_from<=now() AND m.valid_until>now() AND m.sensor_id=$1 AND m.campus_id=$2 AND m.access_domain=$3
),
verified_routers AS MATERIALIZED (
SELECT ar.identity_source,ar.identity_sensor_id,ar.identity_campus_id,ar.identity_access_domain,
 ar.mac,ar.mac_hex
FROM active_routers ar
WHERE NOT EXISTS (SELECT 1 FROM endpoint_entities e WHERE (e.endpoint_id='mac:'||lower(ar.mac) OR e.primary_mac IN (lower(ar.mac),upper(ar.mac)))
   AND e.merge_status='active' AND e.registration_status='registered' AND e.ownership_class='infrastructure')
 AND EXISTS (SELECT 1 FROM router_evidence_facts f WHERE f.assessment_id=ar.assessment_id AND f.expires_at>now()
   AND f.data->>'sensor_id'=ar.sensor_id AND NOT f.conflict AND NOT f.exclusion AND f.score>0
   AND f.data->>'role'='router' AND f.source_family NOT IN ('client_fingerprint','weak_stack','shared_gateway_behavior')
   AND coalesce(f.data->>'brand_reference_only','false')<>'true')
)
SELECT DISTINCT p.ip,vr.mac
FROM verified_routers vr
JOIN account_identity_session_projection p
 ON regexp_replace(lower(coalesce(p.document->>'mac','')),'[^0-9a-f]','','g')=vr.mac_hex
 AND coalesce(p.document->>'ended_at','')='' AND coalesce(p.document->>'mac','')<>''
 AND p.source=vr.identity_source AND p.sensor_id=vr.identity_sensor_id
 AND p.campus_id=vr.identity_campus_id AND p.access_domain=vr.identity_access_domain
 AND p.ip<>''
ORDER BY p.ip,vr.mac LIMIT 2048`, sensor, campus, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make(map[sharedaccess.OutletKey]struct{})
	for rows.Next() {
		var ip, mac string
		if err := rows.Scan(&ip, &mac); err != nil {
			return nil, err
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		hw, err := net.ParseMAC(mac)
		if err != nil || len(hw) != 6 || !validUnicastMAC(mac) {
			continue
		}
		keys[sharedaccess.OutletKey{IP: addr, MAC: [6]byte(hw)}] = struct{}{}
	}
	return keys, rows.Err()
}
