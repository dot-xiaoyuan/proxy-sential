package behavioranomaly

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Evaluator 为无 I/O 的纯异常上网行为评估引擎，严格遵守分层架构边界。
type Evaluator struct {
	cfg                Config
	suffixIndicators   map[string]DomainIndicator
	containsIndicators []DomainIndicator
	portIndicators     map[int]PortIndicator
	whitelistDomains   []string
	whitelistIPs       map[string]struct{}
	whitelistCIDRs     []netip.Prefix
}

// NewEvaluator 结合默认离线规则包与用户自定义规则/白名单构建评估器。
func NewEvaluator(cfg Config, customRules []CustomRule) *Evaluator {
	normCfg := cfg.Normalize()
	e := &Evaluator{
		cfg:                normCfg,
		suffixIndicators:   make(map[string]DomainIndicator, len(BuiltinDomainIndicators)+len(customRules)),
		containsIndicators: make([]DomainIndicator, 0, 8),
		portIndicators:     make(map[int]PortIndicator, len(BuiltinHighRiskPorts)),
		whitelistDomains:   append([]string(nil), BuiltinCampusNoiseWhitelist...),
		whitelistIPs:       map[string]struct{}{},
	}
	for _, ind := range BuiltinDomainIndicators {
		if ind.RuleKey == "restricted_overseas_media" && !normCfg.EnableOverseasMedia {
			continue
		}
		if ind.MatchBy == "contains" {
			e.containsIndicators = append(e.containsIndicators, ind)
		} else {
			if _, exists := e.suffixIndicators[ind.Pattern]; !exists {
				e.suffixIndicators[ind.Pattern] = ind
			}
		}
	}
	for _, p := range BuiltinHighRiskPorts {
		e.portIndicators[p.Port] = p
	}
	for _, r := range customRules {
		if !r.Enabled {
			continue
		}
		val := strings.ToLower(strings.TrimSpace(r.Value))
		if val == "" {
			continue
		}
		switch r.RuleType {
		case RuleTypeWhitelistDomain:
			e.whitelistDomains = append(e.whitelistDomains, strings.TrimPrefix(val, "."))
		case RuleTypeWhitelistIP:
			if prefix, err := netip.ParsePrefix(val); err == nil {
				e.whitelistCIDRs = append(e.whitelistCIDRs, prefix.Masked())
			} else {
				e.whitelistIPs[val] = struct{}{}
			}
		case RuleTypeIntelDomain:
			cat := r.Category
			if cat == "" {
				cat = CategoryMalwareMining
			}
			sev := r.Severity
			if sev == "" {
				sev = SeverityHigh
			}
			label := strings.TrimSpace(r.Label)
			if label == "" {
				label = "自定义情报域名"
			}
			p := strings.TrimPrefix(val, ".")
			e.suffixIndicators[p] = DomainIndicator{
				Pattern:  p,
				MatchBy:  "suffix",
				Category: cat,
				RuleKey:  "custom_intel_domain",
				RuleName: label,
				Severity: sev,
				Score:    severityToDefaultScore(sev),
				Label:    label,
				Source:   r.Source,
			}
		case RuleTypeHighRiskPort:
			if port, err := strconv.Atoi(val); err == nil && port > 0 && port <= 65535 {
				cat := r.Category
				if cat == "" {
					cat = CategoryMalwareMining
				}
				sev := r.Severity
				if sev == "" {
					sev = SeverityHigh
				}
				label := strings.TrimSpace(r.Label)
				if label == "" {
					label = fmt.Sprintf("自定义高危端口 %d", port)
				}
				e.portIndicators[port] = PortIndicator{
					Port:     port,
					Category: cat,
					RuleKey:  "custom_high_risk_port",
					RuleName: label,
					Severity: sev,
					Score:    severityToDefaultScore(sev),
					Label:    label,
				}
			}
		}
	}
	return e
}

// Evaluate 执行四类场景统一评估，输出按风险分降序排列的可解释线索。
func (e *Evaluator) Evaluate(batch ObservationBatch) []Finding {
	if !e.cfg.Enabled {
		return nil
	}
	now := batch.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	bucketDate := now.UTC().Format("2006-01-02")
	var findings []Finding

	// 1. 恶意情报 / 矿池 / 翻墙 / 涉黄涉赌 / 内网穿透 / OOB 域名评估
	domainFindings := e.evalDomainIndicators(batch.DomainHits, bucketDate, now)
	miningDomainIPs := make(map[string]struct{})
	for _, f := range domainFindings {
		if f.RuleKey == "crypto_mining_domain" {
			miningDomainIPs[f.SubjectIP] = struct{}{}
		}
	}
	findings = append(findings, domainFindings...)

	// 2. DNS 隧道 / 高熵长子域评估
	subFindings := e.evalSubdomainBursts(batch.SubdomainBursts, bucketDate, now)
	findings = append(findings, subFindings...)

	// 3. 7 天个人历史基线偏离与深夜异常爆发
	baseFindings := e.evalBaselines(batch.Baselines, bucketDate, now)
	findings = append(findings, baseFindings...)

	// 汇总各主机 24h 端口扇出数，用于过滤 BT/P2P 高扇出主机造成的纯端口误报
	hostPortFanout := make(map[string]int64, len(batch.PortFanouts))
	for _, pf := range batch.PortFanouts {
		ip := strings.TrimSpace(pf.SubjectIP)
		if ip != "" && pf.UniquePorts24h > hostPortFanout[ip] {
			hostPortFanout[ip] = pf.UniquePorts24h
		}
	}

	// 4. 高危矿池/远控/横向移动端口访问（叠加高扇出排除、持续时段与目标 IP 收敛校验）
	portFindings := e.evalRiskPorts(batch.RiskPorts, miningDomainIPs, hostPortFanout, bucketDate, now)
	findings = append(findings, portFindings...)

	// 5. 极端端口扇出 / P2P/扫描连接滥用
	findings = append(findings, e.evalPortFanouts(batch.PortFanouts, bucketDate, now)...)

	// 收集已存在其他独立安全/基线异常的终端，用于对罕见定时外连做多特征交叉印证
	corroboratedIPs := make(map[string]struct{})
	for _, f := range domainFindings {
		if f.Category == CategoryC2Tunnel || f.Category == CategoryMalwareMining {
			corroboratedIPs[f.SubjectIP] = struct{}{}
		}
	}
	for _, f := range subFindings {
		corroboratedIPs[f.SubjectIP] = struct{}{}
	}
	for _, f := range baseFindings {
		corroboratedIPs[f.SubjectIP] = struct{}{}
	}
	for _, f := range portFindings {
		if f.Category == CategoryMalwareMining {
			corroboratedIPs[f.SubjectIP] = struct{}{}
		}
	}

	// 6. RITA 风格周期心跳信标评估（四层降噪：Tranco/MISP 热门排除 + 7 天全校流行度 + 单用途 IoT 排除 + MADM）
	findings = append(findings, e.evalBeacons(batch.Beacons, corroboratedIPs, bucketDate, now)...)

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Score != findings[j].Score {
			return findings[i].Score > findings[j].Score
		}
		if findings[i].LastSeen != findings[j].LastSeen {
			return findings[i].LastSeen > findings[j].LastSeen
		}
		return findings[i].FindingID < findings[j].FindingID
	})
	return findings
}

func (e *Evaluator) evalDomainIndicators(obs []DomainObservation, bucketDate string, now time.Time) []Finding {
	type groupKey struct {
		ip      string
		ruleKey string
	}
	type agg struct {
		indicator DomainIndicator
		campusID  string
		sensorID  string
		domains   map[string]int64
		totalHits int64
		firstSeen time.Time
		lastSeen  time.Time
	}
	grouped := map[groupKey]*agg{}
	for _, item := range obs {
		ip := strings.TrimSpace(item.SubjectIP)
		domain := strings.ToLower(strings.TrimSpace(item.Domain))
		if ip == "" || domain == "" || e.isIPWhitelisted(ip) {
			continue
		}
		// 若用户明确将该域名加白，则跳过
		if e.isExplicitlyWhitelistedDomain(domain) {
			continue
		}
		ind, matched := e.matchDomainIndicator(domain)
		if !matched {
			continue
		}
		k := groupKey{ip: ip, ruleKey: ind.RuleKey}
		entry, ok := grouped[k]
		if !ok {
			entry = &agg{
				indicator: ind,
				campusID:  item.CampusID,
				sensorID:  item.SensorID,
				domains:   map[string]int64{},
				firstSeen: item.FirstSeen,
				lastSeen:  item.LastSeen,
			}
			grouped[k] = entry
		}
		entry.domains[domain] += maxInt64(item.Hits, 1)
		entry.totalHits += maxInt64(item.Hits, 1)
		if !item.FirstSeen.IsZero() && (entry.firstSeen.IsZero() || item.FirstSeen.Before(entry.firstSeen)) {
			entry.firstSeen = item.FirstSeen
		}
		if item.LastSeen.After(entry.lastSeen) {
			entry.lastSeen = item.LastSeen
		}
	}

	out := make([]Finding, 0, len(grouped))
	for k, g := range grouped {
		// 单次或偶发 PCDN 边缘探测不构成持续占网挂机，需累计至少 10 次持续调度命中
		if k.ruleKey == "pcdn_bandwidth_abuse" && g.totalHits < 10 {
			continue
		}
		sampleList := topKeys(g.domains, 5)
		primary := ""
		if len(sampleList) > 0 {
			primary = EffectiveRootDomain(sampleList[0])
		}
		score := g.indicator.Score
		if g.totalHits >= 20 && score < 96 {
			score += 4
		}
		summary := fmt.Sprintf("设备 %s 最近访问了 %d 个风险网址（共 %d 次），属于「%s」。建议核实是否为机主本人操作，或设备后台存在风险软件。", k.ip, len(g.domains), g.totalHits, g.indicator.Label)
		switch g.indicator.RuleKey {
		case "malware_c2_domain":
			summary = fmt.Sprintf("设备 %s 最近访问了 %d 个开源活跃恶意软件/僵尸网络 C2 情报网址（共 %d 次），高度疑似电脑已感染木马或正在下载恶意载荷，建议立即联系机主断网查杀。", k.ip, len(g.domains), g.totalHits)
		case "pcdn_bandwidth_abuse":
			summary = fmt.Sprintf("设备 %s 最近持续连接 %d 个常见 PCDN 边缘挂机调度网址（共 %d 次），疑似私接网心云/甜糖/边缘计算盒子在校园网内挂机刷流量赚钱，易大量占用上行带宽。", k.ip, len(g.domains), g.totalHits)
		case "crypto_mining_domain":
			summary = fmt.Sprintf("设备 %s 最近访问了 %d 个已知矿池/挖矿网址（共 %d 次），高度疑似设备后台运行挖矿程序或感染挖矿木马，建议尽快排查电脑进程与浏览器插件。", k.ip, len(g.domains), g.totalHits)
		case "circumvention_vpn_domain":
			summary = fmt.Sprintf("设备 %s 最近访问了 %d 个翻墙/VPN 或代理服务网址（共 %d 次），疑似在校内使用第三方翻墙工具、机场订阅或匿名网页代理，建议结合实名账号核实。", k.ip, len(g.domains), g.totalHits)
		case "adult_porn_domain":
			summary = fmt.Sprintf("设备 %s 最近访问了 %d 个色情违规网站（共 %d 次），命中开源成人站词库，建议按校园网合规规范记录核实。", k.ip, len(g.domains), g.totalHits)
		case "restricted_overseas_media":
			summary = fmt.Sprintf("设备 %s 最近访问了 %d 个境外受限社媒或流媒体网址（共 %d 次）；若属于教学科研或正常外事需求，可在规则抽屉关闭该项或将相关域名加白。", k.ip, len(g.domains), g.totalHits)
		case "gambling_domain":
			summary = fmt.Sprintf("设备 %s 最近访问了 %d 个涉赌违规网站（共 %d 次），存在校园网合规与防诈骗风险，建议及时核实提醒。", k.ip, len(g.domains), g.totalHits)
		}
		out = append(out, Finding{
			FindingID:    stableFindingID(bucketDate, k.ip, k.ruleKey, primary),
			BucketDate:   bucketDate,
			SubjectIP:    k.ip,
			CampusID:     g.campusID,
			SensorID:     g.sensorID,
			Category:     g.indicator.Category,
			RuleKey:      g.indicator.RuleKey,
			RuleName:     g.indicator.RuleName,
			Severity:     g.indicator.Severity,
			Score:        clampScore(score),
			Status:       StatusOpen,
			Title:        fmt.Sprintf("访问了%s：%s", g.indicator.Label, strings.Join(sampleList[:minInt(len(sampleList), 2)], "、")),
			Summary:      summary,
			PrimaryValue: primary,
			Evidence:     sampleList,
			Metrics: map[string]any{
				"total_hits":     g.totalHits,
				"unique_domains": len(g.domains),
				"indicator":      g.indicator.Label,
				"source":         g.indicator.Source,
			},
			FirstSeen: formatTimeOrNow(g.firstSeen, now),
			LastSeen:  formatTimeOrNow(g.lastSeen, now),
			UpdatedAt: now.UTC().Format(time.RFC3339),
		})
	}
	return out
}

func (e *Evaluator) evalSubdomainBursts(obs []SubdomainBurstObservation, bucketDate string, now time.Time) []Finding {
	var out []Finding
	for _, item := range obs {
		ip := strings.TrimSpace(item.SubjectIP)
		if ip == "" || e.isIPWhitelisted(ip) || len(item.SampleDomains) == 0 {
			continue
		}
		root := EffectiveRootDomain(item.SampleDomains[0])
		if root == "" || e.isNoiseWhitelistedDomain(root) {
			continue
		}
		// 统计降噪：7 天全校 >= 10 台终端共同访问的根域属于公共/商用 CDN 或遥测服务，而非定向 DNS 隧道
		if item.CampusPrevalenceIPs7d >= 10 {
			continue
		}
		// 单用途物联网设备排除
		if item.HostUniqueRoots24h > 0 && item.HostUniqueRoots24h <= 5 {
			continue
		}
		if item.UniqueSubdomains < int64(e.cfg.DNSTunnelMinSubdomains) || item.MaxLabelLen < e.cfg.DNSTunnelMinLabelLen {
			continue
		}
		// 计算样本子域第一段标签的平均香农熵
		var entropySum float64
		var entropyCnt int
		for _, d := range item.SampleDomains {
			firstLabel := strings.Split(strings.ToLower(strings.TrimSpace(d)), ".")[0]
			if len(firstLabel) >= 12 {
				entropySum += ShannonEntropy(firstLabel)
				entropyCnt++
			}
		}
		avgEntropy := 0.0
		if entropyCnt > 0 {
			avgEntropy = math.Round((entropySum/float64(entropyCnt))*100) / 100
		}
		if avgEntropy < e.cfg.DNSTunnelMinEntropy {
			continue
		}
		score := 76
		sev := SeverityHigh
		if item.UniqueSubdomains >= 100 || avgEntropy >= 4.1 {
			score = 90
			sev = SeverityCritical
		}
		out = append(out, Finding{
			FindingID:    stableFindingID(bucketDate, ip, "dns_tunnel_dga", root),
			BucketDate:   bucketDate,
			SubjectIP:    ip,
			CampusID:     item.CampusID,
			SensorID:     item.SensorID,
			Category:     CategoryC2Tunnel,
			RuleKey:      "dns_tunnel_dga",
			RuleName:     "频繁访问大量乱码子域名（疑似隐蔽传数据）",
			Severity:     sev,
			Score:        score,
			Status:       StatusOpen,
			Title:        fmt.Sprintf("向 %s 连续请求了 %d 个类似乱码的长网址", root, item.UniqueSubdomains),
			Summary:      fmt.Sprintf("设备 %s 短时间内向同一网站 %s 发起了 %d 次请求，带有 %d 个互不相同的乱码式长前缀（最长 %d 个字符），这种特征常被木马用来悄悄向外传数据。", ip, root, item.TotalReqs, item.UniqueSubdomains, item.MaxLabelLen),
			PrimaryValue: root,
			Evidence:     item.SampleDomains[:minInt(len(item.SampleDomains), 5)],
			Metrics: map[string]any{
				"root_domain":       root,
				"unique_subdomains": item.UniqueSubdomains,
				"total_requests":    item.TotalReqs,
				"max_label_len":     item.MaxLabelLen,
				"avg_entropy":       avgEntropy,
			},
			FirstSeen: formatTimeOrNow(item.FirstSeen, now),
			LastSeen:  formatTimeOrNow(item.LastSeen, now),
			UpdatedAt: now.UTC().Format(time.RFC3339),
		})
	}
	return out
}

const (
	// 过去 7 天全校访问某目标达到该终端数，即统计上判定为公共/商用软件服务，不再触发定时心跳误报
	beaconCampusPrevalenceLimit = 5
	// 单台设备 24h 访问总主域名数 <= 该阈值，视为门禁/摄像头/考勤机等单用途物联网终端
	beaconMinHostUniqueRoots = 6
	// RITA 原生 MADM 离散度上限（秒）
	beaconMaxMADMSeconds = 30.0
	// 无交叉印证的孤立周期外连附加收紧门槛，剔除长断档轮询与 15~30 分钟软件更新检查
	beaconMinContinuityRatio = 0.75
	beaconSoloMaxIntervalS   = 600.0
	beaconSoloMinCount       = 48
	beaconSoloMinSpanHours   = 6.0
	beaconSoloMaxMADMSeconds = 10.0
)

func (e *Evaluator) evalBeacons(
	obs []BeaconObservation,
	corroboratedIPs map[string]struct{},
	bucketDate string,
	now time.Time,
) []Finding {
	var out []Finding
	for _, item := range obs {
		ip := strings.TrimSpace(item.SubjectIP)
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(item.Domain)), ".")
		if ip == "" || domain == "" || e.isIPWhitelisted(ip) {
			continue
		}
		// 第一层：跳过私网/环回/链路本地裸 IP（校内业务轮询不属于外网被控）
		isBareIP := false
		if addr, err := netip.ParseAddr(strings.Trim(domain, "[]")); err == nil {
			isBareIP = true
			if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
				continue
			}
		}
		// 第二层：Tranco Top 50K + MISP Warninglists + 校园白名单过滤（彻底屏蔽联想/金山/EA/乐播等商业软件遥测）
		if e.isNoiseWhitelistedDomain(domain) {
			continue
		}
		// 若该域名已由更精准的显式规则（如 PCDN/木马情报/矿池/内网穿透/合规）命中，不重复生成模糊的心跳告警
		if _, explicit := e.matchDomainIndicator(domain); explicit {
			continue
		}
		// 第三层：全校 7 天流行度（Prevalence）过滤——全校 >= 5 台设备访问过的目标属于公共服务而非定点木马
		if item.CampusPrevalenceIPs7d >= beaconCampusPrevalenceLimit {
			continue
		}
		// 第四层：单用途物联网/门禁设备自动识别——全天只连 <= 5 个主域名的设备绝不当作电脑中毒
		if item.HostUniqueRoots24h > 0 && item.HostUniqueRoots24h < beaconMinHostUniqueRoots {
			continue
		}
		// 第五层：RITA 原生 MADM（中位数绝对偏差）、CV 与持续跨度校验
		if item.Count < int64(e.cfg.BeaconMinCount) || item.SpanHours < e.cfg.BeaconMinSpanHours {
			continue
		}
		intervalDisplay := item.AvgIntervalS
		dispersionRatio := item.CV
		if item.MedianIntervalS > 0 {
			intervalDisplay = item.MedianIntervalS
			dispersionRatio = item.MADMIntervalS / item.MedianIntervalS
			if item.MADMIntervalS > beaconMaxMADMSeconds || dispersionRatio > e.cfg.BeaconMaxCV {
				continue
			}
			// 修复离散度集中但尾部存在大偏移导致 MADM=0 绕过 CV 检查的场景
			if item.CV > 0 && item.CV > e.cfg.BeaconMaxCV {
				continue
			}
		} else if item.CV > e.cfg.BeaconMaxCV {
			continue
		}

		// 孤立周期外连严格降噪：缺少其他独立异常交叉印证时，屏蔽间歇断档轮询与 >=15min 软件定期检查更新
		_, corroborated := corroboratedIPs[ip]
		if !corroborated {
			if item.ContinuityRatio > 0 && item.ContinuityRatio < beaconMinContinuityRatio {
				continue
			}
			if intervalDisplay > beaconSoloMaxIntervalS {
				continue
			}
			if item.Count < beaconSoloMinCount || item.SpanHours < beaconSoloMinSpanHours {
				continue
			}
			if item.MedianIntervalS > 0 && item.MADMIntervalS > beaconSoloMaxMADMSeconds {
				continue
			}
		}

		// 严格分级：纯时间规律统计默认仅标「建议留意（中风险）」，只有与独立异常交叉印证时才升为「重点关注（高危）」
		regularity := math.Max(0, 1.0-(dispersionRatio/math.Max(e.cfg.BeaconMaxCV, 0.01)))
		score := int(math.Round(66 + regularity*8)) // 66 ~ 74
		sev := SeverityMedium
		ruleName := "罕见外网目标定时规律外连（待核实）"
		if corroborated {
			score = 84
			sev = SeverityHigh
			ruleName = "罕见外网目标规律外连（多特征交叉异常）"
		}

		root := EffectiveRootDomain(domain)
		prevalenceNote := "极罕见目标"
		if item.CampusPrevalenceIPs7d > 0 {
			prevalenceNote = fmt.Sprintf("全校 7 天仅 %d 台访问", item.CampusPrevalenceIPs7d)
		}
		targetKind := "罕见外网域名"
		if isBareIP {
			targetKind = "罕见公网 IP"
		}
		title := fmt.Sprintf("每隔约 %.0f 秒固定连接%s %s（%s）", intervalDisplay, targetKind, domain, prevalenceNote)
		summary := fmt.Sprintf("设备 %s 在 %.1f 小时内几乎每隔 %.0f 秒自动连接一次 %s（共 %d 次，离散度 MADM %.1f 秒）。该目标不在全球热门服务榜内，且%s；可能是冷门后台自动程序，也可能是木马心跳，建议结合机主用途核实，如为正常软件可一键加白。", ip, item.SpanHours, intervalDisplay, domain, item.Count, item.MADMIntervalS, prevalenceNote)
		if corroborated {
			summary = fmt.Sprintf("设备 %s 除在 %.1f 小时内按固定间隔（约 %.0f 秒）持续连接罕见目标 %s（%s）外，同时触发了其他独立异常信号，存在较高的后台失陷或恶意自动程序风险，建议优先排查。", ip, item.SpanHours, intervalDisplay, domain, prevalenceNote)
		}
		evidence := []string{domain}
		if item.CampusPrevalenceIPs7d > 0 {
			evidence = append(evidence, fmt.Sprintf("7 天全校仅 %d 台访问", item.CampusPrevalenceIPs7d))
		}
		out = append(out, Finding{
			FindingID:    stableFindingID(bucketDate, ip, "rita_beaconing", domain),
			BucketDate:   bucketDate,
			SubjectIP:    ip,
			CampusID:     item.CampusID,
			SensorID:     item.SensorID,
			Category:     CategoryC2Tunnel,
			RuleKey:      "rita_beaconing",
			RuleName:     ruleName,
			Severity:     sev,
			Score:        clampScore(score),
			Status:       StatusOpen,
			Title:        title,
			Summary:      summary,
			PrimaryValue: root,
			Evidence:     evidence,
			Metrics: map[string]any{
				"domain":                   domain,
				"beacon_count":             item.Count,
				"span_hours":               math.Round(item.SpanHours*100) / 100,
				"continuity_ratio":         math.Round(item.ContinuityRatio*1000) / 1000,
				"avg_interval_s":           math.Round(intervalDisplay*10) / 10,
				"median_interval_s":        math.Round(item.MedianIntervalS*10) / 10,
				"madm_interval_s":          math.Round(item.MADMIntervalS*100) / 100,
				"cv":                       math.Round(item.CV*10000) / 10000,
				"campus_prevalence_ips_7d": item.CampusPrevalenceIPs7d,
				"host_unique_roots_24h":    item.HostUniqueRoots24h,
				"corroborated":             corroborated,
			},
			FirstSeen: formatTimeOrNow(item.FirstSeen, now),
			LastSeen:  formatTimeOrNow(item.LastSeen, now),
			UpdatedAt: now.UTC().Format(time.RFC3339),
		})
	}
	return out
}

func (e *Evaluator) evalBaselines(obs []BaselineObservation, bucketDate string, now time.Time) []Finding {
	var out []Finding
	for _, item := range obs {
		ip := strings.TrimSpace(item.SubjectIP)
		if ip == "" || e.isIPWhitelisted(ip) {
			continue
		}
		if item.ActiveHours < e.cfg.BaselineMinActiveHours || item.Last24PeakHits < int64(e.cfg.BaselineMinPeakHits) {
			continue
		}
		med := math.Max(item.MedianHits, 1)
		burstRatio := float64(item.Last24PeakHits) / med
		lateRatio := 0.0
		if item.Last24TotalHits > 0 {
			lateRatio = float64(item.LateNightHits) / float64(item.Last24TotalHits)
		}
		hitBurst := burstRatio >= e.cfg.BaselineBurstRatio && float64(item.Last24PeakHits) > item.P90Hits*1.2
		hitLateNight := item.LateNightHits >= int64(e.cfg.LateNightMinHits) && lateRatio >= e.cfg.LateNightMinRatio
		if !hitBurst && !hitLateNight {
			continue
		}

		score := 68
		sev := SeverityMedium
		title := fmt.Sprintf("上网访问量比平时突然暴涨 %.1f 倍", burstRatio)
		if hitBurst && hitLateNight {
			score = 88
			sev = SeverityHigh
			title = fmt.Sprintf("半夜 1~5 点异常活跃，且访问量比平时暴涨 %.1f 倍", burstRatio)
		} else if burstRatio >= 40 || (hitLateNight && item.LateNightHits >= 2500) {
			score = 82
			sev = SeverityHigh
		} else if hitLateNight {
			title = fmt.Sprintf("半夜 1~5 点突然集中活跃（占全天 %.0f%%）", lateRatio*100)
		}

		out = append(out, Finding{
			FindingID:    stableFindingID(bucketDate, ip, "baseline_deviation", ip),
			BucketDate:   bucketDate,
			SubjectIP:    ip,
			CampusID:     item.CampusID,
			SensorID:     item.SensorID,
			Category:     CategoryBaselineAbuse,
			RuleKey:      "baseline_deviation",
			RuleName:     "上网习惯突变或深夜异常活跃",
			Severity:     sev,
			Score:        clampScore(score),
			Status:       StatusOpen,
			Title:        title,
			Summary:      fmt.Sprintf("设备 %s 过去一周平时每小时大约访问 %.0f 次，但最近 24 小时最高一小时冲到了 %d 次（暴涨 %.1f 倍）；其中凌晨 1 点到 5 点就有 %d 次（占全天 %.0f%%），与平时作息明显不符。", ip, item.MedianHits, item.Last24PeakHits, burstRatio, item.LateNightHits, lateRatio*100),
			PrimaryValue: ip,
			Evidence: []string{
				fmt.Sprintf("最高单小时 %d 次，平时约 %.0f 次（暴涨 %.1f 倍）", item.Last24PeakHits, item.MedianHits, burstRatio),
				fmt.Sprintf("凌晨 1~5 点活跃 %d 次（占全天 %.0f%%）", item.LateNightHits, lateRatio*100),
			},
			Metrics: map[string]any{
				"active_hours_7d":  item.ActiveHours,
				"median_hits_7d":   item.MedianHits,
				"p90_hits_7d":      item.P90Hits,
				"last24_peak_hits": item.Last24PeakHits,
				"burst_ratio":      math.Round(burstRatio*100) / 100,
				"late_night_hits":  item.LateNightHits,
				"late_night_ratio": math.Round(lateRatio*1000) / 1000,
			},
			FirstSeen: formatTimeOrNow(item.FirstSeen, now),
			LastSeen:  formatTimeOrNow(item.LastSeen, now),
			UpdatedAt: now.UTC().Format(time.RFC3339),
		})
	}
	return out
}

const highFanoutNoisePortLimit = 500

func (e *Evaluator) evalRiskPorts(
	obs []PortObservation,
	miningDomainIPs map[string]struct{},
	hostPortFanout map[string]int64,
	bucketDate string,
	now time.Time,
) []Finding {
	var out []Finding
	for _, item := range obs {
		ip := strings.TrimSpace(item.SubjectIP)
		if ip == "" || e.isIPWhitelisted(ip) {
			continue
		}
		ind, ok := e.portIndicators[item.DstPort]
		if !ok {
			continue
		}
		isSynAck := strings.Contains(strings.ToLower(item.Proto), "synack")
		fanout := maxInt64(item.HostUniquePorts24h, hostPortFanout[ip])

		// 排除 BT/迅雷/P2P 或全端口扫描产生的高扇出随机撞端口噪声
		if fanout >= highFanoutNoisePortLimit {
			continue
		}

		if ind.RuleKey == "mining_port_activity" {
			// 纯端口挖矿必须满足：双向建连 + 持续 >= MiningPortMinBuckets（默认 6 个 10 分钟时段）
			if !isSynAck || item.Buckets10m < int64(e.cfg.MiningPortMinBuckets) {
				continue
			}
			// 若已通过流搜索反查目标公网 IP，必须收敛在 1 ~ MiningPortMaxDstIPs 个固定公网地址内
			if item.DstIPChecked {
				if item.UniqueDstIPs < 1 || item.UniqueDstIPs > int64(e.cfg.MiningPortMaxDstIPs) {
					continue
				}
			} else if item.UniqueDstIPs > int64(e.cfg.MiningPortMaxDstIPs) {
				continue
			}

			_, hasMiningDomain := miningDomainIPs[ip]
			sev := SeverityMedium
			score := ind.Score
			ruleName := "持续连接疑似矿池端口（待核实）"
			title := fmt.Sprintf("持续 %d 个时段连接疑似矿池端口 %d（未见矿池域名）", item.Buckets10m, item.DstPort)
			if item.Buckets10m >= 18 {
				score += 4
			}
			dstDesc := "固定公网目标"
			if len(item.SampleDstIPs) > 0 {
				dstDesc = strings.Join(item.SampleDstIPs[:minInt(len(item.SampleDstIPs), 3)], "、")
			}
			summary := fmt.Sprintf("设备 %s 在 %d 个 10 分钟时段内持续成功连上 %d 端口，目标收敛指向 %s（共 %d 个公网地址），未命中已知矿池域名。可能是挖矿程序直连矿池 IP，也可能是游戏/代理等软件复用端口，建议核实目标 IP 用途。", ip, item.Buckets10m, item.DstPort, dstDesc, maxInt64(item.UniqueDstIPs, int64(len(item.SampleDstIPs))))
			if hasMiningDomain {
				sev = SeverityHigh
				score = 88
				ruleName = "疑似电脑在偷偷挖矿"
				title = fmt.Sprintf("持续连接矿池端口 %d（已交叉命中矿池域名）", item.DstPort)
				summary = fmt.Sprintf("设备 %s 既命中了已知矿池域名，又在 %d 个 10 分钟时段内持续成功连上 %d 端口（目标指向 %s），高度疑似后台运行挖矿程序。", ip, item.Buckets10m, item.DstPort, dstDesc)
			}

			evidence := []string{fmt.Sprintf("双向建连 · 端口 %d（持续 %d 个时段）", item.DstPort, item.Buckets10m)}
			if len(item.SampleDstIPs) > 0 {
				evidence = append(evidence, "目标公网 IP: "+strings.Join(item.SampleDstIPs[:minInt(len(item.SampleDstIPs), 3)], "、"))
			}
			out = append(out, Finding{
				FindingID:    stableFindingID(bucketDate, ip, ind.RuleKey, strconv.Itoa(item.DstPort)),
				BucketDate:   bucketDate,
				SubjectIP:    ip,
				CampusID:     item.CampusID,
				SensorID:     item.SensorID,
				Category:     ind.Category,
				RuleKey:      ind.RuleKey,
				RuleName:     ruleName,
				Severity:     sev,
				Score:        clampScore(score),
				Status:       StatusOpen,
				Title:        title,
				Summary:      summary,
				PrimaryValue: ip,
				Evidence:     evidence,
				Metrics: map[string]any{
					"dst_port":          item.DstPort,
					"proto":             item.Proto,
					"buckets_10m":       item.Buckets10m,
					"unique_dst_ips":    item.UniqueDstIPs,
					"sample_dst_ips":    item.SampleDstIPs,
					"has_mining_domain": hasMiningDomain,
					"port_label":        ind.Label,
				},
				FirstSeen: formatTimeOrNow(item.FirstSeen, now),
				LastSeen:  formatTimeOrNow(item.LastSeen, now),
				UpdatedAt: now.UTC().Format(time.RFC3339),
			})
			continue
		}

		// 其余高危端口（4444/9050/2375/445 及自定义端口）须持续至少 3 个 10 分钟时段，避免单包偶发噪声
		if item.Buckets10m < 3 {
			continue
		}
		score := ind.Score
		if item.Buckets10m >= 6 {
			score += 6
		}
		connWord := "持续尝试连接"
		if isSynAck {
			connWord = "持续成功连上"
		}
		evidence := []string{fmt.Sprintf("%s · 端口 %d（持续 %d 个时段）", connWord, item.DstPort, item.Buckets10m)}
		if len(item.SampleDstIPs) > 0 {
			evidence = append(evidence, "目标 IP: "+strings.Join(item.SampleDstIPs[:minInt(len(item.SampleDstIPs), 3)], "、"))
		}
		out = append(out, Finding{
			FindingID:    stableFindingID(bucketDate, ip, ind.RuleKey, strconv.Itoa(item.DstPort)),
			BucketDate:   bucketDate,
			SubjectIP:    ip,
			CampusID:     item.CampusID,
			SensorID:     item.SensorID,
			Category:     ind.Category,
			RuleKey:      ind.RuleKey,
			RuleName:     ind.RuleName,
			Severity:     ind.Severity,
			Score:        clampScore(score),
			Status:       StatusOpen,
			Title:        fmt.Sprintf("%s%s", connWord, ind.Label),
			Summary:      fmt.Sprintf("设备 %s 最近 24 小时多次%s「%s」（持续出现在 %d 个 10 分钟时段内），普通上网一般不会持续连这个端口。", ip, connWord, ind.Label, item.Buckets10m),
			PrimaryValue: ip,
			Evidence:     evidence,
			Metrics: map[string]any{
				"dst_port":       item.DstPort,
				"proto":          item.Proto,
				"buckets_10m":    item.Buckets10m,
				"unique_dst_ips": item.UniqueDstIPs,
				"sample_dst_ips": item.SampleDstIPs,
				"port_label":     ind.Label,
			},
			FirstSeen: formatTimeOrNow(item.FirstSeen, now),
			LastSeen:  formatTimeOrNow(item.LastSeen, now),
			UpdatedAt: now.UTC().Format(time.RFC3339),
		})
	}
	return out
}

func (e *Evaluator) evalPortFanouts(obs []PortObservation, bucketDate string, now time.Time) []Finding {
	var out []Finding
	for _, item := range obs {
		ip := strings.TrimSpace(item.SubjectIP)
		if ip == "" || e.isIPWhitelisted(ip) {
			continue
		}
		if item.UniquePorts24h < int64(e.cfg.PortFanoutThreshold) {
			continue
		}
		score := 74
		sev := SeverityMedium
		if item.UniquePorts24h >= 4000 {
			score = 90
			sev = SeverityHigh
		} else if item.UniquePorts24h >= 2000 {
			score = 82
			sev = SeverityHigh
		}
		sampleStrs := make([]string, 0, len(item.SamplePorts))
		for _, p := range item.SamplePorts {
			sampleStrs = append(sampleStrs, strconv.Itoa(p))
			if len(sampleStrs) >= 8 {
				break
			}
		}
		out = append(out, Finding{
			FindingID:    stableFindingID(bucketDate, ip, "extreme_port_fanout", ip),
			BucketDate:   bucketDate,
			SubjectIP:    ip,
			CampusID:     item.CampusID,
			SensorID:     item.SensorID,
			Category:     CategoryBaselineAbuse,
			RuleKey:      "extreme_port_fanout",
			RuleName:     "短时间乱连成千上万个端口（疑似下载软件或扫描）",
			Severity:     sev,
			Score:        clampScore(score),
			Status:       StatusOpen,
			Title:        fmt.Sprintf("24 小时对外连接了 %d 个不同端口", item.UniquePorts24h),
			Summary:      fmt.Sprintf("设备 %s 最近 24 小时对外连了 %d 个不同端口，正常刷网页或看视频不会这样，常见原因是开着 BT/迅雷疯狂下载占网速，或者电脑中了全网扫描病毒。", ip, item.UniquePorts24h),
			PrimaryValue: ip,
			Evidence:     []string{"部分连接端口: " + strings.Join(sampleStrs, "、")},
			Metrics: map[string]any{
				"unique_ports_24h":   item.UniquePorts24h,
				"total_port_buckets": item.Buckets10m,
				"sample_ports":       item.SamplePorts,
			},
			FirstSeen: formatTimeOrNow(item.FirstSeen, now),
			LastSeen:  formatTimeOrNow(item.LastSeen, now),
			UpdatedAt: now.UTC().Format(time.RFC3339),
		})
	}
	return out
}

var passiveSocialWidgetHosts = map[string]struct{}{
	"connect.facebook.net":         {},
	"analytics.twitter.com":        {},
	"platform.twitter.com":         {},
	"syndication.twitter.com":      {},
	"static.ads-twitter.com":       {},
	"analytics.tiktok.com":         {},
	"tr.snapchat.com":              {},
	"tr6.snapchat.com":             {},
	"sc-static.net":                {},
	"natdetection.onethingpcs.com": {},
}

func (e *Evaluator) matchDomainIndicator(domain string) (DomainIndicator, bool) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return DomainIndicator{}, false
	}
	if _, isWidget := passiveSocialWidgetHosts[d]; isWidget {
		return DomainIndicator{}, false
	}
	// 按完整域名及逐级父后缀 O(labels) 哈希精确查找，适配万级离线词库
	cur := d
	for {
		if ind, ok := e.suffixIndicators[cur]; ok {
			return ind, true
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx+1 >= len(cur) {
			break
		}
		cur = cur[idx+1:]
	}
	for _, ind := range e.containsIndicators {
		if strings.Contains(d, ind.Pattern) {
			return ind, true
		}
	}
	return DomainIndicator{}, false
}

func (e *Evaluator) isNoiseWhitelistedDomain(domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return false
	}
	if IsPopularSafeDomain(domain) {
		return true
	}
	for _, suffix := range e.whitelistDomains {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

// isExplicitlyWhitelistedDomain 仅检查用户手工加白/误报排除的域名（位于 BuiltinCampusNoiseWhitelist 之后）。
func (e *Evaluator) isExplicitlyWhitelistedDomain(domain string) bool {
	if len(e.whitelistDomains) <= len(BuiltinCampusNoiseWhitelist) {
		return false
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	for _, suffix := range e.whitelistDomains[len(BuiltinCampusNoiseWhitelist):] {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

func (e *Evaluator) isIPWhitelisted(ip string) bool {
	ip = strings.ToLower(strings.TrimSpace(ip))
	if _, ok := e.whitelistIPs[ip]; ok {
		return true
	}
	if len(e.whitelistCIDRs) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range e.whitelistCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func stableFindingID(bucketDate, ip, ruleKey, target string) string {
	h := sha1.Sum([]byte(bucketDate + "|" + ip + "|" + ruleKey + "|" + target))
	return "ba-" + hex.EncodeToString(h[:8])
}

func severityToDefaultScore(sev Severity) int {
	switch sev {
	case SeverityCritical:
		return 92
	case SeverityHigh:
		return 82
	case SeverityMedium:
		return 72
	default:
		return 60
	}
}

func clampScore(score int) int {
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func formatTimeOrNow(t, fallback time.Time) string {
	if t.IsZero() {
		return fallback.UTC().Format(time.RFC3339)
	}
	return t.UTC().Format(time.RFC3339)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func topKeys(counts map[string]int64, limit int) []string {
	type kv struct {
		k string
		v int64
	}
	items := make([]kv, 0, len(counts))
	for k, v := range counts {
		items = append(items, kv{k: k, v: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].v != items[j].v {
			return items[i].v > items[j].v
		}
		return items[i].k < items[j].k
	})
	if len(items) > limit {
		items = items[:limit]
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.k)
	}
	return out
}
