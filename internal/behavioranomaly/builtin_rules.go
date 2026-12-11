package behavioranomaly

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strings"
)

// BuiltinPackVersion 表示当前离线内置开源情报与校园噪声校准规则包版本。
const BuiltinPackVersion = "builtin-oss-2026.12.11-v4"

//go:embed data/mining_domains.txt
var embeddedMiningDomains string

//go:embed data/vpn_proxy_domains.txt
var embeddedVPNProxyDomains string

//go:embed data/porn_domains.txt
var embeddedPornDomains string

//go:embed data/overseas_media_domains.txt
var embeddedOverseasMediaDomains string

//go:embed data/malware_c2_domains.txt
var embeddedMalwareC2Domains string

//go:embed data/pcdn_domains.txt
var embeddedPCDNDomains string

//go:embed data/popular_safe_domains.txt.gz
var embeddedPopularSafeDomainsGZ []byte

// BuiltinPopularSafeDomains 为 Tranco Top 50K + MISP Warninglists 全球热门合法主域名库。
// 仅用于过滤 RITA 心跳与高熵子域等纯统计型误报，不影响显式恶意/合规/矿池/PCDN 情报命中。
var BuiltinPopularSafeDomains map[string]struct{}

// IsPopularSafeDomain 判断域名或其父级主域是否属于全球热门合法域名榜（O(labels) 哈希查找）。
func IsPopularSafeDomain(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" || len(BuiltinPopularSafeDomains) == 0 {
		return false
	}
	cur := d
	for {
		if _, ok := BuiltinPopularSafeDomains[cur]; ok {
			return true
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx+1 >= len(cur) {
			break
		}
		cur = cur[idx+1:]
	}
	return false
}

// DomainIndicator 表示内置或自定义的域名威胁/合规特征。
type DomainIndicator struct {
	Pattern  string // 域名后缀匹配（精确或 .pattern 结尾）或关键字包含
	MatchBy  string // suffix | contains
	Category Category
	RuleKey  string
	RuleName string
	Severity Severity
	Score    int
	Label    string
	Source   string
}

// PortIndicator 表示内置高危或矿池目的端口规则。
type PortIndicator struct {
	Port     int
	Category Category
	RuleKey  string
	RuleName string
	Severity Severity
	Score    int
	Label    string
}

// BuiltinDomainIndicators 为离线精选的开源矿池、翻墙/VPN、涉黄/涉赌、内网穿透与攻击回连域名基线。
// 启动时由 init 自动合并 data/*.txt 嵌入式开源词库，支持纯内网离线部署。
var BuiltinDomainIndicators []DomainIndicator

// builtinBaseDomainIndicators 为人工精选的高优先级特征（含关键矿池、穿透、OOB、涉赌与关键字规则）。
var builtinBaseDomainIndicators = []DomainIndicator{
	// 1. 高危门罗币/主流矿池与挖矿协议特征
	{Pattern: "supportxmr.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "门罗币挖矿矿池", Source: "oss-mining"},
	{Pattern: "minexmr.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "门罗币挖矿矿池", Source: "oss-mining"},
	{Pattern: "herominers.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 90, Label: "HeroMiners 挖矿矿池", Source: "oss-mining"},
	{Pattern: "c3pool.org", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "C3Pool 门罗币矿池", Source: "oss-mining"},
	{Pattern: "hashvault.pro", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "HashVault 挖矿矿池", Source: "oss-mining"},
	{Pattern: "moneroocean.stream", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "MoneroOcean 挖矿矿池", Source: "oss-mining"},
	{Pattern: "stratum", MatchBy: "contains", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 86, Label: "挖矿协议特征地址", Source: "oss-mining"},

	// 2. 临时内网穿透 / 动态域名 / 常见攻击探测与外传站点
	{Pattern: "trycloudflare.com", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityHigh, Score: 82, Label: "Cloudflare 临时穿透工具", Source: "builtin-tunnel"},
	{Pattern: "ngrok.io", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityHigh, Score: 82, Label: "Ngrok 内网穿透工具", Source: "builtin-tunnel"},
	{Pattern: "ngrok-free.app", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityHigh, Score: 82, Label: "Ngrok 免费内网穿透", Source: "builtin-tunnel"},
	{Pattern: "serveo.net", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityHigh, Score: 80, Label: "Serveo 远程穿透", Source: "builtin-tunnel"},
	{Pattern: "localhost.run", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityMedium, Score: 72, Label: "localhost.run 穿透", Source: "builtin-tunnel"},
	{Pattern: "cpolar.cn", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityMedium, Score: 70, Label: "Cpolar 内网穿透", Source: "builtin-tunnel"},
	{Pattern: "cpolar.top", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityMedium, Score: 70, Label: "Cpolar 内网穿透", Source: "builtin-tunnel"},
	{Pattern: "natappfree.cc", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityMedium, Score: 72, Label: "Natapp 免费穿透", Source: "builtin-tunnel"},
	{Pattern: "sakurafrp.com", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityMedium, Score: 70, Label: "SakuraFRP 内网穿透", Source: "builtin-tunnel"},
	{Pattern: "duckdns.org", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityMedium, Score: 70, Label: "免费动态域名（DuckDNS）", Source: "builtin-tunnel"},
	{Pattern: "3322.org", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityMedium, Score: 68, Label: "免费动态域名（3322）", Source: "builtin-tunnel"},
	{Pattern: "ddns.net", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "私搭穿透通道暴露校内设备", Severity: SeverityMedium, Score: 68, Label: "免费动态域名（No-IP）", Source: "builtin-tunnel"},
	{Pattern: "oast.pro", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityCritical, Score: 92, Label: "黑客常用漏洞验证回连站点", Source: "builtin-oob"},
	{Pattern: "oast.live", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityCritical, Score: 92, Label: "黑客常用漏洞验证回连站点", Source: "builtin-oob"},
	{Pattern: "oast.me", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityCritical, Score: 92, Label: "黑客常用漏洞验证回连站点", Source: "builtin-oob"},
	{Pattern: "interact.sh", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityCritical, Score: 92, Label: "黑客常用漏洞验证回连站点", Source: "builtin-oob"},
	{Pattern: "dnslog.cn", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityHigh, Score: 86, Label: "漏洞探测回连站点（DNSLog）", Source: "builtin-oob"},
	{Pattern: "ceye.io", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityHigh, Score: 86, Label: "漏洞探测回连站点（CEYE）", Source: "builtin-oob"},
	{Pattern: "burpcollaborator.net", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityHigh, Score: 86, Label: "安全攻击探测回连站点", Source: "builtin-oob"},
	{Pattern: "webhook.site", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityMedium, Score: 72, Label: "外部数据接收测试站点", Source: "builtin-oob"},
	{Pattern: "pastebin.com", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityMedium, Score: 66, Label: "匿名文本/脚本托管网站（Pastebin）", Source: "builtin-oob"},
	{Pattern: "transfer.sh", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "连接攻击测试或匿名外传网站", Severity: SeverityMedium, Score: 72, Label: "匿名文件中转外传站点", Source: "builtin-oob"},

	// 3. 涉赌违规网站与高频中文涉黄特征关键字
	{Pattern: "bet365.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 84, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "188bet.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 84, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "1xbet.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 84, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "10bet.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 84, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "stake.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "bc.game", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "williamhill.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "bwin.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "pinnacle.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "dafabet.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "888casino.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "pokerstars.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "gambling_domain", RuleName: "访问涉赌违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-gambling"},
	{Pattern: "missav", MatchBy: "contains", Category: CategoryCompliance, RuleKey: "adult_porn_domain", RuleName: "访问色情违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "oss-porn"},
	{Pattern: "91porn", MatchBy: "contains", Category: CategoryCompliance, RuleKey: "adult_porn_domain", RuleName: "访问色情违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "oss-porn"},
}

func init() {
	seen := make(map[string]struct{}, 10240)
	out := make([]DomainIndicator, 0, 10240)
	addOne := func(ind DomainIndicator) {
		p := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ind.Pattern), "."))
		if p == "" {
			return
		}
		key := ind.MatchBy + ":" + p
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		ind.Pattern = p
		out = append(out, ind)
	}

	for _, ind := range builtinBaseDomainIndicators {
		addOne(ind)
	}

	appendPack := func(raw string, tpl DomainIndicator) {
		for _, line := range strings.Split(raw, "\n") {
			p := strings.ToLower(strings.TrimSpace(line))
			if p == "" || strings.HasPrefix(p, "#") {
				continue
			}
			ind := tpl
			ind.Pattern = p
			ind.MatchBy = "suffix"
			addOne(ind)
		}
	}

	// 开源活跃恶意软件与僵尸网络 C2 域名（Abuse.ch URLhaus online + DigitalSide + Botvrij）
	appendPack(embeddedMalwareC2Domains, DomainIndicator{
		Category: CategoryC2Tunnel,
		RuleKey:  "malware_c2_domain",
		RuleName: "命中开源恶意软件或僵尸网络地址",
		Severity: SeverityCritical,
		Score:    92,
		Label:    "开源活跃木马/C2地址",
		Source:   "oss-malware-c2",
	})
	// 校园网 PCDN 挂机占网边缘节点域名（网心云、甜糖、爱奇艺/点心云等）
	appendPack(embeddedPCDNDomains, DomainIndicator{
		Category: CategoryBaselineAbuse,
		RuleKey:  "pcdn_bandwidth_abuse",
		RuleName: "疑似私搭 PCDN 挂机占网赚钱节点",
		Severity: SeverityMedium,
		Score:    76,
		Label:    "PCDN 边缘挂机节点",
		Source:   "builtin-pcdn",
	})
	// 开源矿池与挖矿脚本域名
	appendPack(embeddedMiningDomains, DomainIndicator{
		Category: CategoryMalwareMining,
		RuleKey:  "crypto_mining_domain",
		RuleName: "疑似电脑在偷偷挖矿",
		Severity: SeverityHigh,
		Score:    86,
		Label:    "开源矿池/挖矿地址",
		Source:   "oss-mining",
	})
	// 开源翻墙工具、VPN、机场与在线代理域名
	appendPack(embeddedVPNProxyDomains, DomainIndicator{
		Category: CategoryCompliance,
		RuleKey:  "circumvention_vpn_domain",
		RuleName: "使用翻墙工具或代理服务",
		Severity: SeverityHigh,
		Score:    82,
		Label:    "翻墙/VPN或代理服务",
		Source:   "oss-vpn-proxy",
	})
	// 开源色情违规网站域名
	appendPack(embeddedPornDomains, DomainIndicator{
		Category: CategoryCompliance,
		RuleKey:  "adult_porn_domain",
		RuleName: "访问色情违规网站",
		Severity: SeverityMedium,
		Score:    74,
		Label:    "色情违规网站",
		Source:   "oss-porn",
	})
	// 开源境外受限社媒与流媒体域名（可在规则抽屉一键开关）
	appendPack(embeddedOverseasMediaDomains, DomainIndicator{
		Category: CategoryCompliance,
		RuleKey:  "restricted_overseas_media",
		RuleName: "访问境外受限社媒或流媒体",
		Severity: SeverityMedium,
		Score:    68,
		Label:    "境外受限社媒/流媒体",
		Source:   "oss-overseas-media",
	})

	BuiltinDomainIndicators = out

	// 解压加载 Tranco Top 50K + MISP Warninglists 热门合法主域名库
	pop := make(map[string]struct{}, 52000)
	if gz, err := gzip.NewReader(bytes.NewReader(embeddedPopularSafeDomainsGZ)); err == nil {
		sc := bufio.NewScanner(gz)
		for sc.Scan() {
			p := strings.ToLower(strings.TrimSpace(sc.Text()))
			if p == "" || strings.HasPrefix(p, "#") {
				continue
			}
			pop[p] = struct{}{}
		}
		_ = gz.Close()
	}
	BuiltinPopularSafeDomains = pop
}

// BuiltinHighRiskPorts 为高危矿池、反向控制、未授权容器与勒索病毒常扫描端口。
// 纯端口挖矿仅在满足持续多时段、双向建连、非 P2P 高扇出且公网目标 IP 收敛时才触发，未命中矿池域名时降级为建议留意。
var BuiltinHighRiskPorts = []PortIndicator{
	{Port: 14444, Category: CategoryMalwareMining, RuleKey: "mining_port_activity", RuleName: "持续连接疑似矿池端口", Severity: SeverityMedium, Score: 70, Label: "14444 端口（常见矿池端口）"},
	{Port: 14433, Category: CategoryMalwareMining, RuleKey: "mining_port_activity", RuleName: "持续连接疑似矿池端口", Severity: SeverityMedium, Score: 70, Label: "14433 端口（常见加密矿池端口）"},
	{Port: 3333, Category: CategoryMalwareMining, RuleKey: "mining_port_activity", RuleName: "持续连接疑似矿池端口", Severity: SeverityMedium, Score: 68, Label: "3333 端口（常见 Stratum 矿池端口）"},
	{Port: 4444, Category: CategoryMalwareMining, RuleKey: "c2_malicious_port", RuleName: "持续连接木马常用远程控制端口", Severity: SeverityHigh, Score: 82, Label: "4444 端口（木马远程控制常用）"},
	{Port: 9050, Category: CategoryMalwareMining, RuleKey: "tor_proxy_port", RuleName: "疑似使用暗网或匿名代理工具", Severity: SeverityHigh, Score: 80, Label: "9050 端口（Tor 匿名代理常用）"},
	{Port: 2375, Category: CategoryBaselineAbuse, RuleKey: "high_risk_lateral_port", RuleName: "探测校内高危共享或管理端口", Severity: SeverityHigh, Score: 82, Label: "2375 端口（Docker 远程管理高危口）"},
	{Port: 445, Category: CategoryBaselineAbuse, RuleKey: "high_risk_lateral_port", RuleName: "探测校内高危共享或管理端口", Severity: SeverityMedium, Score: 70, Label: "445 端口（Windows 共享/勒索病毒常扫口）"},
}

// BuiltinCampusNoiseWhitelist 为经 184 现场实测校准的校园常见合法遥测/CDN/音视频/校内域排除列表。
// 仅用于过滤规律外连与乱码子域误报，不影响恶意情报与合规黑名单命中。
var BuiltinCampusNoiseWhitelist = []string{
	"edu.cn",
	"qq.com", "weixin.qq.com", "wechat.com", "tencent.com", "qcloud.com", "myqcloud.com",
	"baidu.com", "bdstatic.com", "baidustatic.com",
	"bytedance.com", "zijieapi.com", "byteimg.com", "douyin.com", "douyinvod.com", "amemv.com", "toutiao.com", "toutiaoapi.com", "feishu.cn", "doubao.com",
	"alibaba.com", "aliyun.com", "aliyuncs.com", "taobao.com", "tmall.com", "alipay.com", "dingtalk.com", "amap.com", "autonavi.com",
	"apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
	"microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com", "office.com", "office365.com", "live.com", "bing.com", "msn.com", "msn.cn",
	"google.com", "googleapis.com", "gstatic.com", "googlesyndication.com", "googletagmanager.com", "googleusercontent.com",
	"vivo.com.cn", "vivo.com", "oppo.com", "heytapmobile.com", "xiaomi.com", "mi.com", "miui.com", "huawei.com", "hicloud.com", "honor.com", "meizu.com", "samsung.com",
	"wps.cn", "wpscdn.com", "kingsoft.com", "officeplus.cn", "cmcm.com",
	"bilibili.com", "bilivideo.com", "hdslb.com", "gitv.tv", "iqiyi.com", "mgtv.com", "youku.com", "netease.com", "163.com", "126.com", "zhihu.com", "weibo.com", "sina.com.cn", "jd.com", "meituan.com", "pinduoduo.com",
	"edgapi.com", "codebuddy.cn", "nvidia.com", "nvidia.cn", "intel.com", "amd.com", "lenovo.com", "dell.com", "hp.com", "asus.com",
	"steamcontent.com", "steampowered.com", "epicgames.com", "mozilla.org", "mozilla.com", "grammarly.com",
	"cloudflare.com", "akamai.net", "akamaiedge.net", "fastly.net", "cdnhwc1.com", "cdnhwc2.com", "kunlungr.com",
	"digicert.com", "sectigo.com", "letsencrypt.org", "globalsign.com", "verisign.com", "entrust.net", "ntp.org",
	"eagle.cool", "fnnas.com", "wiz.cn", "deepseek.com", "deepseeksvc.com", "dingtalkapps.com",
	"lenovomm.com", "lenovomm.cn", "lenovo.com.cn", "u-tools.cn", "coding.net", "ximalaya.com", "ruanmei.com", "ithome.com",
}
