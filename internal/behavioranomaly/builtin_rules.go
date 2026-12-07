package behavioranomaly

// BuiltinPackVersion 表示当前离线内置开源情报与校园噪声校准规则包版本。
const BuiltinPackVersion = "builtin-oss-2026.12.07"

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

// BuiltinDomainIndicators 为离线精选的开源威胁情报、矿池、内网穿透、OOB 与合规高危域名基线。
// 参考 Abuse.ch / ThreatFox / 常见矿池清单 / 穿透与外传平台 / 涉赌涉黄高频特征，并经 184 现场校准。
var BuiltinDomainIndicators = []DomainIndicator{
	// 1. 加密货币挖矿矿池
	{Pattern: "f2pool.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 86, Label: "鱼池挖矿地址", Source: "builtin-mining"},
	{Pattern: "antpool.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 86, Label: "蚂蚁矿池地址", Source: "builtin-mining"},
	{Pattern: "nanopool.org", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 88, Label: "Nanopool 挖矿地址", Source: "builtin-mining"},
	{Pattern: "nicehash.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 84, Label: "NiceHash 挖矿算力平台", Source: "builtin-mining"},
	{Pattern: "supportxmr.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "门罗币挖矿矿池", Source: "builtin-mining"},
	{Pattern: "minexmr.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "门罗币挖矿矿池", Source: "builtin-mining"},
	{Pattern: "2miners.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 86, Label: "2Miners 挖矿地址", Source: "builtin-mining"},
	{Pattern: "poolin.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 84, Label: "币印挖矿地址", Source: "builtin-mining"},
	{Pattern: "viabtc.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 84, Label: "ViaBTC 挖矿地址", Source: "builtin-mining"},
	{Pattern: "herominers.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 90, Label: "HeroMiners 挖矿地址", Source: "builtin-mining"},
	{Pattern: "c3pool.org", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "C3Pool 门罗币矿池", Source: "builtin-mining"},
	{Pattern: "hashvault.pro", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "HashVault 挖矿地址", Source: "builtin-mining"},
	{Pattern: "moneroocean.stream", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityCritical, Score: 92, Label: "MoneroOcean 挖矿地址", Source: "builtin-mining"},
	{Pattern: "unmineable.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 86, Label: "UnMineable 挖矿地址", Source: "builtin-mining"},
	{Pattern: "woolypooly.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 86, Label: "WoolyPooly 挖矿地址", Source: "builtin-mining"},
	{Pattern: "hiveon.net", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 86, Label: "Hiveon 挖矿地址", Source: "builtin-mining"},
	{Pattern: "stratum", MatchBy: "contains", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 82, Label: "挖矿协议特征地址", Source: "builtin-mining"},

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

	// 3. 高风险合规外联（涉赌/涉黄精选基线）
	{Pattern: "bet365.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityHigh, Score: 84, Label: "涉赌网站", Source: "builtin-compliance"},
	{Pattern: "188bet.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityHigh, Score: 84, Label: "涉赌网站", Source: "builtin-compliance"},
	{Pattern: "1xbet.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityHigh, Score: 84, Label: "涉赌网站", Source: "builtin-compliance"},
	{Pattern: "stake.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-compliance"},
	{Pattern: "bc.game", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityHigh, Score: 82, Label: "涉赌网站", Source: "builtin-compliance"},
	{Pattern: "pornhub.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "builtin-compliance"},
	{Pattern: "xvideos.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "builtin-compliance"},
	{Pattern: "xnxx.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "builtin-compliance"},
	{Pattern: "xhamster.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "builtin-compliance"},
	{Pattern: "stripchat.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "违规色情直播网站", Source: "builtin-compliance"},
	{Pattern: "stripchats.io", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "违规色情直播网站", Source: "builtin-compliance"},
	{Pattern: "missav", MatchBy: "contains", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "builtin-compliance"},
	{Pattern: "javdb.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "builtin-compliance"},
	{Pattern: "javbus.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "builtin-compliance"},
	{Pattern: "91porn", MatchBy: "contains", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "builtin-compliance"},
	{Pattern: "jable.tv", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "色情违规网站", Source: "builtin-compliance"},
	{Pattern: "cultpixvideos.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "访问涉赌或涉黄违规网站", Severity: SeverityMedium, Score: 74, Label: "成人违规网站", Source: "builtin-compliance"},
}

// BuiltinHighRiskPorts 为高危矿池、反向控制、未授权容器与勒索病毒常扫描端口。
var BuiltinHighRiskPorts = []PortIndicator{
	{Port: 14444, Category: CategoryMalwareMining, RuleKey: "mining_port_activity", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 84, Label: "14444 端口（挖矿软件最常用）"},
	{Port: 14433, Category: CategoryMalwareMining, RuleKey: "mining_port_activity", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 84, Label: "14433 端口（加密挖矿常用）"},
	{Port: 3333, Category: CategoryMalwareMining, RuleKey: "mining_port_activity", RuleName: "疑似电脑在偷偷挖矿", Severity: SeverityHigh, Score: 80, Label: "3333 端口（常见挖矿矿池端口）"},
	{Port: 4444, Category: CategoryMalwareMining, RuleKey: "c2_malicious_port", RuleName: "连接木马常用远程控制端口", Severity: SeverityHigh, Score: 82, Label: "4444 端口（木马远程控制常用）"},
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
}
