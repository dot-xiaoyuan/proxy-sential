package behavioranomaly

// BuiltinPackVersion 表示当前离线内置开源情报与校园噪声校准规则包版本。
const BuiltinPackVersion = "builtin-oss-2026.12.07"

// DomainIndicator 表示内置或自定义的域名威胁/合规特征。
type DomainIndicator struct {
	Pattern  string   // 域名后缀匹配（精确或 .pattern 结尾）或关键字包含
	MatchBy  string   // suffix | contains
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
// 参考 Abuse.ch / ThreatFox / 常见矿池清单 / 红队 OOB 平台 / 涉赌涉黄高频特征，并经 184 现场校准。
var BuiltinDomainIndicators = []DomainIndicator{
	// 1. 加密货币挖矿矿池（Abuse.ch / 常见矿池特征）
	{Pattern: "f2pool.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 86, Label: "F2Pool 矿池", Source: "builtin-mining"},
	{Pattern: "antpool.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 86, Label: "AntPool 矿池", Source: "builtin-mining"},
	{Pattern: "nanopool.org", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 88, Label: "Nanopool 矿池", Source: "builtin-mining"},
	{Pattern: "nicehash.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 84, Label: "NiceHash 算力平台", Source: "builtin-mining"},
	{Pattern: "supportxmr.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityCritical, Score: 92, Label: "SupportXMR 门罗币矿池", Source: "builtin-mining"},
	{Pattern: "minexmr.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityCritical, Score: 92, Label: "MineXMR 门罗币矿池", Source: "builtin-mining"},
	{Pattern: "2miners.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 86, Label: "2Miners 矿池", Source: "builtin-mining"},
	{Pattern: "poolin.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 84, Label: "Poolin 矿池", Source: "builtin-mining"},
	{Pattern: "viabtc.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 84, Label: "ViaBTC 矿池", Source: "builtin-mining"},
	{Pattern: "herominers.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityCritical, Score: 90, Label: "HeroMiners 矿池", Source: "builtin-mining"},
	{Pattern: "c3pool.org", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityCritical, Score: 92, Label: "C3Pool 门罗币矿池", Source: "builtin-mining"},
	{Pattern: "hashvault.pro", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityCritical, Score: 92, Label: "HashVault 矿池", Source: "builtin-mining"},
	{Pattern: "moneroocean.stream", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityCritical, Score: 92, Label: "MoneroOcean 矿池", Source: "builtin-mining"},
	{Pattern: "unmineable.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 86, Label: "UnMineable 矿池", Source: "builtin-mining"},
	{Pattern: "woolypooly.com", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 86, Label: "WoolyPooly 矿池", Source: "builtin-mining"},
	{Pattern: "hiveon.net", MatchBy: "suffix", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 86, Label: "Hiveon 矿池", Source: "builtin-mining"},
	{Pattern: "stratum", MatchBy: "contains", Category: CategoryMalwareMining, RuleKey: "crypto_mining_domain", RuleName: "疑似加密货币挖矿外联", Severity: SeverityHigh, Score: 82, Label: "Stratum 矿池域名特征", Source: "builtin-mining"},

	// 2. 临时内网穿透 / 动态域名 / OOB 回连与载荷外带（经 184 实测验证，排除常规向日葵 oray.net）
	{Pattern: "trycloudflare.com", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityHigh, Score: 82, Label: "Cloudflare Quick Tunnel", Source: "builtin-tunnel"},
	{Pattern: "ngrok.io", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityHigh, Score: 82, Label: "Ngrok 内网穿透", Source: "builtin-tunnel"},
	{Pattern: "ngrok-free.app", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityHigh, Score: 82, Label: "Ngrok 免费穿透隧道", Source: "builtin-tunnel"},
	{Pattern: "serveo.net", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityHigh, Score: 80, Label: "Serveo SSH 穿透", Source: "builtin-tunnel"},
	{Pattern: "localhost.run", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityMedium, Score: 72, Label: "localhost.run 穿透", Source: "builtin-tunnel"},
	{Pattern: "cpolar.cn", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityMedium, Score: 70, Label: "Cpolar 内网穿透", Source: "builtin-tunnel"},
	{Pattern: "cpolar.top", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityMedium, Score: 70, Label: "Cpolar 内网穿透", Source: "builtin-tunnel"},
	{Pattern: "natappfree.cc", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityMedium, Score: 72, Label: "Natapp 免费穿透", Source: "builtin-tunnel"},
	{Pattern: "sakurafrp.com", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityMedium, Score: 70, Label: "SakuraFRP 内网穿透", Source: "builtin-tunnel"},
	{Pattern: "duckdns.org", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityMedium, Score: 70, Label: "DuckDNS 动态域名", Source: "builtin-tunnel"},
	{Pattern: "3322.org", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityMedium, Score: 68, Label: "3322 动态域名", Source: "builtin-tunnel"},
	{Pattern: "ddns.net", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "tunnel_ddns_c2", RuleName: "临时内网穿透或动态域名外联", Severity: SeverityMedium, Score: 68, Label: "No-IP 动态域名", Source: "builtin-tunnel"},
	{Pattern: "oast.pro", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityCritical, Score: 92, Label: "Interactsh OOB 回连", Source: "builtin-oob"},
	{Pattern: "oast.live", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityCritical, Score: 92, Label: "Interactsh OOB 回连", Source: "builtin-oob"},
	{Pattern: "oast.me", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityCritical, Score: 92, Label: "Interactsh OOB 回连", Source: "builtin-oob"},
	{Pattern: "interact.sh", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityCritical, Score: 92, Label: "Interactsh OOB 回连", Source: "builtin-oob"},
	{Pattern: "dnslog.cn", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityHigh, Score: 86, Label: "DNSLog 探测平台", Source: "builtin-oob"},
	{Pattern: "ceye.io", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityHigh, Score: 86, Label: "CEYE OOB 探测平台", Source: "builtin-oob"},
	{Pattern: "burpcollaborator.net", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityHigh, Score: 86, Label: "Burp Collaborator 回连", Source: "builtin-oob"},
	{Pattern: "webhook.site", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityMedium, Score: 72, Label: "Webhook 数据外带平台", Source: "builtin-oob"},
	{Pattern: "pastebin.com", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityMedium, Score: 66, Label: "Pastebin 载荷托管/外传", Source: "builtin-oob"},
	{Pattern: "transfer.sh", MatchBy: "suffix", Category: CategoryC2Tunnel, RuleKey: "oob_exfil_c2", RuleName: "疑似漏洞回连或数据外带平台", Severity: SeverityMedium, Score: 72, Label: "Transfer.sh 匿名外传", Source: "builtin-oob"},

	// 3. 高风险合规外联（涉赌/涉黄精选基线，支持管理台随时扩展词库）
	{Pattern: "bet365.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityHigh, Score: 84, Label: "涉赌站点", Source: "builtin-compliance"},
	{Pattern: "188bet.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityHigh, Score: 84, Label: "涉赌站点", Source: "builtin-compliance"},
	{Pattern: "1xbet.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityHigh, Score: 84, Label: "涉赌站点", Source: "builtin-compliance"},
	{Pattern: "stake.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityHigh, Score: 82, Label: "涉赌站点", Source: "builtin-compliance"},
	{Pattern: "bc.game", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityHigh, Score: 82, Label: "涉赌站点", Source: "builtin-compliance"},
	{Pattern: "pornhub.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情站点", Source: "builtin-compliance"},
	{Pattern: "xvideos.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情站点", Source: "builtin-compliance"},
	{Pattern: "xnxx.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情站点", Source: "builtin-compliance"},
	{Pattern: "xhamster.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情站点", Source: "builtin-compliance"},
	{Pattern: "stripchat.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情直播", Source: "builtin-compliance"},
	{Pattern: "stripchats.io", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情直播", Source: "builtin-compliance"},
	{Pattern: "missav", MatchBy: "contains", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情站点", Source: "builtin-compliance"},
	{Pattern: "javdb.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情站点", Source: "builtin-compliance"},
	{Pattern: "javbus.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情站点", Source: "builtin-compliance"},
	{Pattern: "91porn", MatchBy: "contains", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情站点", Source: "builtin-compliance"},
	{Pattern: "jable.tv", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规色情站点", Source: "builtin-compliance"},
	{Pattern: "cultpixvideos.com", MatchBy: "suffix", Category: CategoryCompliance, RuleKey: "high_risk_compliance_domain", RuleName: "高风险违规站点外联", Severity: SeverityMedium, Score: 74, Label: "违规成人站点", Source: "builtin-compliance"},
}

// BuiltinHighRiskPorts 为高危矿池、反向 Shell、未授权容器与横向移动目的端口。
var BuiltinHighRiskPorts = []PortIndicator{
	{Port: 14444, Category: CategoryMalwareMining, RuleKey: "mining_port_activity", RuleName: "疑似矿池 Stratum 端口外联", Severity: SeverityHigh, Score: 84, Label: "14444 (常见 XMR/Stratum 矿池端口)"},
	{Port: 14433, Category: CategoryMalwareMining, RuleKey: "mining_port_activity", RuleName: "疑似矿池 Stratum 端口外联", Severity: SeverityHigh, Score: 84, Label: "14433 (常见 XMR TLS 矿池端口)"},
	{Port: 3333, Category: CategoryMalwareMining, RuleKey: "mining_port_activity", RuleName: "疑似矿池 Stratum 端口外联", Severity: SeverityHigh, Score: 80, Label: "3333 (常见 Stratum 矿池端口)"},
	{Port: 4444, Category: CategoryMalwareMining, RuleKey: "c2_malicious_port", RuleName: "疑似高危远控/恶意端口外联", Severity: SeverityHigh, Score: 82, Label: "4444 (常见反向 Shell/Metasploit 端口)"},
	{Port: 9050, Category: CategoryMalwareMining, RuleKey: "tor_proxy_port", RuleName: "疑似 Tor 匿名代理端口外联", Severity: SeverityHigh, Score: 80, Label: "9050 (Tor SOCKS 端口)"},
	{Port: 2375, Category: CategoryBaselineAbuse, RuleKey: "high_risk_lateral_port", RuleName: "高危管理或横向移动端口访问", Severity: SeverityHigh, Score: 82, Label: "2375 (Docker 未授权 API 端口)"},
	{Port: 445, Category: CategoryBaselineAbuse, RuleKey: "high_risk_lateral_port", RuleName: "高危管理或横向移动端口访问", Severity: SeverityMedium, Score: 70, Label: "445 (SMB 横向移动高危端口)"},
}

// BuiltinCampusNoiseWhitelist 为经 184 现场实测校准的校园常见合法遥测/CDN/音视频/校内域排除列表。
// 仅用于过滤 Beaconing 与 DNS 隧道/高熵子域误报，不影响恶意情报与合规黑名单命中。
var BuiltinCampusNoiseWhitelist = []string{
	"edu.cn",
	"qq.com", "weixin.qq.com", "wechat.com", "tencent.com", "qcloud.com", "myqcloud.com",
	"baidu.com", "bdstatic.com", "baidustatic.com",
	"bytedance.com", "zijieapi.com", "byteimg.com", "douyin.com", "douyinvod.com", "amemv.com", "toutiao.com", "feishu.cn", "doubao.com",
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
