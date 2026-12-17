import { useCallback, useEffect, useMemo, useState } from 'react'
import { useLocation } from 'react-router-dom'
import {
  CheckOutlined,
  CloseOutlined,
  DeleteOutlined,
  DownOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyOutlined,
  SaveOutlined,
  SettingOutlined,
  ThunderboltOutlined,
  UpOutlined,
} from '@ant-design/icons'
import {
  App,
  Button,
  Descriptions,
  Drawer,
  Input,
  InputNumber,
  Pagination,
  Segmented,
  Select,
  Space,
  Switch,
  Tag,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'

import { can } from '../shared/auth/permissions'
import { detailPath } from '../shared/routing/returnTo'
import {
  useBehaviorAnomaliesList,
  useBehaviorAnomaliesOverview,
  useBehaviorAnomalyRules,
  useDeleteBehaviorAnomalyRule,
  useImportBehaviorAnomalyRules,
  useReviewBehaviorAnomalyFinding,
  useSession,
  useTriggerBehaviorAnomalyScan,
  useUpdateBehaviorAnomalyConfig,
} from '../shared/api/queries'
import type {
  BehaviorAnomalyConfig,
  BehaviorAnomalyCustomRule,
  BehaviorAnomalyFinding,
} from '../shared/api/types'
import {
  AppDetailDrawer,
  AppErrorAlert,
  AppListHeader,
  AppListSection,
  AppTable,
  AppTableBar,
  SubjectIdentityCell,
  formatDateTime,
} from '../shared/ui'
import { Notice as Alert } from '../shared/ui/Notice'
import '../styles/pages/behavior-anomalies.css'

const categoryMeta: Record<
  BehaviorAnomalyFinding['category'],
  { label: string; shortLabel: string; color: string }
> = {
  c2_tunnel: { label: '疑似被控或偷偷外连', shortLabel: '疑似被控外连', color: 'volcano' },
  malware_mining: { label: '疑似挖矿或木马外连', shortLabel: '疑似挖矿/木马', color: 'red' },
  baseline_abuse: { label: '习惯突变与占网滥用', shortLabel: '习惯/占网', color: 'orange' },
  compliance_risk: { label: '涉黄涉赌与翻墙违规', shortLabel: '违规访问', color: 'purple' },
}

const severityMeta: Record<BehaviorAnomalyFinding['severity'], { label: string; color: string }> = {
  critical: { label: '非常紧急', color: 'red' },
  high: { label: '重点关注', color: 'volcano' },
  medium: { label: '建议留意', color: 'gold' },
  low: { label: '轻微提醒', color: 'blue' },
}

const statusMeta: Record<BehaviorAnomalyFinding['status'], { label: string; color: string }> = {
  open: { label: '待核实', color: 'processing' },
  confirmed: { label: '确有问题', color: 'error' },
  false_positive: { label: '已忽略', color: 'default' },
  whitelisted: { label: '已加白', color: 'success' },
}

function getCategoryMeta(cat: string): { label: string; shortLabel: string; color: string } {
  return (
    categoryMeta[cat as BehaviorAnomalyFinding['category']] ?? {
      label: cat || '其他异常',
      shortLabel: cat || '其他',
      color: 'default',
    }
  )
}

function getSeverityMeta(sev: string): { label: string; color: string } {
  return (
    severityMeta[sev as BehaviorAnomalyFinding['severity']] ?? {
      label: sev || '提醒',
      color: 'default',
    }
  )
}

function getStatusMeta(st: string): { label: string; color: string } {
  return (
    statusMeta[st as BehaviorAnomalyFinding['status']] ?? {
      label: st || '—',
      color: 'default',
    }
  )
}

const ruleTypeLabels: Record<BehaviorAnomalyCustomRule['rule_type'], string> = {
  intel_domain: '风险网址黑名单',
  high_risk_port: '高危端口名单',
  whitelist_domain: '误报放行网址',
  whitelist_ip: '误报放行设备 IP',
}

function formatNumber(val: unknown): string {
  if (typeof val === 'number' && Number.isFinite(val)) {
    return val.toLocaleString('zh-CN')
  }
  return String(val ?? '—')
}

// 将后端存储的量化指标翻译成普通人一眼能看懂的中文说明项。
function translateMetricsToPlainRows(
  metrics: Record<string, unknown>,
): Array<{ label: string; value: string }> {
  const rows: Array<{ label: string; value: string }> = []
  const add = (label: string, value: string) => rows.push({ label, value })

  if (typeof metrics.domain === 'string' && metrics.domain) {
    add('反复连接的网址', metrics.domain)
  }
  if (typeof metrics.root_domain === 'string' && metrics.root_domain) {
    add('涉及的主网站', metrics.root_domain)
  }
  if (typeof metrics.beacon_count === 'number') {
    add('累计规律外连次数', `${formatNumber(metrics.beacon_count)} 次`)
  }
  if (typeof metrics.span_hours === 'number') {
    add('持续出现时长', `约 ${metrics.span_hours} 小时`)
  }
  if (typeof metrics.avg_interval_s === 'number') {
    add('平均连接频率', `大约每隔 ${Math.round(metrics.avg_interval_s)} 秒连一次`)
  }
  if (typeof metrics.madm_interval_s === 'number' && typeof metrics.median_interval_s === 'number' && metrics.median_interval_s > 0) {
    add('间隔离散度（MADM）', `±${metrics.madm_interval_s} 秒（中位间隔 ${Math.round(metrics.median_interval_s)} 秒）`)
  }
  if (typeof metrics.campus_prevalence_ips_7d === 'number' && metrics.campus_prevalence_ips_7d > 0) {
    add('过去 7 天全校访问设备数', `仅 ${formatNumber(metrics.campus_prevalence_ips_7d)} 台（极罕见外网目标）`)
  }
  if (typeof metrics.host_unique_roots_24h === 'number' && metrics.host_unique_roots_24h > 0) {
    add('该设备 24h 访问总站点数', `${formatNumber(metrics.host_unique_roots_24h)} 个网站（非单用途物联网终端）`)
  }
  if (typeof metrics.corroborated === 'boolean') {
    add('多特征交叉印证', metrics.corroborated ? '是（同时命中其他异常，需重点排查）' : '否（仅罕见规律外连，待核实）')
  }
  if (typeof metrics.cv === 'number') {
    const level =
      metrics.cv <= 0.03 ? '极度规律（几乎分秒不差）' : metrics.cv <= 0.1 ? '高度规律' : '较为规律'
    add('时间规律程度', level)
  }
  if (typeof metrics.unique_subdomains === 'number') {
    add('不同随机子域名个数', `${formatNumber(metrics.unique_subdomains)} 个`)
  }
  if (typeof metrics.total_requests === 'number') {
    add('总请求次数', `${formatNumber(metrics.total_requests)} 次`)
  }
  if (typeof metrics.max_label_len === 'number') {
    add('最长乱码前缀长度', `${metrics.max_label_len} 个字符`)
  }
  if (typeof metrics.avg_entropy === 'number') {
    add('随机乱码程度', metrics.avg_entropy >= 4.0 ? '极像程序随机生成' : '疑似程序随机编码')
  }
  if (typeof metrics.total_hits === 'number') {
    add('命中访问次数', `${formatNumber(metrics.total_hits)} 次`)
  }
  if (typeof metrics.unique_domains === 'number') {
    add('涉及风险网址数', `${formatNumber(metrics.unique_domains)} 个`)
  }
  if (typeof metrics.indicator === 'string' && metrics.indicator) {
    add('风险类型说明', metrics.indicator)
  }
  if (typeof metrics.dst_port === 'number') {
    add('连接的目标端口', `${metrics.dst_port} 端口`)
  }
  if (typeof metrics.port_label === 'string' && metrics.port_label) {
    add('该端口常见用途', metrics.port_label)
  }
  if (typeof metrics.proto === 'string' && metrics.proto) {
    add(
      '连接状态',
      metrics.proto.toLowerCase().includes('synack') ? '对方有响应（已连通）' : '发起外连尝试',
    )
  }
  if (typeof metrics.unique_ports_24h === 'number') {
    add('24 小时连接的端口总数', `${formatNumber(metrics.unique_ports_24h)} 个`)
  }
  if (typeof metrics.buckets_10m === 'number') {
    add('持续活跃时段', `${formatNumber(metrics.buckets_10m)} 个（每 10 分钟计 1 个时段）`)
  }
  if (typeof metrics.unique_dst_ips === 'number' && metrics.unique_dst_ips > 0) {
    add('目标公网 IP 个数', `${formatNumber(metrics.unique_dst_ips)} 个`)
  }
  if (Array.isArray(metrics.sample_dst_ips) && metrics.sample_dst_ips.length > 0) {
    add('连接的目标公网 IP', metrics.sample_dst_ips.slice(0, 6).join('、'))
  }
  if (typeof metrics.has_mining_domain === 'boolean') {
    add('是否同时命中矿池域名', metrics.has_mining_domain ? '是（双特征交叉命中）' : '否（仅持续端口外连，需核实）')
  }
  if (typeof metrics.median_hits_7d === 'number') {
    add('平时每小时访问量', `约 ${formatNumber(Math.round(metrics.median_hits_7d))} 次`)
  }
  if (typeof metrics.last24_peak_hits === 'number') {
    add('最近单小时最高访问量', `${formatNumber(metrics.last24_peak_hits)} 次`)
  }
  if (typeof metrics.burst_ratio === 'number') {
    add('相对平时暴涨倍数', `${metrics.burst_ratio} 倍`)
  }
  if (typeof metrics.late_night_hits === 'number' && metrics.late_night_hits > 0) {
    const pct =
      typeof metrics.late_night_ratio === 'number'
        ? `（占全天 ${Math.round(metrics.late_night_ratio * 100)}%）`
        : ''
    add('凌晨 1~5 点活跃次数', `${formatNumber(metrics.late_night_hits)} 次${pct}`)
  }
  if (Array.isArray(metrics.sample_ports) && metrics.sample_ports.length > 0) {
    add('部分连接端口样例', metrics.sample_ports.slice(0, 8).join('、'))
  }
  return rows
}

// 给出普通人看得懂的「为什么提醒我 & 建议怎么核查」指引。
function getPlainAdvice(finding: BehaviorAnomalyFinding): string[] {
  switch (finding.rule_key) {
    case 'malware_c2_domain':
      return [
        '该设备访问了开源实时威胁情报库（URLhaus / DigitalSide）收录的活跃恶意软件或僵尸网络控制地址，疑似已中病毒或正在拉取恶意载荷。',
        '建议第一时间联系机主核查近期下载安装的可疑程序并全盘杀毒，必要时暂时断开网络。',
      ]
    case 'pcdn_bandwidth_abuse':
      return [
        '该设备持续连接网心云、甜糖或边缘计算等 PCDN 节点调度网址，疑似在校内私接挂机盒子或运行赚带宽程序。',
        '此类程序会 24 小时占用大量上行带宽并产生海量并发连接，建议核实机主并按校网管理规范劝停。',
      ]
    case 'rita_beaconing':
      return [
        '系统已自动排除了 Tranco 全球 Top 50K 热门软件/厂商遥测、过去 7 天全校超过 5 台访问的公共服务以及全天只连少数域名的门禁/物联网设备。',
        '保留下来的目标属于全校极罕见且长期按固定间隔通信的冷门外网地址；建议核实是否为小众后台软件，若确认安全直接点「加白」。',
      ]
    case 'dns_tunnel_dga':
      return [
        '同一网站下面出现几十个长串乱码前缀，往往是恶意软件把数据塞进网址里偷偷外传。',
        '建议确认该设备近期是否安装过来源不明的软件或破解工具，并查杀恶意进程。',
      ]
    case 'tunnel_ddns_c2':
      return [
        '内网穿透工具会把校园网内部的电脑直接暴露到外网，绕过学校防火墙保护，极易被外部扫描入侵。',
        '建议联系使用人确认是否在个人电脑上开了穿透服务，非必要业务建议关闭。',
      ]
    case 'oob_exfil_c2':
      return [
        '这类网址常被安全测试工具或黑客脚本用来接收探测回连结果或临时存放脚本。',
        '如果是信息安全课程实验或网信办自测，可点击「误报加白」；否则建议排查是否被植入攻击脚本。',
      ]
    case 'crypto_mining_domain':
      return [
        '该设备访问了已知矿池或挖矿脚本地址，高度疑似后台运行挖矿程序或感染挖矿木马。',
        '建议尽快联系机主打开任务管理器，检查 CPU/显卡占用是否异常偏高并查杀可疑进程。',
      ]
    case 'mining_port_activity':
      return [
        '系统已排除 BT/迅雷随机撞端口，仅当设备持续多时段稳定连向 1~3 个固定公网 IP 的 14444/14433/3333 端口时才触发。',
        '若未同时命中矿池域名，也可能是小众游戏或代理复用端口；请先结合上方「连接的目标公网 IP」与机主确认，如为正常业务可直接「误报加白」。',
      ]
    case 'c2_malicious_port':
    case 'tor_proxy_port':
      return [
        '4444 端口常被远程控制木马使用，9050 端口常用于匿名代理工具，普通日常学习办公基本不会用到。',
        '建议核查机主是否运行了陌生工具，必要时做一次全盘查杀。',
      ]
    case 'high_risk_lateral_port':
      return [
        '445 端口是 Windows 文件共享口（常见勒索病毒在校内扩散通道），2375 是 Docker 未授权远程管理口。',
        '建议检查该设备是否正在扫描校内其他机器，确认系统补丁和防火墙已开启。',
      ]
    case 'baseline_deviation':
      return [
        '系统对比了这台设备过去 7 天的习惯，发现它最近访问量突然暴涨，或者大半夜 1~5 点异常活跃。',
        '先排查是不是在做大批量下载、自动爬虫或系统更新；如果机主当时并未使用电脑，需警惕中病毒被后台操控。',
      ]
    case 'extreme_port_fanout':
      return [
        '24 小时内乱连成千上万个端口，最常见的原因是开着 BT/迅雷/P2P 疯狂下载占满带宽，其次是中了端口扫描病毒。',
        '建议先提醒机主关闭后台挂机下载软件；若机主未开下载工具，需排查是否中毒。',
      ]
    case 'circumvention_vpn_domain':
      return [
        '该设备访问了已知 VPN、机场订阅或在线代理绕过服务，疑似在校园网内使用第三方翻墙工具。',
        '本系统仅做合规监测记录，不自动断网；建议结合实名使用人按学校网络管理制度核实。',
      ]
    case 'adult_porn_domain':
      return [
        '该设备访问了开源色情词库收录的违规成人网站，存在校园合规及钓鱼/木马下载风险。',
        '本系统仅做提示记录，不会自动断网，可按学校网络管理规定做提醒或核查。',
      ]
    case 'restricted_overseas_media':
      return [
        '该设备访问了境外受限社媒或流媒体站点（系统已自动排除 GitHub、arXiv、学术期刊等科研刚需站点）。',
        '如果本校不需关注境外社媒访问，可在右上角「规则与灵敏度」抽屉中一键关闭此项，或将特定域名加白。',
      ]
    case 'gambling_domain':
    case 'high_risk_compliance_domain':
      return [
        '该设备访问了已知的涉赌或高危违规网站，存在校园合规及诱导诈骗风险。',
        '本系统仅做提示记录，不会自动断网，可按学校网络管理规定做提醒或核查。',
      ]
    default:
      return [
        '该行为命中了自定义风险规则，建议结合实名使用人与访问时间做人工核实。',
        '如确认为正常业务访问，可点击「误报加白」加入放行名单。',
      ]
  }
}

export function BehaviorAnomaliesPage() {
  const { message: messageApi } = App.useApp()
  const location = useLocation()
  const session = useSession()
  const canOperate = can(session.data, 'cases:write')

  const [category, setCategory] = useState<string>('')
  const [severity, setSeverity] = useState<string>('')
  const [status, setStatus] = useState<string>('open')
  const [keywordInput, setKeywordInput] = useState<string>('')
  const [keyword, setKeyword] = useState<string>('')
  const [page, setPage] = useState(1)
  const [selectedId, setSelectedId] = useState<string>('')
  const [rulesDrawerOpen, setRulesDrawerOpen] = useState(false)
  const [expandedSummaries, setExpandedSummaries] = useState<Record<string, boolean>>({})

  useEffect(() => {
    const timer = globalThis.setTimeout(() => {
      const next = keywordInput.trim()
      if (next !== keyword) {
        setKeyword(next)
        setPage(1)
      }
    }, 300)
    return () => globalThis.clearTimeout(timer)
  }, [keywordInput, keyword])

  const toggleSummary = useCallback((findingId: string) => {
    setExpandedSummaries((prev) => ({ ...prev, [findingId]: !prev[findingId] }))
  }, [])

  const overviewQuery = useBehaviorAnomaliesOverview(true)
  const listQuery = useBehaviorAnomaliesList(
    {
      category: category || undefined,
      severity: severity || undefined,
      status: status || undefined,
      keyword: keyword.trim() || undefined,
      page,
      page_size: 20,
    },
    true,
  )
  const rulesQuery = useBehaviorAnomalyRules(rulesDrawerOpen)

  const scanMutation = useTriggerBehaviorAnomalyScan()
  const reviewMutation = useReviewBehaviorAnomalyFinding()
  const saveConfigMutation = useUpdateBehaviorAnomalyConfig()
  const importRulesMutation = useImportBehaviorAnomalyRules()
  const deleteRuleMutation = useDeleteBehaviorAnomalyRule()

  const [draftConfig, setDraftConfig] = useState<BehaviorAnomalyConfig | null>(null)
  const [importType, setImportType] =
    useState<BehaviorAnomalyCustomRule['rule_type']>('intel_domain')
  const [importCategory, setImportCategory] = useState<string>('malware_mining')
  const [importSeverity, setImportSeverity] = useState<string>('high')
  const [importLabel, setImportLabel] = useState<string>('')
  const [importLines, setImportLines] = useState<string>('')

  useEffect(() => {
    if (rulesQuery.data?.config) {
      setDraftConfig(rulesQuery.data.config)
    }
  }, [rulesQuery.data?.config])

  const items = useMemo(() => listQuery.data?.items ?? [], [listQuery.data?.items])
  const selectedIndex = useMemo(
    () => (selectedId ? items.findIndex((it) => it.finding_id === selectedId) : -1),
    [items, selectedId],
  )
  const selected = selectedIndex >= 0 ? items[selectedIndex] : null

  async function handleScan() {
    try {
      const run = await scanMutation.mutateAsync()
      messageApi.success(
        `检查完成：共发现 ${run.findings_count} 条异常提醒（重点关注 ${run.high_risk_count} 条，用时 ${(run.duration_ms / 1000).toFixed(1)} 秒）`,
      )
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '重新检查失败')
    }
  }

  const handleReview = useCallback(
    async (
      item: BehaviorAnomalyFinding,
      nextStatus: BehaviorAnomalyFinding['status'],
      addWhitelist = false,
    ) => {
      try {
        await reviewMutation.mutateAsync({
          findingId: item.finding_id,
          status: nextStatus,
          add_whitelist: addWhitelist,
        })
        messageApi.success(
          addWhitelist
            ? `已把 ${item.primary_value || item.subject_ip} 加入放行白名单，以后不再误报`
            : `已标记为「${statusMeta[nextStatus].label}」`,
        )
      } catch (err) {
        messageApi.error(err instanceof Error ? err.message : '操作失败')
      }
    },
    [messageApi, reviewMutation],
  )

  async function handleSaveConfig() {
    if (!draftConfig) return
    try {
      await saveConfigMutation.mutateAsync(draftConfig)
      messageApi.success('检查灵敏度与联动设置已保存')
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '保存设置失败')
    }
  }

  async function handleImportRules() {
    if (!importLines.trim()) {
      messageApi.warning('请先填写要添加的网址、端口或设备 IP（每行一条）')
      return
    }
    try {
      const res = await importRulesMutation.mutateAsync({
        rule_type: importType,
        category: importCategory,
        severity: importSeverity,
        label: importLabel.trim(),
        lines: importLines,
      })
      setImportLines('')
      setImportLabel('')
      messageApi.success(`已成功添加 ${res.imported} 条规则`)
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '添加规则失败')
    }
  }

  const handleDeleteRule = useCallback(
    async (ruleId: string) => {
      try {
        await deleteRuleMutation.mutateAsync(ruleId)
        messageApi.success('已删除该条规则')
      } catch (err) {
        messageApi.error(err instanceof Error ? err.message : '删除失败')
      }
    },
    [deleteRuleMutation, messageApi],
  )

  const columns: ColumnsType<BehaviorAnomalyFinding> = useMemo(
    () => [
      {
        title: '账号 / IP',
        key: 'subject',
        width: 185,
        render: (_, record) => (
          <SubjectIdentityCell accountId={record.account_id} ip={record.subject_ip} />
        ),
      },
      {
        title: '异常现象',
        key: 'phenomenon',
        render: (_, record) => {
          const isExpanded = Boolean(expandedSummaries[record.finding_id])
          const cat = getCategoryMeta(record.category)
          return (
            <div className="behavior-anomaly-phenomenon">
              <div className="behavior-anomaly-phenomenon-head">
                <Tag color={cat.color}>{cat.shortLabel}</Tag>
                <span className="behavior-anomaly-phenomenon-title">{record.title}</span>
              </div>
              <div className="behavior-anomaly-evidence-chips">
                {record.evidence.slice(0, 2).map((ev) => (
                  <Tag key={ev} className="behavior-anomaly-mono">
                    {ev}
                  </Tag>
                ))}
                {record.summary && (
                  <Button
                    size="small"
                    type="link"
                    className="behavior-anomaly-toggle-btn"
                    icon={isExpanded ? <UpOutlined /> : <DownOutlined />}
                    onClick={(event) => {
                      event.stopPropagation()
                      toggleSummary(record.finding_id)
                    }}
                  >
                    {isExpanded ? '收起说明' : '推测说明'}
                  </Button>
                )}
              </div>
              {isExpanded && record.summary && (
                <div className="behavior-anomaly-summary-box">{record.summary}</div>
              )}
            </div>
          )
        },
      },
      {
        title: '风险',
        key: 'severity',
        width: 132,
        className: 'nowrap-cell',
        render: (_, record) => {
          const sev = getSeverityMeta(record.severity)
          return (
            <Tag color={sev.color}>
              {sev.label} · {record.score}
            </Tag>
          )
        },
      },
      {
        title: '最近发现',
        dataIndex: 'last_seen',
        width: 155,
        className: 'nowrap-cell',
        render: (value: string) => formatDateTime(value) || '—',
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 92,
        className: 'nowrap-cell',
        render: (value: BehaviorAnomalyFinding['status']) => {
          const st = getStatusMeta(value)
          return <Tag color={st.color}>{st.label}</Tag>
        },
      },
      {
        title: '操作',
        key: 'actions',
        width: 118,
        className: 'nowrap-cell',
        render: (_, record) => (
          <div className="behavior-anomaly-row-actions">
            <Button
              size="small"
              type="link"
              className="behavior-anomaly-row-action-btn"
              onClick={(event) => {
                event.stopPropagation()
                setSelectedId(record.finding_id)
              }}
            >
              详情
            </Button>
            {canOperate && record.status !== 'whitelisted' && (
              <Button
                size="small"
                type="link"
                className="behavior-anomaly-row-action-btn"
                loading={reviewMutation.isPending}
                onClick={(event) => {
                  event.stopPropagation()
                  void handleReview(record, 'whitelisted', true)
                }}
              >
                加白
              </Button>
            )}
          </div>
        ),
      },
    ],
    [canOperate, expandedSummaries, handleReview, reviewMutation.isPending, toggleSummary],
  )

  const ruleColumns: ColumnsType<BehaviorAnomalyCustomRule> = useMemo(
    () => [
      {
        title: '名单类型',
        dataIndex: 'rule_type',
        width: 130,
        render: (val: BehaviorAnomalyCustomRule['rule_type']) => (
          <Tag>{ruleTypeLabels[val] ?? val}</Tag>
        ),
      },
      {
        title: '网址 / 端口 / IP',
        dataIndex: 'value',
        render: (val: string) => <span className="behavior-anomaly-mono">{val}</span>,
      },
      {
        title: '备注',
        dataIndex: 'label',
        render: (val: string) => val || '—',
      },
      {
        title: '操作',
        key: 'op',
        width: 72,
        render: (_, record) =>
          canOperate ? (
            <Button
              size="small"
              danger
              type="link"
              icon={<DeleteOutlined />}
              onClick={() => void handleDeleteRule(record.rule_id)}
            >
              删除
            </Button>
          ) : (
            '—'
          ),
      },
    ],
    [canOperate, handleDeleteRule],
  )

  const ov = overviewQuery.data
  const catCounts = ov?.category_counts ?? {}

  const categoryPills: Array<{ key: string; label: string; count: number }> = [
    { key: '', label: '全部异常', count: ov?.total_open ?? 0 },
    { key: 'c2_tunnel', label: '疑似被控或偷偷外连', count: catCounts.c2_tunnel ?? 0 },
    { key: 'malware_mining', label: '疑似挖矿或木马外连', count: catCounts.malware_mining ?? 0 },
    { key: 'baseline_abuse', label: '上网习惯突然异常', count: catCounts.baseline_abuse ?? 0 },
    { key: 'compliance_risk', label: '违规访问或占网滥用', count: catCounts.compliance_risk ?? 0 },
  ]

  const plainMetrics = selected ? translateMetricsToPlainRows(selected.metrics) : []
  const plainAdvice = selected ? getPlainAdvice(selected) : []

  return (
    <section className="page behavior-anomaly-page">
      <AppTableBar
        searchPlaceholder="搜索账号、IP 或网址"
        searchValue={keywordInput}
        onSearchChange={setKeywordInput}
        searching={listQuery.isFetching}
        filters={
          <Space wrap>
            <Segmented
              aria-label="核实进度"
              value={status}
              onChange={(val) => {
                setStatus(String(val))
                setPage(1)
              }}
              options={[
                { label: '待核实', value: 'open' },
                { label: '确有问题', value: 'confirmed' },
                { label: '已忽略', value: 'false_positive' },
                { label: '已加白', value: 'whitelisted' },
                { label: '全部', value: '' },
              ]}
            />
            <Select
              aria-label="风险程度"
              className="behavior-anomaly-filter-select"
              value={severity}
              onChange={(val) => {
                setSeverity(val)
                setPage(1)
              }}
              options={[
                { value: '', label: '全部风险等级' },
                { value: 'critical', label: '非常紧急' },
                { value: 'high', label: '重点关注' },
                { value: 'medium', label: '建议留意' },
                { value: 'low', label: '轻微提醒' },
              ]}
            />
          </Space>
        }
        extra={
          <Button
            size="small"
            icon={<ReloadOutlined />}
            onClick={() => {
              void overviewQuery.refetch()
              void listQuery.refetch()
            }}
          >
            刷新
          </Button>
        }
      />

      <section className="surface">
        <AppListHeader
          title="异常上网行为提醒"
          count={
            listQuery.data
              ? `共 ${listQuery.data.total} 条${ov ? ` · 涉及 ${ov.affected_ips} 个 IP` : ''}`
              : undefined
          }
          description={
            ov?.latest_run
              ? `上次体检 ${formatDateTime(ov.latest_run.finished_at)}（用时 ${(ov.latest_run.duration_ms / 1000).toFixed(1)} 秒）`
              : undefined
          }
          actions={
            <Space wrap size={8}>
              <Tag color="blue">仅提醒核实，不自动断网</Tag>
              <Button
                size="small"
                icon={<SettingOutlined />}
                onClick={() => setRulesDrawerOpen(true)}
              >
                规则与灵敏度
              </Button>
              {canOperate && (
                <Button
                  size="small"
                  type="primary"
                  icon={<ThunderboltOutlined />}
                  loading={scanMutation.isPending}
                  onClick={() => void handleScan()}
                >
                  立即重新检查
                </Button>
              )}
            </Space>
          }
        />

        <div className="behavior-anomaly-pills" role="tablist" aria-label="异常分类快捷筛选">
          {categoryPills.map((pill) => (
            <button
              key={pill.key || 'all'}
              type="button"
              className={`behavior-anomaly-pill${category === pill.key ? ' is-active' : ''}`}
              onClick={() => {
                setCategory(pill.key)
                setPage(1)
              }}
            >
              <span>{pill.label}</span>
              <strong>{pill.count}</strong>
            </button>
          ))}
        </div>

        <AppListSection
          isError={listQuery.isError}
          errorTitle="异常行为提醒读取失败"
          errorMessage={listQuery.error instanceof Error ? listQuery.error.message : undefined}
          isLoading={listQuery.isLoading && !listQuery.data}
          loadingRows={5}
          isEmpty={!items.length}
          emptyText="当前筛选条件下暂无异常上网提醒"
        >
          <AppTable<BehaviorAnomalyFinding>
            className="behavior-anomaly-table"
            rowKey="finding_id"
            columns={columns}
            dataSource={items}
            tableLayout="fixed"
            scroll={{ x: 960 }}
            onRow={(record) => ({
              onClick: () => setSelectedId(record.finding_id),
            })}
          />
        </AppListSection>

        {(listQuery.data?.total ?? 0) > 20 && (
          <div className="behavior-anomaly-pagination">
            <Pagination
              size="small"
              current={page}
              pageSize={20}
              total={listQuery.data?.total ?? 0}
              showTotal={(t) => `共 ${t} 条`}
              showSizeChanger={false}
              onChange={(next) => setPage(next)}
            />
          </div>
        )}
      </section>

      <AppDetailDrawer
        open={Boolean(selected)}
        title={selected ? selected.account_id || selected.subject_ip : '异常详情'}
        subtitle={
          selected ? (selected.account_id ? `IP ${selected.subject_ip}` : undefined) : undefined
        }
        badges={
          selected ? (
            <Space size={6} wrap>
              <Tag color={getCategoryMeta(selected.category).color}>
                {getCategoryMeta(selected.category).label}
              </Tag>
              <Tag color={getSeverityMeta(selected.severity).color}>
                {getSeverityMeta(selected.severity).label} · {selected.score}
              </Tag>
              <Tag color={getStatusMeta(selected.status).color}>
                {getStatusMeta(selected.status).label}
              </Tag>
            </Space>
          ) : undefined
        }
        detailHref={
          selected
            ? detailPath(
                `/ips/${encodeURIComponent(selected.subject_ip)}`,
                location.pathname + location.search,
              )
            : undefined
        }
        detailLabel="查看 IP 详情"
        hasPrev={selectedIndex > 0}
        hasNext={selectedIndex >= 0 && selectedIndex < items.length - 1}
        onPrev={() => {
          if (selectedIndex > 0) setSelectedId(items[selectedIndex - 1].finding_id)
        }}
        onNext={() => {
          if (selectedIndex >= 0 && selectedIndex < items.length - 1) {
            setSelectedId(items[selectedIndex + 1].finding_id)
          }
        }}
        onClose={() => setSelectedId('')}
        extra={
          selected && canOperate ? (
            <Space size={6}>
              {selected.status !== 'confirmed' && (
                <Button
                  size="small"
                  icon={<CheckOutlined />}
                  loading={reviewMutation.isPending}
                  onClick={() => void handleReview(selected, 'confirmed')}
                >
                  确有问题
                </Button>
              )}
              {selected.status !== 'false_positive' && (
                <Button
                  size="small"
                  icon={<CloseOutlined />}
                  loading={reviewMutation.isPending}
                  onClick={() => void handleReview(selected, 'false_positive')}
                >
                  忽略
                </Button>
              )}
              {selected.status !== 'whitelisted' && (
                <Button
                  size="small"
                  type="primary"
                  icon={<SafetyOutlined />}
                  loading={reviewMutation.isPending}
                  onClick={() => void handleReview(selected, 'whitelisted', true)}
                >
                  误报加白
                </Button>
              )}
            </Space>
          ) : undefined
        }
      >
        {selected && (
          <div className="behavior-anomaly-drawer-stack">
            <Alert showIcon type="info" title={selected.title} description={selected.summary} />

            <Descriptions column={1} bordered size="small">
              <Descriptions.Item label="涉及设备 IP">{selected.subject_ip}</Descriptions.Item>
              {selected.account_id && (
                <Descriptions.Item label="实名使用人账号">{selected.account_id}</Descriptions.Item>
              )}
              <Descriptions.Item label="命中规则">{selected.rule_name}</Descriptions.Item>
              <Descriptions.Item label="发现时间段">
                {formatDateTime(selected.first_seen)} — {formatDateTime(selected.last_seen)}
              </Descriptions.Item>
              {selected.reviewed_by && (
                <Descriptions.Item label="核实记录">
                  {selected.reviewed_by}
                  {selected.review_note ? `（${selected.review_note}）` : ''}
                </Descriptions.Item>
              )}
            </Descriptions>

            {plainMetrics.length > 0 && (
              <div className="behavior-anomaly-drawer-section">
                <h5 className="behavior-anomaly-drawer-section-title">系统看到了哪些具体数据</h5>
                <Descriptions column={1} size="small" bordered>
                  {plainMetrics.map((row) => (
                    <Descriptions.Item key={row.label} label={row.label}>
                      {row.value}
                    </Descriptions.Item>
                  ))}
                </Descriptions>
              </div>
            )}

            <div className="behavior-anomaly-drawer-section">
              <h5 className="behavior-anomaly-drawer-section-title">为什么提醒我 & 建议怎么处理</h5>
              <ul className="behavior-anomaly-advice-list">
                {plainAdvice.map((tip) => (
                  <li key={tip}>{tip}</li>
                ))}
              </ul>
            </div>

            {selected.evidence.length > 0 && (
              <div className="behavior-anomaly-drawer-section">
                <h5 className="behavior-anomaly-drawer-section-title">相关网址或端口记录</h5>
                <div className="behavior-anomaly-evidence-chips">
                  {selected.evidence.map((ev) => (
                    <Tag key={ev} className="behavior-anomaly-mono">
                      {ev}
                    </Tag>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </AppDetailDrawer>

      <Drawer
        title="异常检查规则与灵敏度设置"
        open={rulesDrawerOpen}
        size={640}
        destroyOnHidden
        onClose={() => setRulesDrawerOpen(false)}
      >
        <div className="behavior-anomaly-drawer-stack">
          <Alert
            showIcon
            type="info"
            title="本功能仅做安全体检与人工提醒，不会自动断网或影响防代理判定"
            description={`系统已内置 ${rulesQuery.data?.builtin_domains ?? 0} 条常见挖矿/穿透/涉赌涉黄风险网址、${rulesQuery.data?.builtin_ports ?? 0} 个高危端口，并自动排除了 ${rulesQuery.data?.builtin_whitelist ?? 0} 个常见大厂和校园正常服务以减少误报。`}
          />

          {rulesQuery.isError ? (
            <AppErrorAlert
              title="规则与灵敏度配置读取失败"
              message={rulesQuery.error instanceof Error ? rulesQuery.error.message : undefined}
              action={
                <Button size="small" onClick={() => void rulesQuery.refetch()}>
                  重试
                </Button>
              }
            />
          ) : null}

          {draftConfig && (
            <div className="behavior-anomaly-drawer-section">
              <div className="behavior-anomaly-section-head">
                <h5 className="behavior-anomaly-drawer-section-title">检查灵敏度设置</h5>
                {canOperate && (
                  <Button
                    type="primary"
                    size="small"
                    icon={<SaveOutlined />}
                    loading={saveConfigMutation.isPending}
                    onClick={() => void handleSaveConfig()}
                  >
                    保存设置
                  </Button>
                )}
              </div>
              <div className="behavior-anomaly-config-grid">
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">开启后台自动体检</span>
                  <Switch
                    checked={draftConfig.enabled}
                    disabled={!canOperate}
                    onChange={(checked) => setDraftConfig({ ...draftConfig, enabled: checked })}
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">每隔多少分钟检查一次</span>
                  <InputNumber
                    className="behavior-anomaly-config-input"
                    min={5}
                    max={1440}
                    disabled={!canOperate}
                    value={draftConfig.scan_interval_minutes}
                    onChange={(v) =>
                      setDraftConfig({ ...draftConfig, scan_interval_minutes: Number(v ?? 15) })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">每次回看最近几小时上网记录</span>
                  <InputNumber
                    className="behavior-anomaly-config-input"
                    min={1}
                    max={168}
                    disabled={!canOperate}
                    value={draftConfig.lookback_hours}
                    onChange={(v) =>
                      setDraftConfig({ ...draftConfig, lookback_hours: Number(v ?? 24) })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">定时反复外连最少几次才提醒</span>
                  <InputNumber
                    className="behavior-anomaly-config-input"
                    min={10}
                    max={500}
                    disabled={!canOperate}
                    value={draftConfig.beacon_min_count}
                    onChange={(v) =>
                      setDraftConfig({ ...draftConfig, beacon_min_count: Number(v ?? 24) })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">定时外连规律度容差（越小越严格）</span>
                  <InputNumber
                    className="behavior-anomaly-config-input"
                    min={0.01}
                    max={0.5}
                    step={0.01}
                    disabled={!canOperate}
                    value={draftConfig.beacon_max_cv}
                    onChange={(v) =>
                      setDraftConfig({ ...draftConfig, beacon_max_cv: Number(v ?? 0.15) })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">同网站出现多少个乱码前缀才提醒</span>
                  <InputNumber
                    className="behavior-anomaly-config-input"
                    min={10}
                    max={500}
                    disabled={!canOperate}
                    value={draftConfig.dns_tunnel_min_subdomains}
                    onChange={(v) =>
                      setDraftConfig({
                        ...draftConfig,
                        dns_tunnel_min_subdomains: Number(v ?? 30),
                      })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">访问量比平时暴涨几倍才提醒</span>
                  <InputNumber
                    className="behavior-anomaly-config-input"
                    min={2}
                    max={200}
                    disabled={!canOperate}
                    value={draftConfig.baseline_burst_ratio}
                    onChange={(v) =>
                      setDraftConfig({ ...draftConfig, baseline_burst_ratio: Number(v ?? 10) })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">一天连接超过多少个端口才提醒</span>
                  <InputNumber
                    className="behavior-anomaly-config-input"
                    min={100}
                    max={50000}
                    disabled={!canOperate}
                    value={draftConfig.port_fanout_threshold}
                    onChange={(v) =>
                      setDraftConfig({ ...draftConfig, port_fanout_threshold: Number(v ?? 1000) })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">
                    纯矿池端口最少持续几个时段（每段 10 分钟）
                  </span>
                  <InputNumber
                    className="behavior-anomaly-config-input"
                    min={2}
                    max={144}
                    disabled={!canOperate}
                    value={draftConfig.mining_port_min_buckets}
                    onChange={(v) =>
                      setDraftConfig({ ...draftConfig, mining_port_min_buckets: Number(v ?? 6) })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">
                    纯矿池端口目标公网 IP 收敛上限
                  </span>
                  <InputNumber
                    className="behavior-anomaly-config-input"
                    min={1}
                    max={20}
                    disabled={!canOperate}
                    value={draftConfig.mining_port_max_dst_ips}
                    onChange={(v) =>
                      setDraftConfig({ ...draftConfig, mining_port_max_dst_ips: Number(v ?? 3) })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">
                    检测境外受限社媒/流媒体（自动排除科研站）
                  </span>
                  <Switch
                    checked={draftConfig.enable_overseas_media}
                    disabled={!canOperate}
                    onChange={(checked) =>
                      setDraftConfig({ ...draftConfig, enable_overseas_media: checked })
                    }
                  />
                </div>
                <div className="behavior-anomaly-config-item">
                  <span className="behavior-anomaly-config-label">重点风险同步上报上级平台</span>
                  <Switch
                    checked={draftConfig.report_high_risk_northbound}
                    disabled={!canOperate}
                    onChange={(checked) =>
                      setDraftConfig({ ...draftConfig, report_high_risk_northbound: checked })
                    }
                  />
                </div>
              </div>
            </div>
          )}

          {canOperate && (
            <div className="behavior-anomaly-drawer-section">
              <h5 className="behavior-anomaly-drawer-section-title">
                手动添加风险黑名单或误报放行白名单
              </h5>
              <div className="behavior-anomaly-import-row">
                <Select
                  value={importType}
                  onChange={(val) => setImportType(val)}
                  options={[
                    { value: 'intel_domain', label: '风险网址黑名单' },
                    { value: 'high_risk_port', label: '高危端口名单' },
                    { value: 'whitelist_domain', label: '误报放行网址' },
                    { value: 'whitelist_ip', label: '误报放行设备 IP' },
                  ]}
                />
                <Select
                  value={importCategory}
                  disabled={importType.startsWith('whitelist_')}
                  onChange={(val) => setImportCategory(val)}
                  options={[
                    { value: 'c2_tunnel', label: '疑似被控或偷偷外连' },
                    { value: 'malware_mining', label: '疑似挖矿或木马外连' },
                    { value: 'baseline_abuse', label: '习惯突变与占网滥用' },
                    { value: 'compliance_risk', label: '涉黄涉赌与翻墙违规' },
                  ]}
                />
                <Select
                  value={importSeverity}
                  disabled={importType.startsWith('whitelist_')}
                  onChange={(val) => setImportSeverity(val)}
                  options={[
                    { value: 'critical', label: '非常紧急' },
                    { value: 'high', label: '重点关注' },
                    { value: 'medium', label: '建议留意' },
                    { value: 'low', label: '轻微提醒' },
                  ]}
                />
                <Input
                  placeholder="统一备注说明（可选）"
                  value={importLabel}
                  onChange={(e) => setImportLabel(e.target.value)}
                />
              </div>
              <Space orientation="vertical" className="behavior-anomaly-config-input">
                <Input.TextArea
                  autoSize={{ minRows: 3, maxRows: 5 }}
                  placeholder="每行填一条，可用逗号写备注（例如：10.133.3.17,教学楼大屏电视盒）"
                  value={importLines}
                  onChange={(e) => setImportLines(e.target.value)}
                />
                <Button
                  size="small"
                  type="primary"
                  icon={<PlusOutlined />}
                  loading={importRulesMutation.isPending}
                  onClick={() => void handleImportRules()}
                >
                  添加到名单
                </Button>
              </Space>
            </div>
          )}

          <div className="behavior-anomaly-drawer-section">
            <h5 className="behavior-anomaly-drawer-section-title">已添加的自定义黑/白名单</h5>
            <AppTable<BehaviorAnomalyCustomRule>
              rowKey="rule_id"
              loading={rulesQuery.isLoading}
              columns={ruleColumns}
              dataSource={rulesQuery.data?.custom_rules ?? []}
            />
          </div>
        </div>
      </Drawer>
    </section>
  )
}
