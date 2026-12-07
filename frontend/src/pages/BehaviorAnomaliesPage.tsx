import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  CheckOutlined,
  CloseOutlined,
  DeleteOutlined,
  DownOutlined,
  EyeOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyOutlined,
  SaveOutlined,
  ThunderboltOutlined,
  UpOutlined,
} from '@ant-design/icons'
import {
  App,
  Button,
  Card,
  Descriptions,
  Drawer,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'

import { can } from '../shared/auth/permissions'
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
import { Notice as Alert } from '../shared/ui/Notice'
import '../styles/pages/behavior-anomalies.css'

const categoryMeta: Record<BehaviorAnomalyFinding['category'], { label: string; color: string }> = {
  c2_tunnel: { label: '疑似被控或偷偷外连', color: 'volcano' },
  malware_mining: { label: '疑似挖矿或木马外连', color: 'red' },
  baseline_abuse: { label: '上网习惯突然异常', color: 'orange' },
  compliance_risk: { label: '违规访问或占网滥用', color: 'purple' },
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
  whitelisted: { label: '已加白放行', color: 'success' },
}

const ruleTypeLabels: Record<BehaviorAnomalyCustomRule['rule_type'], string> = {
  intel_domain: '风险网址黑名单',
  high_risk_port: '高危端口名单',
  whitelist_domain: '误报放行网址',
  whitelist_ip: '误报放行设备 IP',
}

function formatTime(raw?: string) {
  if (!raw) return '—'
  const date = new Date(raw)
  if (Number.isNaN(date.getTime())) return raw
  return date.toLocaleString('zh-CN', { hour12: false })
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
    case 'rita_beaconing':
      return [
        '正常人上网点击网页时间是不规律的，每隔固定几十秒准点发包，通常是后台自动程序或木马在“报到”。',
        '第一步先确认这台设备是不是校园门禁、摄像头、电视盒子或考勤机；如果是这类专用设备，直接点击右上角「误报加白」以后就不再提醒。',
        '如果是师生个人电脑，建议通知机主检查后台开机自启软件或跑一次杀毒。',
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
    case 'mining_port_activity':
      return [
        '连接矿池网址或 3333/14444/14433 端口是挖矿程序最典型的特征，会严重拖慢电脑甚至导致机房/宿舍设备发烫死机。',
        '建议联系机主打开任务管理器，检查 CPU/显卡占用是否异常偏高，清理可疑进程。',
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
    case 'high_risk_compliance_domain':
      return [
        '该设备访问了已知的涉赌或涉黄高风险网址，存在校园合规及诱导诈骗/木马下载风险。',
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
  const session = useSession()
  const canOperate = can(session.data, 'cases:write')

  const [activeTab, setActiveTab] = useState<'findings' | 'rules'>('findings')
  const [category, setCategory] = useState<string>('')
  const [severity, setSeverity] = useState<string>('')
  const [status, setStatus] = useState<string>('open')
  const [keyword, setKeyword] = useState<string>('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<BehaviorAnomalyFinding | null>(null)
  const [expandedSummaries, setExpandedSummaries] = useState<Record<string, boolean>>({})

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
    activeTab === 'findings',
  )
  const rulesQuery = useBehaviorAnomalyRules(activeTab === 'rules')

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

  async function handleScan() {
    try {
      const run = await scanMutation.mutateAsync()
      messageApi.success(
        `检查完成：共发现 ${run.findings_count} 条异常提醒（其中重点关注/非常紧急 ${run.high_risk_count} 条，用时 ${(run.duration_ms / 1000).toFixed(1)} 秒）`,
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
        setSelected((prev) =>
          prev && prev.finding_id === item.finding_id ? { ...prev, status: nextStatus } : prev,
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
        title: '涉及设备与使用人',
        key: 'subject',
        width: 195,
        render: (_, record) => (
          <div>
            <Link
              className="behavior-anomaly-mono"
              to={`/ips/${encodeURIComponent(record.subject_ip)}?return_to=${encodeURIComponent('/behavior-anomalies')}`}
            >
              {record.subject_ip}
            </Link>
            <div>
              <Typography.Text type="secondary">
                {record.account_id ? `使用人账号：${record.account_id}` : '暂未匹配到登录账号'}
              </Typography.Text>
            </div>
          </div>
        ),
      },
      {
        title: '异常类型',
        key: 'category',
        width: 210,
        render: (_, record) => (
          <Space orientation="vertical" size={2}>
            <Tag color={categoryMeta[record.category].color}>
              {categoryMeta[record.category].label}
            </Tag>
            <Typography.Text>{record.rule_name}</Typography.Text>
          </Space>
        ),
      },
      {
        title: '紧急程度',
        key: 'severity',
        width: 120,
        render: (_, record) => (
          <Space size={6}>
            <Tag color={severityMeta[record.severity].color}>
              {severityMeta[record.severity].label}
            </Tag>
            <Typography.Text strong>{record.score}分</Typography.Text>
          </Space>
        ),
      },
      {
        title: '发现了什么异常',
        key: 'title',
        render: (_, record) => {
          const isExpanded = Boolean(expandedSummaries[record.finding_id])
          return (
            <div>
              <Typography.Text strong>{record.title}</Typography.Text>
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
                    onClick={() => toggleSummary(record.finding_id)}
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
        title: '最近发现时间',
        dataIndex: 'last_seen',
        width: 165,
        render: (value: string) => formatTime(value),
      },
      {
        title: '核实进度',
        dataIndex: 'status',
        width: 100,
        render: (value: BehaviorAnomalyFinding['status']) => (
          <Tag color={statusMeta[value].color}>{statusMeta[value].label}</Tag>
        ),
      },
      {
        title: '怎么处理',
        key: 'actions',
        width: 220,
        render: (_, record) => (
          <Space size={4} wrap>
            <Button size="small" icon={<EyeOutlined />} onClick={() => setSelected(record)}>
              详情
            </Button>
            {canOperate && record.status !== 'confirmed' && (
              <Button
                size="small"
                type="link"
                icon={<CheckOutlined />}
                loading={reviewMutation.isPending}
                onClick={() => void handleReview(record, 'confirmed')}
              >
                确有问题
              </Button>
            )}
            {canOperate && record.status !== 'whitelisted' && (
              <Button
                size="small"
                type="link"
                icon={<SafetyOutlined />}
                loading={reviewMutation.isPending}
                onClick={() => void handleReview(record, 'whitelisted', true)}
              >
                误报加白
              </Button>
            )}
          </Space>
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
        width: 150,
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
        title: '备注说明',
        dataIndex: 'label',
        render: (val: string) => val || '—',
      },
      {
        title: '添加方式',
        dataIndex: 'source',
        width: 110,
        render: (val: string) =>
          val === 'false_positive' ? '核实误报加白' : val === 'custom' ? '手动添加' : val,
      },
      {
        title: '操作',
        key: 'op',
        width: 90,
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

  function toggleCategoryCard(nextCategory: string) {
    setCategory((prev) => (prev === nextCategory ? '' : nextCategory))
    setActiveTab('findings')
    setPage(1)
  }

  const plainMetrics = selected ? translateMetricsToPlainRows(selected.metrics) : []
  const plainAdvice = selected ? getPlainAdvice(selected) : []

  return (
    <div className="behavior-anomaly-page">
      <div className="behavior-anomaly-kpi-grid">
        <button
          type="button"
          className={`behavior-anomaly-kpi-card${category === '' ? ' behavior-anomaly-kpi-card-active' : ''}`}
          onClick={() => toggleCategoryCard('')}
        >
          <div className="behavior-anomaly-kpi-label">待核实与已确认异常</div>
          <div className="behavior-anomaly-kpi-value">{ov?.total_open ?? 0}</div>
          <div className="behavior-anomaly-kpi-meta">
            重点关注 {(ov?.critical_count ?? 0) + (ov?.high_count ?? 0)} 条 · 涉及{' '}
            {ov?.affected_ips ?? 0} 台设备
          </div>
        </button>

        <button
          type="button"
          className={`behavior-anomaly-kpi-card${category === 'c2_tunnel' ? ' behavior-anomaly-kpi-card-active' : ''}`}
          onClick={() => toggleCategoryCard('c2_tunnel')}
        >
          <div className="behavior-anomaly-kpi-label">疑似被控或偷偷外连</div>
          <div className="behavior-anomaly-kpi-value">{catCounts.c2_tunnel ?? 0}</div>
          <div className="behavior-anomaly-kpi-meta">固定频率反复外连 · 乱码网址 · 私搭穿透</div>
        </button>

        <button
          type="button"
          className={`behavior-anomaly-kpi-card${category === 'malware_mining' ? ' behavior-anomaly-kpi-card-active' : ''}`}
          onClick={() => toggleCategoryCard('malware_mining')}
        >
          <div className="behavior-anomaly-kpi-label">疑似挖矿或木马外连</div>
          <div className="behavior-anomaly-kpi-value">{catCounts.malware_mining ?? 0}</div>
          <div className="behavior-anomaly-kpi-meta">连接挖矿地址/端口 · 木马远控或匿名代理</div>
        </button>

        <button
          type="button"
          className={`behavior-anomaly-kpi-card${category === 'baseline_abuse' || category === 'compliance_risk' ? ' behavior-anomaly-kpi-card-active' : ''}`}
          onClick={() =>
            toggleCategoryCard(category === 'baseline_abuse' ? 'compliance_risk' : 'baseline_abuse')
          }
        >
          <div className="behavior-anomaly-kpi-label">习惯突变与违规占网</div>
          <div className="behavior-anomaly-kpi-value">
            {(catCounts.baseline_abuse ?? 0) + (catCounts.compliance_risk ?? 0)}
          </div>
          <div className="behavior-anomaly-kpi-meta">
            习惯突变/深夜活跃 {catCounts.baseline_abuse ?? 0} · 违规站点/疯狂连端口{' '}
            {catCounts.compliance_risk ?? 0}
          </div>
        </button>
      </div>

      <Card>
        <Tabs
          activeKey={activeTab}
          onChange={(key) => setActiveTab(key as 'findings' | 'rules')}
          tabBarExtraContent={
            <Space>
              {ov?.latest_run && (
                <Typography.Text type="secondary">
                  上次自动体检：{formatTime(ov.latest_run.finished_at)}（用时{' '}
                  {(ov.latest_run.duration_ms / 1000).toFixed(1)} 秒）
                </Typography.Text>
              )}
              {canOperate && (
                <Button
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
          items={[
            {
              key: 'findings',
              label: '异常提醒列表',
              children: (
                <div>
                  <div className="behavior-anomaly-toolbar">
                    <div className="behavior-anomaly-filters">
                      <Input.Search
                        allowClear
                        className="behavior-anomaly-search"
                        placeholder="搜索设备 IP、账号或网址"
                        value={keyword}
                        onChange={(e) => {
                          setKeyword(e.target.value)
                          setPage(1)
                        }}
                      />
                      <Select
                        className="behavior-anomaly-select"
                        value={category}
                        onChange={(val) => {
                          setCategory(val)
                          setPage(1)
                        }}
                        options={[
                          { value: '', label: '全部异常类型' },
                          { value: 'c2_tunnel', label: '疑似被控或偷偷外连' },
                          { value: 'malware_mining', label: '疑似挖矿或木马外连' },
                          { value: 'baseline_abuse', label: '上网习惯突然异常' },
                          { value: 'compliance_risk', label: '违规访问或占网滥用' },
                        ]}
                      />
                      <Select
                        className="behavior-anomaly-select"
                        value={severity}
                        onChange={(val) => {
                          setSeverity(val)
                          setPage(1)
                        }}
                        options={[
                          { value: '', label: '全部紧急程度' },
                          { value: 'critical', label: '非常紧急' },
                          { value: 'high', label: '重点关注' },
                          { value: 'medium', label: '建议留意' },
                          { value: 'low', label: '轻微提醒' },
                        ]}
                      />
                      <Select
                        className="behavior-anomaly-select"
                        value={status}
                        onChange={(val) => {
                          setStatus(val)
                          setPage(1)
                        }}
                        options={[
                          { value: '', label: '全部核实进度' },
                          { value: 'open', label: '待核实' },
                          { value: 'confirmed', label: '确有问题' },
                          { value: 'false_positive', label: '已忽略' },
                          { value: 'whitelisted', label: '已加白放行' },
                        ]}
                      />
                    </div>
                    <Button
                      icon={<ReloadOutlined />}
                      onClick={() => {
                        void overviewQuery.refetch()
                        void listQuery.refetch()
                      }}
                    >
                      刷新
                    </Button>
                  </div>

                  <Table<BehaviorAnomalyFinding>
                    rowKey="finding_id"
                    loading={listQuery.isLoading}
                    columns={columns}
                    dataSource={listQuery.data?.items ?? []}
                    pagination={{
                      current: page,
                      pageSize: 20,
                      total: listQuery.data?.total ?? 0,
                      showTotal: (t) => `共 ${t} 条提醒`,
                      onChange: (next) => setPage(next),
                    }}
                  />
                </div>
              ),
            },
            {
              key: 'rules',
              label: '检查规则与灵敏度设置',
              children: (
                <div className="behavior-anomaly-rules-stack">
                  <Alert
                    showIcon
                    type="info"
                    title="本功能仅做安全体检与人工提醒，不会自动断网或影响防代理判定"
                    description={`系统已内置 ${rulesQuery.data?.builtin_domains ?? 0} 条常见挖矿/穿透/涉赌涉黄风险网址、${rulesQuery.data?.builtin_ports ?? 0} 个高危端口，并自动排除了 ${rulesQuery.data?.builtin_whitelist ?? 0} 个常见大厂和校园正常服务（如微信、WPS、校内网等）以减少误报。`}
                  />

                  {draftConfig && (
                    <Card
                      size="small"
                      title="检查灵敏度设置"
                      extra={
                        canOperate && (
                          <Button
                            type="primary"
                            size="small"
                            icon={<SaveOutlined />}
                            loading={saveConfigMutation.isPending}
                            onClick={() => void handleSaveConfig()}
                          >
                            保存设置
                          </Button>
                        )
                      }
                    >
                      <div className="behavior-anomaly-config-grid">
                        <div className="behavior-anomaly-config-item">
                          <span className="behavior-anomaly-config-label">开启后台自动体检</span>
                          <Switch
                            checked={draftConfig.enabled}
                            disabled={!canOperate}
                            onChange={(checked) =>
                              setDraftConfig({ ...draftConfig, enabled: checked })
                            }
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
                              setDraftConfig({
                                ...draftConfig,
                                scan_interval_minutes: Number(v ?? 15),
                              })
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
                              setDraftConfig({
                                ...draftConfig,
                                baseline_burst_ratio: Number(v ?? 10),
                              })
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
                              setDraftConfig({
                                ...draftConfig,
                                port_fanout_threshold: Number(v ?? 1000),
                              })
                            }
                          />
                        </div>
                        <div className="behavior-anomaly-config-item">
                          <span className="behavior-anomaly-config-label">重点风险同步上报上级平台</span>
                          <Switch
                            checked={draftConfig.report_high_risk_northbound}
                            disabled={!canOperate}
                            onChange={(checked) =>
                              setDraftConfig({
                                ...draftConfig,
                                report_high_risk_northbound: checked,
                              })
                            }
                          />
                        </div>
                      </div>
                    </Card>
                  )}

                  {canOperate && (
                    <Card size="small" title="手动添加风险黑名单或误报放行白名单">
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
                            { value: 'baseline_abuse', label: '上网习惯突然异常' },
                            { value: 'compliance_risk', label: '违规访问或占网滥用' },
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
                          autoSize={{ minRows: 3, maxRows: 6 }}
                          placeholder="每行填一条，可以用逗号写备注（例如：10.133.3.17,教学楼大屏电视盒 或 bad.example,校内通报木马网址）"
                          value={importLines}
                          onChange={(e) => setImportLines(e.target.value)}
                        />
                        <Button
                          type="primary"
                          icon={<PlusOutlined />}
                          loading={importRulesMutation.isPending}
                          onClick={() => void handleImportRules()}
                        >
                          添加到名单
                        </Button>
                      </Space>
                    </Card>
                  )}

                  <Card size="small" title="已添加的自定义黑/白名单">
                    <Table<BehaviorAnomalyCustomRule>
                      rowKey="rule_id"
                      size="small"
                      loading={rulesQuery.isLoading}
                      columns={ruleColumns}
                      dataSource={rulesQuery.data?.custom_rules ?? []}
                      pagination={{ pageSize: 10 }}
                    />
                  </Card>
                </div>
              ),
            },
          ]}
        />
      </Card>

      <Drawer
        title={selected ? `异常详情 · 设备 ${selected.subject_ip}` : '异常详情'}
        open={Boolean(selected)}
        size={560}
        onClose={() => setSelected(null)}
        extra={
          selected && canOperate ? (
            <Space>
              <Button
                size="small"
                icon={<CloseOutlined />}
                onClick={() => void handleReview(selected, 'false_positive')}
              >
                本次忽略
              </Button>
              <Button
                size="small"
                type="primary"
                icon={<SafetyOutlined />}
                onClick={() => void handleReview(selected, 'whitelisted', true)}
              >
                误报加白
              </Button>
            </Space>
          ) : undefined
        }
      >
        {selected && (
          <div className="behavior-anomaly-drawer-stack">
            <Alert showIcon type="info" title={selected.title} description={selected.summary} />

            <Descriptions column={1} bordered size="small">
              <Descriptions.Item label="涉及设备 IP">{selected.subject_ip}</Descriptions.Item>
              <Descriptions.Item label="实名使用人账号">
                {selected.account_id || '暂未匹配到登录账号'}
              </Descriptions.Item>
              <Descriptions.Item label="异常类型">
                <Tag color={categoryMeta[selected.category].color}>
                  {categoryMeta[selected.category].label}
                </Tag>{' '}
                {selected.rule_name}
              </Descriptions.Item>
              <Descriptions.Item label="紧急程度">
                <Tag color={severityMeta[selected.severity].color}>
                  {severityMeta[selected.severity].label}
                </Tag>{' '}
                （综合风险 {selected.score} 分）
              </Descriptions.Item>
              <Descriptions.Item label="发现时间段">
                {formatTime(selected.first_seen)} — {formatTime(selected.last_seen)}
              </Descriptions.Item>
              {selected.reviewed_by && (
                <Descriptions.Item label="核实记录">
                  {selected.reviewed_by}
                  {selected.review_note ? `（${selected.review_note}）` : ''}
                </Descriptions.Item>
              )}
            </Descriptions>

            {plainMetrics.length > 0 && (
              <Card size="small" title="系统看到了哪些具体数据">
                <Descriptions column={1} size="small" bordered>
                  {plainMetrics.map((row) => (
                    <Descriptions.Item key={row.label} label={row.label}>
                      {row.value}
                    </Descriptions.Item>
                  ))}
                </Descriptions>
              </Card>
            )}

            <Card size="small" title="为什么提醒我 & 建议怎么处理">
              <ul className="behavior-anomaly-advice-list">
                {plainAdvice.map((tip) => (
                  <li key={tip}>{tip}</li>
                ))}
              </ul>
            </Card>

            {selected.evidence.length > 0 && (
              <Card size="small" title="相关网址或端口记录">
                <div className="behavior-anomaly-evidence-chips">
                  {selected.evidence.map((ev) => (
                    <Tag key={ev} className="behavior-anomaly-mono">
                      {ev}
                    </Tag>
                  ))}
                </div>
              </Card>
            )}
          </div>
        )}
      </Drawer>
    </div>
  )
}
