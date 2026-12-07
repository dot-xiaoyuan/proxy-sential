import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  CheckOutlined,
  CloseOutlined,
  DeleteOutlined,
  EyeOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyOutlined,
  SaveOutlined,
  ThunderboltOutlined,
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
  c2_tunnel: { label: 'C2 与隐蔽通道', color: 'volcano' },
  malware_mining: { label: '恶意通联与挖矿', color: 'red' },
  baseline_abuse: { label: '基线偏离与滥用', color: 'orange' },
  compliance_risk: { label: '高危合规外联', color: 'purple' },
}

const severityMeta: Record<BehaviorAnomalyFinding['severity'], { label: string; color: string }> = {
  critical: { label: '严重', color: 'red' },
  high: { label: '高危', color: 'volcano' },
  medium: { label: '中危', color: 'gold' },
  low: { label: '低危', color: 'blue' },
}

const statusMeta: Record<BehaviorAnomalyFinding['status'], { label: string; color: string }> = {
  open: { label: '待研判', color: 'processing' },
  confirmed: { label: '已确认', color: 'error' },
  false_positive: { label: '误报', color: 'default' },
  whitelisted: { label: '已加白', color: 'success' },
}

const ruleTypeLabels: Record<BehaviorAnomalyCustomRule['rule_type'], string> = {
  intel_domain: '情报/高危域名',
  high_risk_port: '高危目的端口',
  whitelist_domain: '噪声排除域名',
  whitelist_ip: '噪声排除 IP/网段',
}

function formatTime(raw?: string) {
  if (!raw) return '—'
  const date = new Date(raw)
  if (Number.isNaN(date.getTime())) return raw
  return date.toLocaleString('zh-CN', { hour12: false })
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
        `分析完成：检出 ${run.findings_count} 条线索（高危/严重 ${run.high_risk_count} 条，耗时 ${run.duration_ms} ms）`,
      )
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '分析扫描失败')
    }
  }

  async function handleReview(
    item: BehaviorAnomalyFinding,
    nextStatus: BehaviorAnomalyFinding['status'],
    addWhitelist = false,
  ) {
    try {
      await reviewMutation.mutateAsync({
        findingId: item.finding_id,
        status: nextStatus,
        add_whitelist: addWhitelist,
      })
      messageApi.success(
        addWhitelist
          ? `已将 ${item.primary_value || item.subject_ip} 加入噪声白名单`
          : `已标记为${statusMeta[nextStatus].label}`,
      )
      if (selected?.finding_id === item.finding_id) {
        setSelected({ ...item, status: nextStatus })
      }
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '研判操作失败')
    }
  }

  async function handleSaveConfig() {
    if (!draftConfig) return
    try {
      await saveConfigMutation.mutateAsync(draftConfig)
      messageApi.success('异常行为检测阈值与联动配置已保存')
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '保存配置失败')
    }
  }

  async function handleImportRules() {
    if (!importLines.trim()) {
      messageApi.warning('请输入要导入的规则内容（每行一条）')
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
      messageApi.success(`已导入 ${res.imported} 条自定义规则`)
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '导入规则失败')
    }
  }

  async function handleDeleteRule(ruleId: string) {
    try {
      await deleteRuleMutation.mutateAsync(ruleId)
      messageApi.success('规则已删除')
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '删除规则失败')
    }
  }

  const columns: ColumnsType<BehaviorAnomalyFinding> = useMemo(
    () => [
      {
        title: '主体与实名账号',
        key: 'subject',
        width: 190,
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
                {record.account_id ? `账号 ${record.account_id}` : record.campus_id || '—'}
              </Typography.Text>
            </div>
          </div>
        ),
      },
      {
        title: '异常类别与规则',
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
        title: '风险等级',
        key: 'severity',
        width: 110,
        render: (_, record) => (
          <Space size={6}>
            <Tag color={severityMeta[record.severity].color}>
              {severityMeta[record.severity].label}
            </Tag>
            <Typography.Text strong>{record.score}</Typography.Text>
          </Space>
        ),
      },
      {
        title: '行为线索与证据样本',
        key: 'title',
        render: (_, record) => (
          <div>
            <Typography.Text strong>{record.title}</Typography.Text>
            {record.evidence.length > 0 && (
              <div className="behavior-anomaly-evidence-chips">
                {record.evidence.slice(0, 3).map((ev) => (
                  <Tag key={ev} className="behavior-anomaly-mono">
                    {ev}
                  </Tag>
                ))}
              </div>
            )}
          </div>
        ),
      },
      {
        title: '最近观测',
        dataIndex: 'last_seen',
        width: 165,
        render: (value: string) => formatTime(value),
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 90,
        render: (value: BehaviorAnomalyFinding['status']) => (
          <Tag color={statusMeta[value].color}>{statusMeta[value].label}</Tag>
        ),
      },
      {
        title: '研判操作',
        key: 'actions',
        width: 210,
        render: (_, record) => (
          <Space size={4} wrap>
            <Button
              size="small"
              icon={<EyeOutlined />}
              onClick={() => setSelected(record)}
            >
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
                确认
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
                加白
              </Button>
            )}
          </Space>
        ),
      },
    ],
    [canOperate, reviewMutation.isPending],
  )

  const ruleColumns: ColumnsType<BehaviorAnomalyCustomRule> = useMemo(
    () => [
      {
        title: '规则类型',
        dataIndex: 'rule_type',
        width: 150,
        render: (val: BehaviorAnomalyCustomRule['rule_type']) => (
          <Tag>{ruleTypeLabels[val] ?? val}</Tag>
        ),
      },
      {
        title: '匹配值',
        dataIndex: 'value',
        render: (val: string) => <span className="behavior-anomaly-mono">{val}</span>,
      },
      {
        title: '说明标签',
        dataIndex: 'label',
        render: (val: string) => val || '—',
      },
      {
        title: '来源',
        dataIndex: 'source',
        width: 110,
        render: (val: string) =>
          val === 'false_positive' ? '误报加白' : val === 'custom' ? '手工导入' : val,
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
    [canOperate],
  )

  const ov = overviewQuery.data
  const catCounts = ov?.category_counts ?? {}

  function toggleCategoryCard(nextCategory: string) {
    setCategory((prev) => (prev === nextCategory ? '' : nextCategory))
    setActiveTab('findings')
    setPage(1)
  }

  return (
    <div className="behavior-anomaly-page">
      <div className="behavior-anomaly-kpi-grid">
        <button
          type="button"
          className={`behavior-anomaly-kpi-card${category === '' ? ' behavior-anomaly-kpi-card-active' : ''}`}
          onClick={() => toggleCategoryCard('')}
        >
          <div className="behavior-anomaly-kpi-label">待研判与已确认异常</div>
          <div className="behavior-anomaly-kpi-value">{ov?.total_open ?? 0}</div>
          <div className="behavior-anomaly-kpi-meta">
            严重 {ov?.critical_count ?? 0} · 高危 {ov?.high_count ?? 0} · 涉及 {ov?.affected_ips ?? 0} 台终端
          </div>
        </button>

        <button
          type="button"
          className={`behavior-anomaly-kpi-card${category === 'c2_tunnel' ? ' behavior-anomaly-kpi-card-active' : ''}`}
          onClick={() => toggleCategoryCard('c2_tunnel')}
        >
          <div className="behavior-anomaly-kpi-label">C2 与隐蔽通道</div>
          <div className="behavior-anomaly-kpi-value">{catCounts.c2_tunnel ?? 0}</div>
          <div className="behavior-anomaly-kpi-meta">RITA 周期心跳 · DNS 隧道 · 临时内网穿透</div>
        </button>

        <button
          type="button"
          className={`behavior-anomaly-kpi-card${category === 'malware_mining' ? ' behavior-anomaly-kpi-card-active' : ''}`}
          onClick={() => toggleCategoryCard('malware_mining')}
        >
          <div className="behavior-anomaly-kpi-label">恶意通联与挖矿</div>
          <div className="behavior-anomaly-kpi-value">{catCounts.malware_mining ?? 0}</div>
          <div className="behavior-anomaly-kpi-meta">矿池域名/Stratum 端口 · 开源情报命中</div>
        </button>

        <button
          type="button"
          className={`behavior-anomaly-kpi-card${category === 'baseline_abuse' || category === 'compliance_risk' ? ' behavior-anomaly-kpi-card-active' : ''}`}
          onClick={() => toggleCategoryCard(category === 'baseline_abuse' ? 'compliance_risk' : 'baseline_abuse')}
        >
          <div className="behavior-anomaly-kpi-label">基线偏离与高危合规</div>
          <div className="behavior-anomaly-kpi-value">
            {(catCounts.baseline_abuse ?? 0) + (catCounts.compliance_risk ?? 0)}
          </div>
          <div className="behavior-anomaly-kpi-meta">
            基线/深夜爆发 {catCounts.baseline_abuse ?? 0} · 高危合规/端口泛洪 {catCounts.compliance_risk ?? 0}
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
                  最近扫描：{formatTime(ov.latest_run.finished_at)}（{ov.latest_run.duration_ms} ms）
                </Typography.Text>
              )}
              {canOperate && (
                <Button
                  type="primary"
                  icon={<ThunderboltOutlined />}
                  loading={scanMutation.isPending}
                  onClick={() => void handleScan()}
                >
                  立即分析流量
                </Button>
              )}
            </Space>
          }
          items={[
            {
              key: 'findings',
              label: '异常线索研判',
              children: (
                <div>
                  <div className="behavior-anomaly-toolbar">
                    <div className="behavior-anomaly-filters">
                      <Input.Search
                        allowClear
                        className="behavior-anomaly-search"
                        placeholder="搜索 IP、实名账号、域名"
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
                          { value: '', label: '全部异常类别' },
                          { value: 'c2_tunnel', label: 'C2 与隐蔽通道' },
                          { value: 'malware_mining', label: '恶意通联与挖矿' },
                          { value: 'baseline_abuse', label: '基线偏离与滥用' },
                          { value: 'compliance_risk', label: '高危合规外联' },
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
                          { value: '', label: '全部风险等级' },
                          { value: 'critical', label: '严重' },
                          { value: 'high', label: '高危' },
                          { value: 'medium', label: '中危' },
                          { value: 'low', label: '低危' },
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
                          { value: '', label: '全部状态' },
                          { value: 'open', label: '待研判' },
                          { value: 'confirmed', label: '已确认' },
                          { value: 'false_positive', label: '误报' },
                          { value: 'whitelisted', label: '已加白' },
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
                      showTotal: (t) => `共 ${t} 条线索`,
                      onChange: (next) => setPage(next),
                    }}
                  />
                </div>
              ),
            },
            {
              key: 'rules',
              label: '规则库与阈值配置',
              children: (
                <div className="behavior-anomaly-rules-stack">
                  <Alert
                    showIcon
                    type="info"
                    title={`内置离线开源规则包 ${rulesQuery.data?.builtin_pack_version ?? 'builtin-oss-2026.12.07'}`}
                    description={`已预置 ${rulesQuery.data?.builtin_domains ?? 0} 条开源情报/矿池/穿透/高危域名特征、${rulesQuery.data?.builtin_ports ?? 0} 个高危端口及 ${rulesQuery.data?.builtin_whitelist ?? 0} 条经校园真实流量校准的噪声白名单。本模块独立于防代理风险评分，绝不触发自动下线或封禁。`}
                  />

                  {draftConfig && (
                    <Card
                      size="small"
                      title="检测阈值与可选北向联动"
                      extra={
                        canOperate && (
                          <Button
                            type="primary"
                            size="small"
                            icon={<SaveOutlined />}
                            loading={saveConfigMutation.isPending}
                            onClick={() => void handleSaveConfig()}
                          >
                            保存配置
                          </Button>
                        )
                      }
                    >
                      <div className="behavior-anomaly-config-grid">
                        <div className="behavior-anomaly-config-item">
                          <span className="behavior-anomaly-config-label">启用定时异常分析</span>
                          <Switch
                            checked={draftConfig.enabled}
                            disabled={!canOperate}
                            onChange={(checked) =>
                              setDraftConfig({ ...draftConfig, enabled: checked })
                            }
                          />
                        </div>
                        <div className="behavior-anomaly-config-item">
                          <span className="behavior-anomaly-config-label">定时扫描周期（分钟）</span>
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
                          <span className="behavior-anomaly-config-label">回溯窗口（小时）</span>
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
                          <span className="behavior-anomaly-config-label">RITA 心跳最小次数</span>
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
                          <span className="behavior-anomaly-config-label">RITA 心跳最大变异系数 CV</span>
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
                          <span className="behavior-anomaly-config-label">DNS 隧道最小唯一子域数</span>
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
                          <span className="behavior-anomaly-config-label">7 天基线暴涨倍数门槛</span>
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
                          <span className="behavior-anomaly-config-label">24h 极端端口扇出阈值</span>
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
                          <span className="behavior-anomaly-config-label">高危异常北向行为上报</span>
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
                    <Card size="small" title="批量导入自定义情报或校园噪声白名单">
                      <div className="behavior-anomaly-import-row">
                        <Select
                          value={importType}
                          onChange={(val) => setImportType(val)}
                          options={[
                            { value: 'intel_domain', label: '情报/高危域名' },
                            { value: 'high_risk_port', label: '高危目的端口' },
                            { value: 'whitelist_domain', label: '噪声排除域名' },
                            { value: 'whitelist_ip', label: '噪声排除 IP/网段' },
                          ]}
                        />
                        <Select
                          value={importCategory}
                          disabled={importType.startsWith('whitelist_')}
                          onChange={(val) => setImportCategory(val)}
                          options={[
                            { value: 'c2_tunnel', label: 'C2 与隐蔽通道' },
                            { value: 'malware_mining', label: '恶意通联与挖矿' },
                            { value: 'baseline_abuse', label: '基线偏离与滥用' },
                            { value: 'compliance_risk', label: '高危合规外联' },
                          ]}
                        />
                        <Select
                          value={importSeverity}
                          disabled={importType.startsWith('whitelist_')}
                          onChange={(val) => setImportSeverity(val)}
                          options={[
                            { value: 'critical', label: '严重' },
                            { value: 'high', label: '高危' },
                            { value: 'medium', label: '中危' },
                            { value: 'low', label: '低危' },
                          ]}
                        />
                        <Input
                          placeholder="默认说明标签（可选）"
                          value={importLabel}
                          onChange={(e) => setImportLabel(e.target.value)}
                        />
                      </div>
                      <Space orientation="vertical" className="behavior-anomaly-config-input">
                        <Input.TextArea
                          autoSize={{ minRows: 3, maxRows: 6 }}
                          placeholder="每行一条，支持 值,备注 格式（例如：evil.example,开源情报C2 或 10.133.3.17,教学楼电视盒子）"
                          value={importLines}
                          onChange={(e) => setImportLines(e.target.value)}
                        />
                        <Button
                          type="primary"
                          icon={<PlusOutlined />}
                          loading={importRulesMutation.isPending}
                          onClick={() => void handleImportRules()}
                        >
                          导入规则
                        </Button>
                      </Space>
                    </Card>
                  )}

                  <Card size="small" title="自定义规则与误报白名单列表">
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
        title={selected ? `异常线索详情 · ${selected.subject_ip}` : '异常线索详情'}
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
                标记误报
              </Button>
              <Button
                size="small"
                type="primary"
                icon={<SafetyOutlined />}
                onClick={() => void handleReview(selected, 'whitelisted', true)}
              >
                一键加白
              </Button>
            </Space>
          ) : undefined
        }
      >
        {selected && (
          <div className="behavior-anomaly-drawer-stack">
            <Descriptions column={1} bordered size="small">
              <Descriptions.Item label="风险主体 IP">{selected.subject_ip}</Descriptions.Item>
              <Descriptions.Item label="实名账号">{selected.account_id || '—'}</Descriptions.Item>
              <Descriptions.Item label="异常类别">
                <Tag color={categoryMeta[selected.category].color}>
                  {categoryMeta[selected.category].label}
                </Tag>
              </Descriptions.Item>
              <Descriptions.Item label="命中规则">{selected.rule_name}</Descriptions.Item>
              <Descriptions.Item label="评分与等级">
                <Tag color={severityMeta[selected.severity].color}>
                  {severityMeta[selected.severity].label}
                </Tag>{' '}
                {selected.score} 分
              </Descriptions.Item>
              <Descriptions.Item label="可解释摘要">{selected.summary}</Descriptions.Item>
              <Descriptions.Item label="观测时间窗">
                {formatTime(selected.first_seen)} — {formatTime(selected.last_seen)}
              </Descriptions.Item>
              {selected.reviewed_by && (
                <Descriptions.Item label="研判人">
                  {selected.reviewed_by}
                  {selected.review_note ? `（${selected.review_note}）` : ''}
                </Descriptions.Item>
              )}
            </Descriptions>

            <Card size="small" title="证据样本">
              <div className="behavior-anomaly-evidence-chips">
                {selected.evidence.map((ev) => (
                  <Tag key={ev} className="behavior-anomaly-mono">
                    {ev}
                  </Tag>
                ))}
              </div>
            </Card>

            <Card size="small" title="量化指标明细">
              <pre className="behavior-anomaly-metrics-pre">
                {JSON.stringify(selected.metrics, null, 2)}
              </pre>
            </Card>
          </div>
        )}
      </Drawer>
    </div>
  )
}
