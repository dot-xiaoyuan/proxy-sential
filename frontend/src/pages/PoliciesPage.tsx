import '../styles/pages/policies.css'
import { Notice as Alert } from '../shared/ui/Notice'
import { reasonNames } from '../features/policies/reasonMeta'
import { Link } from 'react-router-dom'
import { PolicyExecutions } from './PolicyExecutions'
import { PolicyStrategyEditor } from '../features/policies/PolicyStrategyEditor'
import { SharedScoringConfigDrawer } from '../features/shared-access/SharedScoringConfigDrawer'
import { ProxyProtocolView } from '../entities/evidence/ProxyProtocolView'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App as AntApp, Button, Card, Input, Switch, Tag, Typography } from 'antd'
import { SlidersOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import { policiesAPI, type Policy, type Simulation } from '../features/policies/api'
import {
  useActionConnectors,
  useGlobalReadOnly,
  useLicenseStatus,
  useSession,
} from '../shared/api/queries'
import type { ActionConnector } from '../shared/api/types'
import { can } from '../shared/auth/permissions'
import {
  AppEmptyState,
  AppErrorAlert,
  AppFactBar,
  AppListHeader,
  AppLoadingState,
  AppTable,
} from '../shared/ui'
import { statusColor } from '../shared/ui/status'

const triggerNames: Record<string, string> = {
  quota_exceeded: '终端配额',
  session_quota_exceeded: '认证会话配额',
  shared_access: '共享上网风险',
  blacklist_hit: '黑名单命中',
  explicit_proxy: '明确代理风险',
}
const modeNames: Record<string, string> = {
  observe: '仅观察',
  manual: '人工确认',
  automatic: '自动执行',
}
const emptyPolicy = (): Policy => ({
  policy_id: '',
  name: '',
  enabled: false,
  priority: 0,
  mode: 'observe',
  trigger: 'quota_exceeded',
  scope: {},
  exempt: {},
  limits: { total: null, mobile: null, pc: null, router: null, sessions: null },
  sustain_seconds: 0,
  window_seconds: 86400,
  recovery_seconds: 0,
  cooldown_seconds: 0,
  defer_observation_days: 0,
  stages: [],
})
const EMPTY_CONNECTORS: ActionConnector[] = []

export function PoliciesPage() {
  const { message } = AntApp.useApp()
  const session = useSession()
  const licenseStatus = useLicenseStatus(Boolean(session.data))
  const licenseBlocked = Boolean(licenseStatus.data?.blocked)
  const query = useQuery({
    queryKey: ['policies'],
    queryFn: ({ signal }) => policiesAPI.list(signal),
  })
  const [editing, setEditing] = useState<Policy | null>(null)
  const [creating, setCreating] = useState(false)
  const [showExecutions, setShowExecutions] = useState(false)
  const [scoringDrawerOpen, setScoringDrawerOpen] = useState(false)
  // 折叠区默认收起，仅展开时按需拉取策略执行记录，避免首屏并发打库。
  const executions = useQuery({
    queryKey: ['policy-executions'],
    queryFn: ({ signal }) => policiesAPI.executions(signal),
    enabled: showExecutions,
  })
  const cache = useQueryClient()
  const globalReadOnly = useGlobalReadOnly()
  const writable = can(session.data, 'policies:manage') && !globalReadOnly
  const directory = useQuery({
    queryKey: ['four-k-directory'],
    queryFn: ({ signal }) => policiesAPI.fourKDirectory(signal),
    retry: 1,
    staleTime: 60_000,
    enabled: !!editing,
  })
  const connectors = useActionConnectors(!!editing && can(session.data, 'actions:read'))
  const [account, setAccount] = useState('')
  const [simulation, setSimulation] = useState<Simulation | null>(null)
  const save = useMutation({
    mutationFn: (p: Policy) => policiesAPI.save(p, creating),
    onSuccess: () => {
      setEditing(null)
      void cache.invalidateQueries({ queryKey: ['policies'] })
      message.success('策略已保存')
    },
    onError: (e: Error) => message.error(e.message),
  })
  const toggle = useMutation({
    mutationFn: (p: Policy) => policiesAPI.save(p, false),
    onSuccess: () => {
      void cache.invalidateQueries({ queryKey: ['policies'] })
      message.success('策略开关已更新')
    },
    onError: (e: Error) => message.error(e.message),
  })
  const simulate = useMutation({
    mutationFn: (id: string) => policiesAPI.simulate(id, account),
    onSuccess: setSimulation,
    onError: (e: Error) => message.error(e.message),
  })
  if (query.isLoading) return <AppLoadingState rows={5} />
  if (query.isError) return <AppErrorAlert title="策略读取失败" />
  const formatSecondsShort = (sec?: number) => {
    if (!sec || sec <= 0) return '立即'
    if (sec >= 3600 && sec % 3600 === 0) return `${sec / 3600} 小时`
    if (sec >= 60 && sec % 60 === 0) return `${sec / 60} 分钟`
    return `${sec} 秒`
  }
  const formatMinute = (m: number) =>
    `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`
  const formatTimeWindow = (p: Policy) => {
    const start = p.scope?.start_minute
    const end = p.scope?.end_minute
    if (start == null || end == null) return '全天'
    return `${formatMinute(start)}–${formatMinute(end)}`
  }
  const formatExecutionWindow = (p: Policy) => {
    const start = p.execution_window?.start_minute
    const end = p.execution_window?.end_minute
    if (start == null || end == null) return ''
    return `${formatMinute(start)}–${formatMinute(end)}`
  }
  const stageActionNames: Record<string, string> = {
    notify: '消息提醒',
    rate_limit: '带宽降速',
    disconnect: '强制下线',
    disable_account: '封禁账号',
    record: '仅记录',
  }
  const formatStageBadge = (stage: Policy['stages'][number]) => {
    const name = stageActionNames[stage.action] ?? stage.action
    const triggerText = stage.depends_on?.length
      ? `${stageActionNames[stage.depends_on[0]] ?? stage.depends_on[0]} ${stage.min_episodes || 1} 次后`
      : stage.after_seconds > 0
        ? `持续 ${formatSecondsShort(stage.after_seconds)}`
        : ''
    const extra =
      stage.action === 'rate_limit' && stage.rate_kbps > 0
        ? `（${stage.rate_kbps >= 1024 ? `${Math.round((stage.rate_kbps / 1024) * 10) / 10}Mbps` : `${stage.rate_kbps}Kbps`}）`
        : ''
    return triggerText ? `${triggerText} → ${name}${extra}` : `${name}${extra}`
  }
  const conditionSummary = (p: Policy) => {
    if (p.trigger === 'session_quota_exceeded') return `同时在线会话超过 ${p.limits.sessions} 个`
    if (p.trigger === 'quota_exceeded') {
      const parts = [
        p.limits.total != null ? `总数 > ${p.limits.total} 台` : '',
        p.limits.mobile != null ? `手机 > ${p.limits.mobile} 台` : '',
        p.limits.pc != null ? `电脑 > ${p.limits.pc} 台` : '',
        p.limits.router != null ? `路由器 > ${p.limits.router} 台` : '',
      ].filter(Boolean)
      return parts.length ? parts.join(' 或 ') : '未设置超限条件'
    }
    if (p.trigger === 'shared_access') return '确认共享上网或私接路由器'
    if (p.trigger === 'blacklist_hit') return '命中生效黑名单管控对象'
    if (p.trigger === 'explicit_proxy') return '检测到可信明确代理协议'
    return p.record_only ? '观察模式（只记录、不实际执行）' : '按系统规则自动评估'
  }
  const policyColumns: ColumnsType<Policy> = [
    {
      title: '策略名称',
      key: 'name',
      width: 230,
      render: (_, p) => (
        <div className="policy-name-cell">
          <strong>{p.name}</strong>
          <span className="policy-identifier">{p.policy_id}</span>
        </div>
      ),
    },
    {
      title: '触发方式',
      dataIndex: 'trigger',
      width: 120,
      render: (value: string) => <Tag>{triggerNames[value] ?? value}</Tag>,
    },
    {
      title: '模式',
      key: 'mode',
      width: 110,
      render: (_, p) => <span>{p.record_only ? '仅记录' : (modeNames[p.mode] ?? p.mode)}</span>,
    },
    {
      title: '状态',
      key: 'enabled',
      width: 150,
      render: (_, p) => (
        <div className="policy-status-cell">
          <Switch
            aria-label={`${p.name}策略开关`}
            checked={p.enabled}
            disabled={!writable || toggle.isPending || Boolean(p.origin)}
            onChange={(enabled) => toggle.mutate({ ...p, enabled })}
          />
          <Tag color={statusColor(p.enabled ? 'enabled' : 'disabled')}>
            {p.enabled ? '已启用' : '已停用'}
          </Tag>
        </div>
      ),
    },
    {
      title: '触发条件',
      key: 'condition',
      width: 210,
      render: (_, p) => (
        <span className="policy-condition-inline" title={conditionSummary(p)}>
          {conditionSummary(p)}
        </span>
      ),
    },
    {
      title: '分级打击与延时',
      key: 'stages',
      width: 280,
      render: (_, p) => (
        <div className="policy-stage-flow">
          {p.stages.length > 0 ? (
            <>
              {p.stages.map((stage, idx) => (
                <Tag
                  key={`${stage.action}-${idx}`}
                  color={idx === 0 ? 'blue' : idx === 1 ? 'orange' : 'red'}
                >
                  {formatStageBadge(stage)}
                </Tag>
              ))}
              {p.record_only && <Tag color="blue">仅记录，不执行</Tag>}
            </>
          ) : p.record_only ? (
            <Tag color="blue">仅记录，不执行</Tag>
          ) : (
            <Tag>仅记录</Tag>
          )}
          {(p.defer_observation_days ?? 0) > 0 && (
            <Tag color="gold">延迟 {p.defer_observation_days} 天复验</Tag>
          )}
          {formatExecutionWindow(p) && <Tag color="blue">错峰 {formatExecutionWindow(p)}</Tag>}
          <span className="shared-access-muted">时段：{formatTimeWindow(p)}</span>
        </div>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 180,
      render: (_, p) => (
        <div className="policy-toolbar">
          <Button
            size="small"
            disabled={!writable || Boolean(p.origin)}
            onClick={() => edit(p)}
          >
            编辑策略
          </Button>
          {p.record_only ? (
            <Link to="/shared-access">查看记录</Link>
          ) : (
            <Button
              size="small"
              disabled={!account.trim()}
              loading={simulate.isPending}
              onClick={() => simulate.mutate(p.policy_id)}
            >
              试算账号
            </Button>
          )}
        </div>
      ),
    },
  ]
  const edit = (p: Policy, isNew = false) => {
    setCreating(isNew)
    setEditing(p)
  }
  return (
    <main className="page policies-page">
      <div className="policy-toolbar">
        <Input
          aria-label="试算账号"
          placeholder="输入认证账号测试是否会命中策略"
          value={account}
          onChange={(e) => setAccount(e.target.value)}
        />
        <Button type="primary" disabled={!writable} onClick={() => edit(emptyPolicy(), true)}>
          新建防代理策略
        </Button>
        <Button
          icon={<SlidersOutlined aria-hidden="true" />}
          onClick={() => setScoringDrawerOpen(true)}
        >
          评分规则配置
        </Button>
      </div>
      <AppFactBar
        label="策略使用说明"
        items={[
          '新建策略默认停用，配置好分级打击步骤并在列表中打开开关后才生效',
          '支持“先消息提醒 → 再带宽降速 → 再强制下线 → 最后封禁账号”的阶梯处置与执行时段控制',
        ]}
      />
      <section className="surface" data-guide="policies-table">
        <AppListHeader title="防代理策略" count={`${query.data?.items.length ?? 0} 条`} />
        {query.data?.items.length ? (
          <AppTable
            rowKey="policy_id"
            columns={policyColumns}
            dataSource={query.data.items}
            scroll={{ x: 1180 }}
            expandable={{
              expandedRowRender: (p) => (
                <div className="policy-expanded">
                  {p.trigger === 'quota_exceeded' && (
                    <p>
                      认定条件：
                      {[
                        p.limits.total != null && `全部设备数 > ${p.limits.total}`,
                        p.limits.pc != null && `电脑数量 > ${p.limits.pc}`,
                        p.limits.mobile != null && `移动设备数量 > ${p.limits.mobile}`,
                        p.limits.router != null && `发现路由器数量 > ${p.limits.router}`,
                      ]
                        .filter(Boolean)
                        .join('，')}
                    </p>
                  )}
                  {p.record_only ? (
                    <p>原定动作：下线</p>
                  ) : (
                    p.stages.length > 0 && (
                      <p>
                        处理动作：
                        {p.stages
                          .map(
                            (stage) =>
                              ({
                                notify: '消息提醒',
                                disconnect: '强制下线',
                                rate_limit: '带宽降速',
                                disable_account: '用户封禁',
                                record: '仅记录',
                              })[stage.action] ?? stage.action,
                          )
                          .join('，')}
                      </p>
                    )
                  )}
                  {(p.defer_observation_days ?? 0) > 0 || formatExecutionWindow(p) ? (
                    <p>
                      {[
                        (p.defer_observation_days ?? 0) > 0
                          ? `延迟观察期：${p.defer_observation_days} 天`
                          : '',
                        formatExecutionWindow(p)
                          ? `错峰执行窗口：${formatExecutionWindow(p)}`
                          : '',
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </p>
                  ) : null}
                  {p.origin && (
                    <p>
                      来源：{p.origin.source} · 快照 {p.origin.snapshot_id}
                    </p>
                  )}
                  <p className="shared-access-muted">
                    {p.record_only
                      ? '当前处于仅记录模式：只记录策略命中，不实际下发处置动作。'
                      : p.origin
                        ? '此策略由校园网认证系统同步，当前页面仅供查看。'
                        : '点击「编辑策略」可调整触发条件、仅记录模式、分级打击阶梯、延时与允许执行时段。'}
                  </p>
                </div>
              ),
            }}
          />
        ) : (
          <AppEmptyState description="尚未配置防代理策略（共享上网识别仍会独立产出，如需命中策略记录或分级打击请新建并启用策略）" />
        )}
      </section>
      {simulation && (
        <Card title={`账号 ${simulation.account_id} 的策略试算结果`}>
          <Typography.Paragraph>
            当前识别在线终端 {simulation.inventory.total} 台（手机 {simulation.inventory.mobile}{' '}
            台、电脑 {simulation.inventory.pc} 台、路由器 {simulation.inventory.router} 台）
          </Typography.Paragraph>
          {!simulation.inventory.coverage_complete && (
            <Alert type="warning" title="该账号近期流量数据尚不完整，设备数仅供参考" />
          )}
          {simulation.explanations.map((e) => (
            <p key={e.policy_id} className="policy-identifier">
              {e.policy_id}：{reasonNames[e.reason] ?? e.reason}
            </p>
          ))}
          {simulation.evaluations.map((e) => (
            <div key={e.policy_id}>
              <p>
                {e.shared_evaluation
                  ? e.input.known
                    ? e.input.violated
                      ? '存在共享依据'
                      : '当前未命中'
                    : '证据不足'
                  : e.input.known
                    ? e.input.violated
                      ? '违规成立'
                      : '未超限'
                    : '等待数据'}
                ：{e.input.reasons.map((r) => reasonNames[r] ?? r).join('、')}
              </p>
              {e.proxy_evidence?.map((proof) => (
                <ProxyProtocolView key={proof.evidence_id} evidence={proof} />
              ))}
              {e.shared_error && (
                <Alert
                  type="warning"
                  title="共享证据读取失败"
                  description="本次保留证据不足，不作为恢复依据。"
                />
              )}
              {e.shared_evaluation?.map((proof, index) => (
                <div
                  className="policy-execution policy-identifier"
                  key={proof.id ?? `${proof.ip}-${proof.sensor_id}-${index}`}
                >
                  <strong>
                    {proof.ip} ·{' '}
                    {
                      {
                        basis_present: '存在共享依据',
                        not_matched: '当前未命中',
                        insufficient: '证据不足',
                      }[proof.state]
                    }
                  </strong>
                  {(proof.account_id || proof.campus_id || proof.access_domain) && (
                    <p>
                      {[
                        proof.account_id && `事件时账号：${proof.account_id}`,
                        proof.campus_id && `园区：${proof.campus_id}`,
                        proof.access_domain && `区域：${proof.access_domain}`,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </p>
                  )}
                  {(proof.quantity_known || proof.sensor_id) && (
                    <p>
                      {[
                        proof.quantity_known && `已确认设备下界：${proof.device_lower_bound}`,
                        proof.sensor_id && `传感器：${proof.sensor_id}`,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </p>
                  )}
                  {proof.from && proof.to && (
                    <p>
                      监测时段：{proof.from} 至 {proof.to}
                    </p>
                  )}
                  {proof.signal_groups?.length ? (
                    <p>
                      信号：
                      {proof.signal_groups
                        .map(
                          (group) =>
                            ({
                              ua_os: 'UA 系统差异',
                              ttl_path: 'TTL 路径差异',
                              tcp_stack: 'TCP 网络连接差异',
                              tls_stack: 'TLS 特征差异',
                              dhcp_stack: 'DHCP 特征差异',
                              router_identity: '路由器身份识别',
                              vendor_gateway_identity: '网关厂商特征',
                              ieee1905_association: '路由器下挂多终端关联',
                              coexisting_device_models: '多型号设备共现',
                              device_model: '终端型号',
                              confirmed_same_exit_endpoints: '同账号已确认终端',
                            })[group] ?? group,
                        )
                        .join('、')}
                    </p>
                  ) : null}
                  <p>{proof.reasons.map((reason) => reasonNames[reason] ?? reason).join('、')}</p>
                  {(proof.rule_version || proof.config_version || proof.records?.length) ? (
                    <details className="shared-trace-tech-details">
                      <summary>技术明细与原始事件（{proof.records?.length ?? 0} 条）</summary>
                      <div className="shared-trace-tech-body">
                        {proof.rule_version && <span>规则版本：{proof.rule_version}</span>}
                        {proof.config_version && <span>来源配置：{proof.config_version}</span>}
                        {(proof.records ?? []).slice(0, 10).map((record, index) =>
                          record.event_id ? (
                            <Link
                              key={`${record.source}-${record.event_id}`}
                              className="shared-trace-tech-link"
                              to={`/events/${encodeURIComponent(record.event_id)}`}
                            >
                              原始事件 #{index + 1}
                            </Link>
                          ) : null,
                        )}
                      </div>
                    </details>
                  ) : null}
                </div>
              ))}
            </div>
          ))}
        </Card>
      )}
      <Card title="执行摘要">
        {licenseBlocked && (
          <Typography.Paragraph type="warning">
            系统尚未激活有效授权：策略配置与历史记录正常保留，自动下线、封禁与通知处置已暂停。
          </Typography.Paragraph>
        )}
        {executions.data && (
          <Typography.Paragraph>
            当前记录 {executions.data.items.length} 条
          </Typography.Paragraph>
        )}
        <details onToggle={(event) => setShowExecutions(event.currentTarget.open)}>
          <summary>查看策略执行与审批记录</summary>
          {showExecutions && <PolicyExecutions />}
        </details>
      </Card>
      {editing && (
        <PolicyStrategyEditor
          policy={editing}
          creating={creating}
          directory={directory.data}
          directoryError={directory.isError ? String(directory.error) : undefined}
          directoryLoading={directory.isFetching}
          onRetryDirectory={() => void directory.refetch()}
          connectors={connectors.data?.items ?? EMPTY_CONNECTORS}
          saving={save.isPending}
          onCancel={() => setEditing(null)}
          onSave={(policy) => save.mutate(policy)}
        />
      )}
      <SharedScoringConfigDrawer
        open={scoringDrawerOpen}
        onClose={() => setScoringDrawerOpen(false)}
      />
    </main>
  )
}
