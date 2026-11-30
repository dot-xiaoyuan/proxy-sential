import { useMemo } from 'react'
import { useLocation } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Descriptions, Space, Tag, Timeline, Typography } from 'antd'
import { request } from '../../shared/api/client'
import { useSession } from '../../shared/api/queries'
import { can } from '../../shared/auth/permissions'
import { policiesAPI } from '../policies/api'
import { evidenceReviewReason } from '../../shared/evidenceReview'
import { detailPath } from '../../shared/routing/returnTo'
import {
  AppDetailDrawer,
  AppErrorAlert,
  AppLoadingState,
  formatDateTime,
} from '../../shared/ui'
import { statusText } from '../../shared/ui/status'
import type { EnforcementAction, SharedPolicyDecision } from '../../shared/api/types'
import {
  behaviorSignals,
  routerProfileLabel,
  type SharedBehavior,
  type SharedBehaviorDetail,
} from '../../pages/sharedAccessShared'
import { sharedPolicyLabel, sharedReason } from './sharedPolicyLabels'

const actionTypeLabels: Record<string, string> = {
  notify: '消息提醒',
  reminder: '消息提醒',
  disconnect: '强制下线',
  'session.disconnect': '强制下线',
  rate_limit: '带宽限速',
  throttle: '带宽限速',
  block: '封禁账号',
  ban: '封禁账号',
  disable_account: '封禁账号',
  quarantine: '隔离管控',
  behavior_report: '行为上报',
  report: '行为上报',
  record_only: '仅记录',
  observe: '仅记录观察',
}

export function formatActionTypeLabel(value?: string): string {
  if (!value) return '仅记录'
  return actionTypeLabels[value] ?? value
}

export function formatDurationText(from?: string, to?: string): string {
  if (!from || !to) return ''
  const ms = Date.parse(to) - Date.parse(from)
  if (!Number.isFinite(ms) || ms < 0) return ''
  const totalSeconds = Math.round(ms / 1000)
  if (totalSeconds < 60) return `${totalSeconds} 秒`
  const minutes = Math.floor(totalSeconds / 60)
  const remainSeconds = totalSeconds % 60
  if (minutes < 60) {
    return remainSeconds > 0 ? `${minutes} 分 ${remainSeconds} 秒` : `${minutes} 分钟`
  }
  const hours = Math.floor(minutes / 60)
  const remainMinutes = minutes % 60
  return remainMinutes > 0 ? `${hours} 小时 ${remainMinutes} 分` : `${hours} 小时`
}

const deviceTypeLabels: Record<string, string> = {
  router: '路由器',
  mobile: '手机',
  phone: '手机',
  pc: '电脑',
  desktop: '台式机',
  laptop: '笔记本',
  tablet: '平板',
  printer: '打印机',
  ap: '无线 AP',
  camera: '摄像头',
  iot: '物联网设备',
  server: '服务器',
}

export function formatDeviceDisplayName(device: {
  brand?: string
  model?: string
  os_family?: string
  device_type?: string
}): string {
  const parts = [device.brand, device.model].filter(Boolean)
  if (parts.length > 0) return parts.join(' ')
  const typeLabel = device.device_type
    ? (deviceTypeLabels[device.device_type.toLowerCase()] ?? device.device_type)
    : ''
  return [device.os_family, typeLabel].filter(Boolean).join(' ')
}

export function routerSummaryInfo(router?: SharedBehavior['router']): {
  label: string
  color: string
  detail: string
} {
  if (!router) return { label: '', color: 'default', detail: '' }
  const detail = [router.brand, router.model].filter(Boolean).join(' ')
  if (router.status === 'confirmed' || router.status === 'verified') {
    return { label: '确认路由', color: 'red', detail }
  }
  if (router.status === 'likely' || router.status === 'candidate' || (router.confidence ?? 0) > 0) {
    return { label: '疑似路由', color: 'orange', detail }
  }
  return { label: '', color: 'default', detail }
}

type SharedTraceDrawerProps = {
  open: boolean
  onClose: () => void
  observation?: SharedBehavior | null
  decision?: SharedPolicyDecision | null
  hasPrev?: boolean
  hasNext?: boolean
  onPrev?: () => void
  onNext?: () => void
}

export function SharedTraceDrawer({
  open,
  onClose,
  observation,
  decision,
  hasPrev,
  hasNext,
  onPrev,
  onNext,
}: SharedTraceDrawerProps) {
  const session = useSession()
  const location = useLocation()
  const canReadCases = can(session.data, 'cases:read')
  const canReadPolicies = can(session.data, 'policies:read')
  const canReadActions = can(session.data, 'actions:read')
  const observationId = observation?.observation_id || decision?.observation_id || ''

  const policiesQuery = useQuery({
    queryKey: ['policies'],
    queryFn: () => policiesAPI.list(),
    enabled: open && can(session.data, 'policies:read'),
    staleTime: 60_000,
  })
  const policyNameMap = useMemo(() => {
    const map = new Map<string, string>()
    for (const item of policiesQuery.data?.items ?? []) {
      if (item.policy_id && item.name) map.set(item.policy_id, item.name)
    }
    return map
  }, [policiesQuery.data])

  const detailQuery = useQuery({
    queryKey: ['shared-trace-observation', observationId],
    queryFn: () =>
      request<SharedBehaviorDetail>(
        `/shared-access/observations/${encodeURIComponent(observationId)}`,
      ),
    enabled: open && Boolean(observationId) && canReadCases,
    staleTime: 15_000,
  })

  const decisionsQuery = useQuery({
    queryKey: ['shared-trace-decisions', observationId],
    queryFn: () =>
      request<{ items: SharedPolicyDecision[] }>(
        `/policy-decisions?trigger=shared_access&observation_id=${encodeURIComponent(observationId)}&limit=10`,
      ),
    enabled: open && Boolean(observationId) && !decision && canReadPolicies,
    staleTime: 15_000,
  })

  const activeObservation = detailQuery.data ?? observation ?? null
  const decisions = useMemo(() => {
    const list: SharedPolicyDecision[] = []
    if (decision) list.push(decision)
    for (const item of decisionsQuery.data?.items ?? []) {
      if (!list.some((existing) => existing.decision_id === item.decision_id)) {
        list.push(item)
      }
    }
    return list.sort((a, b) => Date.parse(a.evaluated_at) - Date.parse(b.evaluated_at))
  }, [decision, decisionsQuery.data])

  const primaryDecision = decision ?? decisions[decisions.length - 1] ?? null
  const subjectAccount = activeObservation?.account_id || primaryDecision?.account_id || ''
  const subjectIp = activeObservation?.ip || primaryDecision?.ip || ''

  const actionsQuery = useQuery({
    queryKey: ['shared-trace-actions', subjectAccount, subjectIp, observationId],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: '20' })
      if (subjectAccount) qs.set('subject_id', subjectAccount)
      else if (subjectIp) qs.set('subject_id', subjectIp)
      return request<{ items: EnforcementAction[] }>(`/actions?${qs.toString()}`)
    },
    enabled: open && Boolean(subjectAccount || subjectIp) && canReadActions,
    staleTime: 15_000,
  })

  const matchedActions = useMemo(() => {
    const all = actionsQuery.data?.items ?? []
    const decisionIds = new Set(decisions.map((d) => d.decision_id))
    return all
      .filter((a) => {
        if (activeObservation?.action_id && a.action_id === activeObservation.action_id) return true
        const params = a.policy_parameters as Record<string, unknown> | undefined
        const actionObsId = typeof params?.observation_id === 'string' ? params.observation_id : ''
        const actionDecId = typeof params?.decision_id === 'string' ? params.decision_id : ''
        if (observationId && actionObsId === observationId) return true
        if (actionDecId && decisionIds.has(actionDecId)) return true
        return false
      })
      .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at))
  }, [actionsQuery.data, activeObservation?.action_id, decisions, observationId])

  const knownDevices = useMemo(
    () => activeObservation?.known_devices ?? [],
    [activeObservation?.known_devices],
  )
  const deviceCount = Math.max(
    knownDevices.length,
    activeObservation?.known_device_count ?? 0,
    activeObservation?.device_lower_bound ?? 0,
    primaryDecision?.evidence?.device_lower_bound ?? 0,
  )

  const startAt =
    activeObservation?.first_seen ||
    activeObservation?.window_start ||
    primaryDecision?.evidence?.from ||
    ''
  const endAt =
    activeObservation?.last_seen ||
    activeObservation?.window_end ||
    primaryDecision?.evidence?.to ||
    ''
  const durationText = formatDurationText(startAt, endAt)
  const routerInfo = routerSummaryInfo(activeObservation?.router)
  const hasRouterAuth =
    activeObservation?.confirmation_basis === 'authenticated_router' ||
    Boolean(primaryDecision?.evidence?.authenticated_router)

  const timelineItems = useMemo(() => {
    const events: {
      key: string
      time: string
      color: 'blue' | 'orange' | 'green' | 'red' | 'gray'
      title: string
      description?: string
    }[] = []

    if (startAt) {
      const names = knownDevices
        .slice(0, 3)
        .map((d) => formatDeviceDisplayName(d))
        .filter(Boolean)
      const extraCount = knownDevices.length > 3 ? ` 等 ${knownDevices.length} 台` : ''
      events.push({
        key: 'first-seen',
        time: startAt,
        color: 'blue',
        title: '首次发现共享行为',
        description:
          names.length > 0
            ? `检测到多台设备共用同一出口：${names.join('、')}${extraCount}`
            : deviceCount > 1
              ? `检测到至少 ${deviceCount} 台设备共用同一出口`
              : '检测到出口存在共享上网特征',
      })
    }

    if (hasRouterAuth || routerInfo.label) {
      events.push({
        key: 'router',
        time: activeObservation?.window_start || startAt || endAt,
        color: routerInfo.color === 'red' || hasRouterAuth ? 'red' : 'orange',
        title: hasRouterAuth
          ? '确认出口接入路由器'
          : `${routerInfo.label}${routerInfo.detail ? `：${routerInfo.detail}` : ''}`,
        description: activeObservation?.router
          ? routerProfileLabel(activeObservation.router, true)
          : undefined,
      })
    }

    if (endAt && endAt !== startAt) {
      events.push({
        key: 'sustained',
        time: endAt,
        color: 'blue',
        title: durationText ? `共享行为持续（已持续 ${durationText}）` : '最近一次共享观测',
        description:
          deviceCount > 1 ? `窗口内共确认至少 ${deviceCount} 台设备同时在线使用` : undefined,
      })
    }

    for (const dec of decisions) {
      const elapsedAfterStart = formatDurationText(startAt || dec.evidence?.from, dec.evaluated_at)
      const policyName =
        (dec.policy_id ? policyNameMap.get(dec.policy_id) : undefined) ||
        sharedPolicyLabel(dec.policy_id)
      if (dec.result === 'whitelist_suppressed') {
        events.push({
          key: `dec-${dec.decision_id}`,
          time: dec.evaluated_at,
          color: 'gray',
          title: `命中白名单豁免（${policyName}）`,
          description: '账号或出口在有效白名单内，系统已自动跳过打击动作',
        })
      } else if (dec.result === 'matched') {
        const triggerPrefix = elapsedAfterStart ? `满足共享条件持续 ${elapsedAfterStart} 后，` : ''
        events.push({
          key: `dec-${dec.decision_id}`,
          time: dec.evaluated_at,
          color: 'orange',
          title: `命中策略《${policyName}》`,
          description: `${triggerPrefix}计划执行动作：${formatActionTypeLabel(dec.planned_action)}（${dec.delivery_status === 'record_only' ? '仅记录、未执行' : '未下发'}）`,
        })
      } else if (dec.result === 'insufficient') {
        events.push({
          key: `dec-${dec.decision_id}`,
          time: dec.evaluated_at,
          color: 'gray',
          title: `策略评估未触发打击（${policyName}）`,
          description: dec.reasons?.[0] ? sharedReason(dec.reasons[0]) : '未满足自动打击条件',
        })
      } else if (dec.result === 'expired') {
        events.push({
          key: `dec-${dec.decision_id}`,
          time: dec.evaluated_at,
          color: 'gray',
          title: `共享窗口已结束（${policyName}）`,
          description: '历史证据留档，未执行新增打击',
        })
      }
    }

    for (const act of matchedActions) {
      const isRecordOnly =
        act.mode === 'shadow' || act.mode === 'record_only' || act.status === 'recorded'
      const params = act.policy_parameters as Record<string, unknown> | undefined
      const rateKbps = typeof params?.rate_kbps === 'number' ? params.rate_kbps : 0
      const durSec = typeof params?.duration_seconds === 'number' ? params.duration_seconds : 0
      const detailExtras: string[] = []
      if (rateKbps > 0) {
        detailExtras.push(rateKbps >= 1024 ? `限速 ${(rateKbps / 1024).toFixed(rateKbps % 1024 === 0 ? 0 : 1)} Mbps` : `限速 ${rateKbps} Kbps`)
      }
      if (durSec > 0) {
        detailExtras.push(
          durSec >= 3600
            ? `时长 ${Math.round(durSec / 3600)} 小时`
            : durSec >= 60
              ? `时长 ${Math.round(durSec / 60)} 分钟`
              : `时长 ${durSec} 秒`,
        )
      }
      const extraText = detailExtras.length ? `（${detailExtras.join('，')}）` : ''
      events.push({
        key: `act-${act.action_id}`,
        time: act.created_at,
        color:
          act.status === 'failed'
            ? 'red'
            : act.status === 'executed' || act.status === 'completed' || act.status === 'succeeded'
              ? 'green'
              : 'blue',
        title: `触发打击动作：${formatActionTypeLabel(act.action_type)}${extraText}`,
        description: isRecordOnly
          ? '当前处于观察模式：已生成仅记录处置单，未向网络设备真实下发'
          : `执行状态：${statusText(act.status)}${act.cooldown_until ? ` · 冷却至 ${formatDateTime(act.cooldown_until)}` : ''}`,
      })
    }

    return events.sort((a, b) => Date.parse(a.time || '0') - Date.parse(b.time || '0'))
  }, [
    startAt,
    endAt,
    durationText,
    knownDevices,
    deviceCount,
    hasRouterAuth,
    routerInfo,
    activeObservation?.router,
    activeObservation?.window_start,
    decisions,
    matchedActions,
    policyNameMap,
  ])

  const detailHref =
    observationId && canReadCases
      ? detailPath(
          `/shared-access/observations/${encodeURIComponent(observationId)}`,
          `${location.pathname}${location.search}`,
        )
      : undefined
  const latestAction = matchedActions[matchedActions.length - 1]
  const latestActionSummary = latestAction
    ? latestAction.mode === 'shadow' ||
      latestAction.mode === 'record_only' ||
      latestAction.status === 'recorded'
      ? `${formatActionTypeLabel(latestAction.action_type)}（仅记录、未执行）`
      : `${formatActionTypeLabel(latestAction.action_type)}（${statusText(latestAction.status)}）`
    : ''

  return (
    <AppDetailDrawer
      open={open}
      onClose={onClose}
      title={subjectAccount ? `${subjectAccount} · 共享与打击追溯` : `${subjectIp} · 共享与打击追溯`}
      subtitle={[subjectIp, durationText ? `共享持续 ${durationText}` : ''].filter(Boolean).join(' · ')}
      badges={
        <Space wrap size={[6, 6]}>
          {(hasRouterAuth || routerInfo.label) && (
            <Tag color={hasRouterAuth || routerInfo.color === 'red' ? 'red' : 'orange'}>
              {hasRouterAuth ? '确认路由' : routerInfo.label}
              {routerInfo.detail ? ` · ${routerInfo.detail}` : ''}
            </Tag>
          )}
          {deviceCount > 0 && <Tag color="blue">{deviceCount} 台设备</Tag>}
          {primaryDecision?.result === 'matched' && <Tag color="gold">已命中策略 · 仅记录</Tag>}
          {primaryDecision?.result === 'whitelist_suppressed' && <Tag>白名单豁免</Tag>}
        </Space>
      }
      detailHref={detailHref}
      hasPrev={hasPrev}
      hasNext={hasNext}
      onPrev={onPrev}
      onNext={onNext}
    >
      {detailQuery.isLoading && !activeObservation ? (
        <AppLoadingState rows={5} />
      ) : (
        <div className="shared-trace-body">
          {(detailQuery.isError || decisionsQuery.isError || actionsQuery.isError) && (
            <AppErrorAlert
              title={
                detailQuery.isError
                  ? '共享证据详情读取失败，以下仅展示已加载信息'
                  : decisionsQuery.isError
                    ? '策略命中记录读取失败，策略与打击结论可能不完整'
                    : '处置动作明细读取失败，动作时间线可能不完整'
              }
            />
          )}
          <section className="shared-trace-summary-grid">
            <div className="shared-trace-summary-card">
              <span className="shared-trace-summary-label">是否接路由器</span>
              <strong className="shared-trace-summary-value">
                {detailQuery.isError && !activeObservation
                  ? '证据读取失败'
                  : hasRouterAuth
                    ? `确认接入路由器${routerInfo.detail ? `（${routerInfo.detail}）` : ''}`
                    : routerInfo.label
                      ? `${routerInfo.label}${routerInfo.detail ? `（${routerInfo.detail}）` : ''}`
                      : '暂未发现路由器特征'}
              </strong>
            </div>
            <div className="shared-trace-summary-card">
              <span className="shared-trace-summary-label">共享设备数</span>
              <strong className="shared-trace-summary-value">
                {deviceCount > 0 ? `${deviceCount} 台设备` : '多设备特征'}
              </strong>
            </div>
            <div className="shared-trace-summary-card">
              <span className="shared-trace-summary-label">策略与打击结果</span>
              <strong className="shared-trace-summary-value">
                {decisionsQuery.isError && !primaryDecision
                  ? '策略记录读取失败'
                  : primaryDecision?.result === 'whitelist_suppressed'
                    ? '白名单豁免（未打击）'
                    : primaryDecision?.result === 'matched'
                      ? `${formatActionTypeLabel(primaryDecision.planned_action)}（仅记录、未执行）`
                      : latestActionSummary || '仅观察记录，未触发打击'}
              </strong>
            </div>
          </section>

          <section className="app-detail-section">
            <h3 className="app-detail-section-title">共享与打击时间线</h3>
            {timelineItems.length > 0 ? (
              <Timeline
                className="shared-trace-timeline"
                items={timelineItems.map((item) => ({
                  key: item.key,
                  color: item.color,
                  content: (
                    <div className="shared-trace-timeline-node">
                      <div className="shared-trace-timeline-head">
                        <strong>{item.title}</strong>
                        <span className="shared-access-muted">{formatDateTime(item.time)}</span>
                      </div>
                      {item.description && (
                        <Typography.Text type="secondary" className="shared-trace-timeline-desc">
                          {item.description}
                        </Typography.Text>
                      )}
                    </div>
                  ),
                }))}
              />
            ) : (
              <Typography.Text type="secondary">暂无时间线记录</Typography.Text>
            )}
          </section>

          <section className="app-detail-section">
            <h3 className="app-detail-section-title">
              共享设备清单{knownDevices.length > 0 ? `（${knownDevices.length} 台）` : ''}
            </h3>
            {knownDevices.length > 0 ? (
              <div className="shared-trace-device-list">
                {knownDevices.map((device) => (
                  <div className="shared-trace-device-card" key={device.identity_id}>
                    <div className="shared-trace-device-head">
                      <strong>{formatDeviceDisplayName(device) || '网络终端'}</strong>
                      <Space wrap size={[4, 4]}>
                        {device.os_family && <Tag>{device.os_family}</Tag>}
                        {device.device_type && (
                          <Tag color="blue">
                            {deviceTypeLabels[device.device_type.toLowerCase()] ??
                              device.device_type}
                          </Tag>
                        )}
                      </Space>
                    </div>
                    <div className="shared-trace-device-meta">
                      <span>首次发现：{formatDateTime(device.first_seen)}</span>
                      <span>最近活跃：{formatDateTime(device.last_seen)}</span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <Typography.Text type="secondary">
                {deviceCount > 1
                  ? `已通过流量特征确认至少 ${deviceCount} 台设备共用同一出口，当前暂无细分型号明细。`
                  : '当前暂无细分设备型号明细。'}
              </Typography.Text>
            )}
          </section>

          <details className="shared-trace-tech-details">
            <summary>技术明细（供开发/排障展开）</summary>
            <Descriptions size="small" column={1} className="shared-trace-tech-desc">
              {observationId && (
                <Descriptions.Item label="观察 ID">
                  <span className="mono wrap-text">{observationId}</span>
                </Descriptions.Item>
              )}
              {primaryDecision?.decision_id && (
                <Descriptions.Item label="策略评估 ID">
                  <span className="mono wrap-text">{primaryDecision.decision_id}</span>
                </Descriptions.Item>
              )}
              {primaryDecision?.evidence_version && (
                <Descriptions.Item label="证据版本">
                  <span className="mono wrap-text">{primaryDecision.evidence_version}</span>
                </Descriptions.Item>
              )}
              {primaryDecision?.evidence_review_reason && (
                <Descriptions.Item label="历史核验原因">
                  {evidenceReviewReason(primaryDecision.evidence_review_reason)}
                </Descriptions.Item>
              )}
              {activeObservation?.rule_version && (
                <Descriptions.Item label="规则版本">{activeObservation.rule_version}</Descriptions.Item>
              )}
              {activeObservation?.coverage_state && (
                <Descriptions.Item label="采集覆盖状态">
                  {activeObservation.coverage_state}
                </Descriptions.Item>
              )}
              {(activeObservation?.signal_groups?.length ?? 0) > 0 && (
                <Descriptions.Item label="命中信号">
                  <Space wrap size={[4, 4]}>
                    {activeObservation!.signal_groups.map((sig) => (
                      <Tag key={sig}>{behaviorSignals[sig] || sig}</Tag>
                    ))}
                  </Space>
                </Descriptions.Item>
              )}
              {(activeObservation?.reasons?.length ?? 0) > 0 && (
                <Descriptions.Item label="内部原因">
                  {activeObservation!.reasons.map((r) => sharedReason(r)).join('；')}
                </Descriptions.Item>
              )}
            </Descriptions>
          </details>
        </div>
      )}
    </AppDetailDrawer>
  )
}
