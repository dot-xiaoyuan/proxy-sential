import { useMemo } from 'react'
import { useLocation } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { App as AntApp, Button, Descriptions, Popconfirm, Space, Tag, Timeline, Typography } from 'antd'
import { api, request } from '../../shared/api/client'
import type { components } from '../../shared/api/generated'
import { useSession } from '../../shared/api/queries'
import { sharedQueryKeys } from '../../shared/api/sharedQueryKeys'
import { can } from '../../shared/auth/permissions'
import { policiesAPI } from '../policies/api'
import { evidenceReviewReason } from '../../shared/evidenceReview'
import { detailPath } from '../../shared/routing/returnTo'
import { isRouterConfirmationBasis } from '../../shared/sharedAccessBasis'
import {
  AppDetailDrawer,
  AppErrorAlert,
  AppLoadingState,
  ConfidenceBadge,
  DeviceTypeChips,
  formatDateTime,
} from '../../shared/ui'
import { statusColor, statusText } from '../../shared/ui/status'
import { summarizeDeviceTypes } from '../../entities/device/deviceTypeLabels'
import type { EnforcementAction, SharedPolicyDecision } from '../../shared/api/types'
import {
  behaviorSignals,
  coverageLabels,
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

export function LatestPolicyActionCell({
  policyId,
  decisionResult,
  actionType,
  actionStatus,
  actionMode,
  actionAt,
  whitelistMatch,
}: {
  policyId?: string
  decisionResult?: string
  actionType?: string
  actionStatus?: string
  actionMode?: string
  actionAt?: string
  whitelistMatch?: unknown
}) {
  if (whitelistMatch || decisionResult === 'whitelist_suppressed') {
    return (
      <div className="ps-enforcement-cell">
        <Tag>白名单豁免</Tag>
        <span className="ps-enforcement-meta">已跳过自动处置</span>
      </div>
    )
  }
  const hasAction = Boolean(actionType || decisionResult === 'matched')
  if (!hasAction) {
    if (decisionResult === 'insufficient') {
      return (
        <div className="ps-enforcement-cell">
          <Tag>暂未触发打击</Tag>
          <span className="ps-enforcement-meta">仅观察记录</span>
        </div>
      )
    }
    if (decisionResult === 'expired') {
      return (
        <div className="ps-enforcement-cell">
          <Tag>窗口已结束</Tag>
          <span className="ps-enforcement-meta">历史归档</span>
        </div>
      )
    }
    return (
      <div className="ps-enforcement-cell">
        <Tag>未命中策略</Tag>
      </div>
    )
  }
  const isRecordOnly =
    actionMode === 'record_only' ||
    actionMode === 'shadow' ||
    actionStatus === 'record_only' ||
    actionStatus === 'recorded' ||
    !actionStatus
  const actionLabel = formatActionTypeLabel(actionType || 'record_only')
  const policyLabel = policyId ? sharedPolicyLabel(policyId) : ''
  const color =
    actionStatus === 'failed' || actionStatus === 'blocked'
      ? 'red'
      : isRecordOnly
        ? 'gold'
        : 'green'
  return (
    <div className="ps-enforcement-cell">
      <Tag color={color}>
        {actionLabel}
        {isRecordOnly ? ' · 仅记录' : ` · ${statusText(actionStatus)}`}
      </Tag>
      <span className="ps-enforcement-meta">
        {isRecordOnly ? '观察模式、未下发设备' : '已下发'}
        {policyLabel ? ` · ${policyLabel}` : ''}
        {actionAt ? ` · ${formatDateTime(actionAt)}` : ''}
      </span>
    </div>
  )
}

export type SharedTimelineEvent = {
  key: string
  time: string
  color: 'blue' | 'orange' | 'green' | 'red' | 'gray'
  stage: string
  title: string
  description?: string
}

export function useSharedTraceData({
  open,
  observationId,
  observation,
  decision,
  extraEvents,
  skipDetailFetch = false,
}: {
  open: boolean
  observationId: string
  observation?: SharedBehavior | null
  decision?: SharedPolicyDecision | null
  extraEvents?: SharedTimelineEvent[]
  /** 调用方已持有同一 observationId 详情查询时设为 true，避免重复拉取详情接口。 */
  skipDetailFetch?: boolean
}) {
  const session = useSession()
  const canReadCases = can(session.data, 'cases:read')
  const canReadPolicies = can(session.data, 'policies:read')
  const canReadActions = can(session.data, 'actions:read')

  const policiesQuery = useQuery({
    queryKey: ['policies'],
    queryFn: ({ signal }) => policiesAPI.list(signal),
    enabled: open && canReadPolicies,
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
    queryKey: sharedQueryKeys.sharedObservationDetail(observationId),
    queryFn: ({ signal }) =>
      request<SharedBehaviorDetail>(
        `/shared-access/observations/${encodeURIComponent(observationId)}`,
        { signal },
      ),
    enabled: !skipDetailFetch && open && Boolean(observationId) && canReadCases,
    staleTime: 15_000,
  })

  const decisionsQuery = useQuery({
    queryKey: ['shared-trace-decisions', observationId],
    queryFn: ({ signal }) =>
      request<{ items: SharedPolicyDecision[] }>(
        `/policy-decisions?trigger=shared_access&observation_id=${encodeURIComponent(observationId)}&limit=10`,
        { signal },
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
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams({ limit: '20' })
      if (subjectAccount) qs.set('subject_id', subjectAccount)
      else if (subjectIp) qs.set('subject_id', subjectIp)
      return request<{ items: EnforcementAction[] }>(`/actions?${qs.toString()}`, { signal })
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
    isRouterConfirmationBasis(activeObservation?.confirmation_basis) ||
    Boolean(primaryDecision?.evidence?.authenticated_router) ||
    isRouterConfirmationBasis(primaryDecision?.attribution?.confirmation_basis) ||
    isRouterConfirmationBasis(primaryDecision?.evidence?.persistent_nat_proof?.basis)

  const timelineItems = useMemo(() => {
    const events: SharedTimelineEvent[] = [...(extraEvents ?? [])]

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
        stage: '发现阶段',
        title: '首次发现共享行为',
        description:
          names.length > 0
            ? `检测到多台设备共享接入：${names.join('、')}${extraCount}`
            : deviceCount > 1
              ? `检测到至少 ${deviceCount} 台设备共享接入`
              : '检测到共享上网特征',
      })
    }

    if (hasRouterAuth || routerInfo.label) {
      events.push({
        key: 'router',
        time: activeObservation?.window_start || startAt || endAt,
        color: routerInfo.color === 'red' || hasRouterAuth ? 'red' : 'orange',
        stage: '设备定性',
        title: hasRouterAuth
          ? '确认终端接入路由器'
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
        stage: '持续观测',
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
          stage: '白名单',
          title: `命中白名单豁免（${policyName}）`,
          description: '账号或接入地址在有效白名单内，系统已自动跳过打击动作',
        })
      } else if (dec.result === 'matched') {
        const triggerPrefix = elapsedAfterStart ? `满足共享条件持续 ${elapsedAfterStart} 后，` : ''
        events.push({
          key: `dec-${dec.decision_id}`,
          time: dec.evaluated_at,
          color: 'orange',
          stage: '策略命中',
          title: `命中策略《${policyName}》`,
          description: `${triggerPrefix}计划动作：${formatActionTypeLabel(dec.planned_action)}（${dec.delivery_status === 'record_only' ? '仅记录、未执行' : '未下发'}）`,
        })
      } else if (dec.result === 'insufficient') {
        events.push({
          key: `dec-${dec.decision_id}`,
          time: dec.evaluated_at,
          color: 'gray',
          stage: '策略评估',
          title: `策略评估未触发打击（${policyName}）`,
          description: dec.reasons?.[0] ? sharedReason(dec.reasons[0]) : '未满足自动打击条件',
        })
      } else if (dec.result === 'expired') {
        events.push({
          key: `dec-${dec.decision_id}`,
          time: dec.evaluated_at,
          color: 'gray',
          stage: '窗口结束',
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
        detailExtras.push(
          rateKbps >= 1024
            ? `限速 ${(rateKbps / 1024).toFixed(rateKbps % 1024 === 0 ? 0 : 1)} Mbps`
            : `限速 ${rateKbps} Kbps`,
        )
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
        stage: isRecordOnly ? '仅记录动作' : '打击动作',
        title: `触发打击动作：${formatActionTypeLabel(act.action_type)}${extraText}`,
        description: isRecordOnly
          ? '当前处于观察模式：已生成仅记录处置单，未向网络设备真实下发'
          : `执行状态：${statusText(act.status)}${act.cooldown_until ? ` · 冷却至 ${formatDateTime(act.cooldown_until)}` : ''}`,
      })
    }

    return events.sort((a, b) => Date.parse(a.time || '0') - Date.parse(b.time || '0'))
  }, [
    extraEvents,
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

  const latestAction = matchedActions[matchedActions.length - 1]
  const latestActionSummary = latestAction
    ? latestAction.mode === 'shadow' ||
      latestAction.mode === 'record_only' ||
      latestAction.status === 'recorded'
      ? `${formatActionTypeLabel(latestAction.action_type)}（仅记录、未执行）`
      : `${formatActionTypeLabel(latestAction.action_type)}（${statusText(latestAction.status)}）`
    : activeObservation?.latest_action_type
      ? `${formatActionTypeLabel(activeObservation.latest_action_type)}（${activeObservation.latest_action_mode === 'record_only' || activeObservation.latest_action_mode === 'shadow' || !activeObservation.latest_action_status ? '仅记录、未执行' : statusText(activeObservation.latest_action_status)}）`
      : ''

  return {
    canReadCases,
    detailQuery,
    decisionsQuery,
    actionsQuery,
    activeObservation,
    primaryDecision,
    matchedActions,
    knownDevices,
    deviceCount,
    subjectAccount,
    subjectIp,
    startAt,
    endAt,
    durationText,
    routerInfo,
    hasRouterAuth,
    timelineItems,
    latestActionSummary,
  }
}

export function SharedTimelineList({ items }: { items: SharedTimelineEvent[] }) {
  if (items.length === 0) {
    return <Typography.Text type="secondary">暂无时间线记录</Typography.Text>
  }
  return (
    <Timeline
      className="shared-trace-timeline"
      items={items.map((item) => ({
        key: item.key,
        color: item.color,
        content: (
          <div className="shared-trace-timeline-node">
            <div className="shared-trace-timeline-head">
              <Space wrap size={[6, 4]}>
                <Tag
                  color={
                    item.color === 'red'
                      ? 'red'
                      : item.color === 'orange'
                        ? 'gold'
                        : item.color === 'green'
                          ? 'green'
                          : item.color === 'blue'
                            ? 'blue'
                            : 'default'
                  }
                >
                  {item.stage}
                </Tag>
                <strong>{item.title}</strong>
              </Space>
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
  )
}

type OutboxRow = components['schemas']['BehaviorReportOutboxRow']

type SharedTraceDrawerProps = {
  open: boolean
  onClose: () => void
  observationId?: string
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
  observationId: explicitObservationId,
  observation,
  decision,
  hasPrev,
  hasNext,
  onPrev,
  onNext,
}: SharedTraceDrawerProps) {
  const location = useLocation()
  const session = useSession()
  const { message } = AntApp.useApp()
  const observationId =
    explicitObservationId || observation?.observation_id || decision?.observation_id || ''
  const trace = useSharedTraceData({ open, observationId, observation, decision })
  const {
    canReadCases,
    detailQuery,
    decisionsQuery,
    actionsQuery,
    activeObservation,
    primaryDecision,
    matchedActions,
    knownDevices,
    deviceCount,
    subjectAccount,
    subjectIp,
    durationText,
    routerInfo,
    hasRouterAuth,
    timelineItems,
    latestActionSummary,
  } = trace

  const canRevoke = can(session.data, 'actions:revoke')
  const canReadBehaviorReports =
    can(session.data, 'behavior-reports:read') || can(session.data, 'behavior-reports:manage')

  const revokeMutation = useMutation({
    mutationFn: (actionId: string) => api.revokeAction(actionId),
    onSuccess: () => {
      void message.success('撤销请求已提交')
      void actionsQuery.refetch()
    },
    onError: (error: Error) => {
      void message.error(error.message || '撤销请求提交失败')
    },
  })

  // 固定拉取最近 50 条上报流水，抽屉切行直接复用缓存，不再重复请求同一接口。
  const outboxQuery = useQuery({
    queryKey: sharedQueryKeys.behaviorReportsOutboxRecent,
    queryFn: ({ signal }) =>
      request<{ items: OutboxRow[] }>('/behavior-reports/outbox?seek=1&limit=50', { signal }),
    enabled: open && canReadBehaviorReports && Boolean(observationId || subjectAccount),
    staleTime: 30_000,
  })

  const matchedOutbox = useMemo(() => {
    const rows = outboxQuery.data?.items ?? []
    return rows.filter(
      (row) =>
        (observationId && row.observation_id === observationId) ||
        (subjectAccount && row.account_id === subjectAccount),
    )
  }, [outboxQuery.data, observationId, subjectAccount])

  const revocableActions = useMemo(
    () =>
      canRevoke
        ? matchedActions.filter(
            (act) => act.mode !== 'record_only' && act.status === 'succeeded',
          )
        : [],
    [canRevoke, matchedActions],
  )

  const targetDetailId = detailQuery.data?.latest_active_observation_id || observationId
  const baseDetailHref =
    targetDetailId && canReadCases
      ? detailPath(
          `/shared-access/observations/${encodeURIComponent(targetDetailId)}`,
          `${location.pathname}${location.search}`,
        )
      : undefined
  const detailHref = baseDetailHref
    ? detailQuery.data?.current !== false || Boolean(detailQuery.data?.latest_active_observation_id)
      ? `${baseDetailHref}&live=1`
      : baseDetailHref
    : undefined
  const typeSummary = summarizeDeviceTypes(knownDevices)
  const confidenceValue = activeObservation?.confidence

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
              <span className="shared-trace-summary-label">共享置信度</span>
              {confidenceValue !== undefined ? (
                <ConfidenceBadge
                  value={confidenceValue}
                  compact
                  danger={activeObservation?.status === 'confirmed'}
                  showTierLabel
                />
              ) : (
                <strong className="shared-trace-summary-value">规则匹配中</strong>
              )}
            </div>
            <div className="shared-trace-summary-card">
              <span className="shared-trace-summary-label">接入与识别设备类型</span>
              <strong className="shared-trace-summary-value">
                {typeSummary.length > 0
                  ? typeSummary.map((item) => `${item.label}×${item.count}`).join('、')
                  : hasRouterAuth
                    ? `路由器直连认证${routerInfo.detail ? `（${routerInfo.detail}）` : ''}`
                    : routerInfo.label
                      ? `${routerInfo.label}${routerInfo.detail ? `（${routerInfo.detail}）` : ''}`
                      : deviceCount > 0
                        ? `${deviceCount} 台设备`
                        : '多设备上网特征'}
              </strong>
            </div>
            <div className="shared-trace-summary-card">
              <span className="shared-trace-summary-label">策略与打击动作</span>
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

          <section className="app-detail-section" data-guide="shared-trace-timeline">
            <h3 className="app-detail-section-title">共享与打击时间线</h3>
            <SharedTimelineList items={timelineItems} />
            {revocableActions.length > 0 && (
              <div className="shared-trace-revoke-bar">
                {revocableActions.map((act) => (
                  <Popconfirm
                    key={act.action_id}
                    title={`确认撤销该处置动作（${formatActionTypeLabel(act.action_type)}）？`}
                    okText="确认撤销"
                    cancelText="取消"
                    disabled={revokeMutation.isPending}
                    onConfirm={() => revokeMutation.mutate(act.action_id)}
                  >
                    <Button size="small" danger loading={revokeMutation.isPending}>
                      撤销{formatActionTypeLabel(act.action_type)}
                    </Button>
                  </Popconfirm>
                ))}
              </div>
            )}
          </section>

          {matchedOutbox.length > 0 && (
            <section className="app-detail-section">
              <h3 className="app-detail-section-title">
                行为上报流水（{matchedOutbox.length} 条）
              </h3>
              <div className="shared-trace-outbox-list">
                {matchedOutbox.slice(0, 10).map((row) => (
                  <div key={row.report_id} className="shared-trace-outbox-item">
                    <Space wrap size={[6, 4]}>
                      <Tag color={statusColor(row.status)}>{statusText(row.status)}</Tag>
                      <span className="shared-trace-outbox-channel">{row.channel_id}</span>
                      <span className="shared-access-muted">{row.ip}</span>
                    </Space>
                    <span className="shared-access-muted">{formatDateTime(row.occurred_at)}</span>
                  </div>
                ))}
              </div>
            </section>
          )}

          <section className="app-detail-section">
            <h3 className="app-detail-section-title">
              已识别共享设备明细{knownDevices.length > 0 ? `（${knownDevices.length} 台）` : ''}
            </h3>
            <DeviceTypeChips
              mode="detail"
              devices={knownDevices}
              totalCount={deviceCount}
              hasRouterAuth={hasRouterAuth}
              routerDetail={routerInfo.detail}
            />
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
                  {coverageLabels[activeObservation.coverage_state] ??
                    activeObservation.coverage_state}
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
