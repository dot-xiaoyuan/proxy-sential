import { Link } from 'react-router-dom'
import { routerStatusLabels } from '../entities/device/routerLabels'
import { detailPath } from '../shared/routing/returnTo'
import {
  AppErrorAlert,
  AppServerPagination,
  formatDateTime,
  useCursorPagePosition,
  usePaginationMetadata,
  useServerPagination,
} from '../shared/ui'

export type SharedResult = {
  state: string
  reasons: string[]
  signal_groups: string[]
  quantity_known: boolean
  device_lower_bound: number
  confidence: number
  from: string
  to: string
}
export type SharedBehavior = {
  review_reason?: string
  confirmation_basis?: string
  case_id?: string
  action_id?: string
  decision_id?: string
  whitelist_match?: { entry_id: string; reason: string; revision: number }
  current?: boolean
  strong_anchor?: string
  device_lower_bound?: number
  reference_device_count_24h?: number
  observation_id: string
  ip: string
  account_id?: string
  endpoint_id?: string
  status: 'candidate' | 'likely' | 'confirmed'
  confidence: number
  signal_groups: string[]
  reasons: string[]
  conflicts: string[]
  coverage_state: 'verified' | 'partial' | 'unknown'
  first_seen: string
  last_seen: string
  window_start: string
  window_end: string
  rule_version: string
  event_ids: string[]
  router?: {
    assessment_id?: string
    brand?: string
    model?: string
    role?: string
    status?: string
    confidence?: number
  }
  score_components: { signal: string; score: number; explanation: string }[]
  feature_samples: Record<string, Record<string, { count: number; buckets: number[] }>>
  known_device_count: number
  known_device_basis?: string
  known_device_window?: string
  known_devices: {
    identity_id: string
    brand?: string
    model: string
    os_family?: string
    device_type?: string
    observations: number
    first_seen: string
    last_seen: string
  }[]
}
export type SharedBehaviorDetail = SharedBehavior & {
  history: {
    status: SharedBehavior['status']
    confidence: number
    signal_groups: string[]
    coverage_state: SharedBehavior['coverage_state']
    rule_version: string
    observed_at: string
    created_at: string
  }[]
}
export type Review = {
  review_id: string
  account_id: string
  campus_id: string
  access_domain: string
  session_generation: string
  episode: number
  latest_version: number
  latest_result: SharedResult
  coverage_state: string
  last_conclusion?: {
    evidence_version: number
    operator_id: string
    conclusion: string
    reason: string
    created_at: string
  }
}
export type Page<T> = { items: T[]; next_cursor: string }
export type CursorPage<T> = {
  items: T[]
  page: { has_more: boolean; limit: number; next_cursor?: string | null }
}
export type Status = {
  checked_at: string
  identity: {
    connector_id: string
    scope: { campus_id: string; access_domain: string }
    state: string
    blocker: string
    fresh: boolean
    observed_at: string
    record_count: number
  }[]
  collection: { state: string; blocker: string }
  materialization: { state: string; blocker: string }
  policy: { state: string; blocker: string }
  controller: { state: string; blocker: string }
}
export const states: Record<string, string> = {
  partial: '采集覆盖不足',
  expired: '证据已过期',
  processing: '处理中',
  failed: '处理失败',
  waiting: '等待数据',
  evaluated_per_window: '按事件窗口复核',
  healthy: '最近同步成功',
  pending: '等待检查',
  unavailable: '来源不可用',
  stale: '数据过期',
  disabled: '未启用',
  unknown: '尚未验证',
  blocked: '准入阻断',
  basis_present: '有共享候选依据',
  insufficient: '证据不足',
  not_matched: '未发现共享依据',
}
export const blockers: Record<string, string> = {
  shared_evidence_expired: '共享观察证据已过期，等待新数据',
  shared_observation_disabled: '共享观测任务未启用',
  shared_collection_no_data: '尚无共享采集数据',
  shared_collection_stale: '共享采集数据已过期',
  shared_processing_failed: '共享处理失败，待办保留并重试',
  inventory_completeness_unproven: '清单完整性尚未证明',
  capture_coverage_not_verified: '采集覆盖尚未验证',
  materialization_freshness_not_verified: '物化新鲜度尚未验证',
  shared_review_gate_not_verified: '共享复核准入尚未验收',
  manual_action_not_verified: '人工处置尚未验收',
  identity_source_disabled: '身份来源未启用',
  identity_source_stale: '身份来源过期',
}
export const coverageLabels: Record<string, string> = {
  unknown: '尚未验证，禁止处置',
  verified: '完整覆盖已验证',
  insufficient: '证据不足，禁止处置',
}
export const behaviorStates: Record<string, string> = {
  candidate: '共享行为待核验',
  likely: '共享行为待核验',
  confirmed: '已确认共享',
}
export const behaviorSignals: Record<string, string> = {
  ua_os: 'UA 自报系统',
  ttl_path: '网络路径特征不同',
  tcp_stack: 'TCP 特征不同',
  tls_stack: '多种 TLS 指纹',
  dhcp_stack: 'DHCP 特征不同',
  router_identity: '路由器身份依据',
  vendor_gateway_identity: '厂商网关身份已确认',
  confirmed_same_exit_endpoints: '同一出口出现多台终端',
  ieee1905_association: '路由器下挂多台终端',
  coexisting_device_models: '多台设备型号重复出现',
  device_model: '硬件型号',
}
export const currentBehaviorLabel = (item: SharedBehavior) =>
  item.review_reason === '白名单豁免'
    ? '白名单豁免'
    : item.confirmation_basis === 'authenticated_router' && item.status === 'confirmed'
      ? '确认路由器共享'
      : item.status === 'candidate' && item.signal_groups.includes('ieee1905_association')
        ? '多终端接入待核验'
        : item.status === 'confirmed' && item.strong_anchor === 'ieee1905_association'
          ? '已确认多终端共享'
          : behaviorStates[item.status]
export const visibleBehaviorSignal = (item: SharedBehavior, signal: string) =>
  ['ieee1905_association', 'router_identity'].includes(signal) ||
  (!item.signal_groups.includes('ieee1905_association') &&
    ['ua_os', 'ttl_path', 'tls_stack'].includes(signal))
export const historicalBehaviorLabel = (item: SharedBehavior) =>
  item.confirmation_basis === 'authenticated_router'
    ? currentBehaviorLabel(item)
    : ['confirmed', 'candidate'].includes(item.status) &&
        ['ieee1905_association'].includes(item.strong_anchor || '') &&
        (item.device_lower_bound || 0) >= 2 &&
        item.coverage_state === 'verified' &&
        !item.conflicts.length
      ? '历史多终端证据，需核对当前状态'
      : '历史协议线索，需复核'
export const time = formatDateTime
export const timeRange = (from: string, to: string) => [time(from), time(to)].filter(Boolean).join(' — ')
export const routerProfileLabel = (router: NonNullable<SharedBehavior['router']>, withScore: boolean) =>
  [
    router.brand,
    router.model,
    router.status && routerStatusLabels[router.status],
    withScore && router.status && `${router.confidence} 分`,
  ]
    .filter(Boolean)
    .join(' · ')
export function EventReferences({ ids }: { ids: string[] }) {
  if (!ids.length) return null
  return (
    <details className="router-evidence-events">
      <summary>原始事件索引（{ids.length} 条）</summary>
      <div className="proxy-protocol-links">
        {ids.slice(0, 20).map((id, index) => (
          <Link key={id} to={`/events/${encodeURIComponent(id)}`}>
            查看原始事件 #{index + 1}
          </Link>
        ))}
      </div>
    </details>
  )
}
export function useReviewPagination(path: string, prefix: string, enabled = true) {
  const pagination = useServerPagination(`${prefix}_`)
  const metadata = usePaginationMetadata(`${path}/metadata`, '', enabled)
  const snapshot = metadata.data?.snapshot
  const position = useCursorPagePosition({
    path: `${path}/position`,
    query: { snapshot },
    page: pagination.page,
    pageSize: pagination.pageSize,
    enabled: enabled && Boolean(metadata.data),
  })
  return {
    ...pagination,
    cursor: position.cursor ?? '',
    snapshot: snapshot ?? '',
    ready: position.ready,
    position,
    metadata,
  }
}
export function ReviewPagination({
  value,
  loading = false,
}: {
  value: ReturnType<typeof useReviewPagination>
  loading?: boolean
}) {
  return (
    <>
      {value.position.isError && (
        <AppErrorAlert title="页码定位失败" message={value.position.error.message} />
      )}
      <AppServerPagination
        disabled={loading || value.position.isLocating}
        page={value.page}
        pageSize={value.pageSize}
        total={value.metadata.data?.total}
        totalText={value.metadata.isError ? '数量读取失败' : undefined}
        onChange={value.update}
      />
    </>
  )
}

export function SharedBehaviorEvidence({
  item,
  historical,
  locationPath,
}: {
  item: SharedBehavior
  historical: boolean
  locationPath: string
}) {
  return (
    <div className="shared-behavior-evidence">
      {historical && (
        <p className="shared-access-muted">
          当时规则评分：{item.confidence} 分，不作为当前风险分数。
        </p>
      )}
      {item.router?.assessment_id && (
        <p>
          {historical ? '当时关联画像：' : '关联路由画像：'}
          <Link
            to={detailPath(
              `/discovery/routers/${encodeURIComponent(item.router.assessment_id)}`,
              locationPath,
            )}
          >
            {routerProfileLabel(item.router, !historical && item.current !== false) ||
              '查看画像记录'}
          </Link>
        </p>
      )}
      {timeRange(item.window_start, item.window_end) && (
        <p className="shared-access-muted">
          观察窗口：{timeRange(item.window_start, item.window_end)}
          {time(item.last_seen) && ` · 最近证据：${time(item.last_seen)}`}
        </p>
      )}
      {item.score_components.map((component) => (
        <p key={component.signal}>
          <strong>{behaviorSignals[component.signal] || component.signal}</strong>
          <span>{component.explanation}</span>
        </p>
      ))}
      {item.reasons.map((reason) => (
        <p key={reason}>{reason}</p>
      ))}
      {item.conflicts.map((conflict) => (
        <p className="shared-behavior-conflict" key={conflict}>
          {conflict}
        </p>
      ))}
      {item.review_reason && <p>{item.review_reason}</p>}
      {item.whitelist_match && (
        <p>
          {item.whitelist_match.reason} · 版本 {item.whitelist_match.revision}
        </p>
      )}
      {item.decision_id && <p className="shared-access-id">策略记录 {item.decision_id}</p>}
      {item.case_id && <Link to={'/cases/' + encodeURIComponent(item.case_id)}>查看案件</Link>}
      {item.action_id && <p className="shared-access-id">仅记录处置 {item.action_id}</p>}
      <p className="shared-access-id">规则：{item.rule_version}</p>
      <EventReferences ids={item.event_ids} />
      <Link
        to={detailPath(
          `/shared-access/observations/${encodeURIComponent(item.observation_id)}`,
          locationPath,
        )}
      >
        查看完整识别记录
      </Link>
    </div>
  )
}
