import { Link } from 'react-router-dom'
import { routerStatusLabels } from '../entities/device/routerLabels'
import { detailPath } from '../shared/routing/returnTo'
import {
  formatBehaviorConflict,
  isConfirmedSharedBasis,
  isRouterConfirmationBasis,
} from '../shared/sharedAccessBasis'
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
    role_source?: string
    role_rule?: string
    role_value_excerpt?: string
    role_rule_version?: string
  }
  authenticated_outlet?: {
    ip?: string
    vlan?: string
    source?: string
    account_id?: string
    gateway_mac?: string
    started_at?: string
    last_confirmed_at?: string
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
  latest_policy_id?: string
  latest_decision_result?: string
  latest_action_type?: string
  latest_action_status?: string
  latest_action_mode?: string
  latest_action_at?: string
}
export type SharedBehaviorDetail = SharedBehavior & {
  latest_active_observation_id?: string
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
  page: {
    has_more: boolean
    limit: number
    next_cursor?: string | null
    page?: number
    total?: number
    total_capped?: boolean
  }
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
  partial: '流量采集不完整',
  expired: '记录已过期',
  processing: '处理中',
  failed: '处理失败',
  waiting: '等待数据',
  evaluated_per_window: '按时段自动核查',
  healthy: '最近同步正常',
  pending: '等待检查',
  unavailable: '来源不可用',
  stale: '数据已过期',
  disabled: '未启用',
  unknown: '尚未验证',
  blocked: '暂不满足处置条件',
  basis_present: '发现共享依据',
  insufficient: '证据不足',
  not_matched: '未发现共享行为',
}
export const blockers: Record<string, string> = {
  shared_evidence_expired: '共享记录已过期，等待新的上网流量',
  shared_observation_disabled: '共享检测任务未启用',
  shared_collection_no_data: '暂无流量采集数据',
  shared_collection_stale: '流量采集数据已过期',
  shared_processing_failed: '数据处理失败，系统将自动重试',
  inventory_completeness_unproven: '资产清单完整性尚未验证',
  capture_coverage_not_verified: '镜像流量采集完整性待验证',
  materialization_freshness_not_verified: '数据更新时效尚未验证',
  shared_review_gate_not_verified: '共享复核条件尚未就绪',
  manual_action_not_verified: '人工处置流程尚未验收',
  identity_source_disabled: '校园网认证对接未启用',
  identity_source_stale: '校园网认证同步已过期',
}
export const coverageLabels: Record<string, string> = {
  unknown: '流量采集未验证，暂不处置',
  verified: '流量采集完整',
  partial: '流量采集部分覆盖',
  insufficient: '证据不足，暂不处置',
}
export const behaviorStates: Record<string, string> = {
  candidate: '疑似共享',
  likely: '疑似共享',
  confirmed: '已确认共享',
}
export const behaviorSignals: Record<string, string> = {
  ua_os: '同时出现多种操作系统',
  ttl_path: '数据包经过多层转发',
  tcp_stack: '存在多套网络连接特征',
  tls_stack: '存在多种加密通信特征',
  dhcp_stack: '存在多种入网请求特征',
  router_identity: '确认路由器接入',
  vendor_gateway_identity: '匹配路由器厂商特征',
  confirmed_same_exit_endpoints: '同一账号下多台设备上网',
  ieee1905_association: '路由器下挂多台终端',
  coexisting_device_models: '同时出现多台不同型号设备',
  device_model: '终端型号',
}
export const currentBehaviorLabel = (item: SharedBehavior) =>
  item.review_reason === '白名单豁免'
    ? '白名单豁免'
    : isRouterConfirmationBasis(item.confirmation_basis) && item.status === 'confirmed'
      ? '已确认路由器共享'
      : item.status === 'candidate' && item.signal_groups.includes('ieee1905_association')
        ? '疑似多终端共享'
        : item.status === 'confirmed' && item.strong_anchor === 'ieee1905_association'
          ? '已确认多终端共享'
          : behaviorStates[item.status]
export const visibleBehaviorSignal = (item: SharedBehavior, signal: string) =>
  ['ieee1905_association', 'router_identity'].includes(signal) ||
  (!item.signal_groups.includes('ieee1905_association') &&
    ['ua_os', 'ttl_path', 'tls_stack'].includes(signal))
export const historicalBehaviorLabel = (item: SharedBehavior) =>
  isRouterConfirmationBasis(item.confirmation_basis)
    ? currentBehaviorLabel(item)
    : item.status === 'confirmed' && isConfirmedSharedBasis(item.confirmation_basis)
      ? '历史确认共享记录'
      : ['confirmed', 'candidate'].includes(item.status) &&
          ['ieee1905_association'].includes(item.strong_anchor || '') &&
          (item.device_lower_bound || 0) >= 2 &&
          item.coverage_state === 'verified' &&
          !item.conflicts.length
        ? '历史多终端共享记录'
        : '历史疑似共享记录'
export const time = formatDateTime
export const timeRange = (from: string, to: string) => [time(from), time(to)].filter(Boolean).join(' — ')
export const routerProfileLabel = (router: NonNullable<SharedBehavior['router']>, withScore: boolean) =>
  [
    router.brand,
    router.model,
    router.status && routerStatusLabels[router.status],
    withScore && router.status && `${router.confidence}%`,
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
  const isFirstPage = pagination.page === 1
  const snapshot = metadata.data?.snapshot
  // 第 1 页跳过 metadata -> position 串行瀑布，直接与 metadata 并行发起列表请求。
  const position = useCursorPagePosition({
    path: `${path}/position`,
    query: { snapshot },
    page: pagination.page,
    pageSize: pagination.pageSize,
    enabled: enabled && !isFirstPage && Boolean(metadata.data),
  })
  return {
    ...pagination,
    cursor: isFirstPage ? '' : (position.cursor ?? ''),
    snapshot: isFirstPage ? '' : (snapshot ?? ''),
    ready: enabled && (isFirstPage || position.ready),
    position,
    metadata,
  }
}
export function ReviewPagination({
  value,
  loading = false,
  hasMore = false,
}: {
  value: ReturnType<typeof useReviewPagination>
  loading?: boolean
  hasMore?: boolean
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
        hasMore={hasMore}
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
  const hasTechnicalDetails =
    item.score_components.length > 0 ||
    item.conflicts.length > 0 ||
    Boolean(item.decision_id) ||
    Boolean(item.action_id) ||
    Boolean(item.rule_version) ||
    item.event_ids.length > 0
  return (
    <div className="shared-behavior-evidence">
      {historical && (
        <p className="shared-access-muted">
          历史参考评分：{item.confidence} 分（不作为当前实时风险分数）。
        </p>
      )}
      {item.router?.assessment_id && (
        <p>
          {historical ? '历史关联路由器：' : '关联路由器：'}
          <Link
            to={detailPath(
              `/discovery/routers/${encodeURIComponent(item.router.assessment_id)}`,
              locationPath,
            )}
          >
            {routerProfileLabel(item.router, !historical && item.current !== false) ||
              '查看路由器详情'}
          </Link>
        </p>
      )}
      {timeRange(item.window_start, item.window_end) && (
        <p className="shared-access-muted">
          监测时段：{timeRange(item.window_start, item.window_end)}
          {time(item.last_seen) && ` · 最近活跃：${time(item.last_seen)}`}
        </p>
      )}
      {item.reasons.map((reason) => (
        <p key={reason}>{reason}</p>
      ))}
      {item.review_reason && <p>{item.review_reason}</p>}
      {item.whitelist_match && <p>白名单豁免：{item.whitelist_match.reason}</p>}
      {item.case_id && <Link to={'/cases/' + encodeURIComponent(item.case_id)}>查看核查记录</Link>}
      {hasTechnicalDetails && (
        <details className="router-evidence-events">
          <summary>技术取证详情</summary>
          {item.score_components.map((component) => (
            <p key={component.signal}>
              <strong>{behaviorSignals[component.signal] || component.signal}</strong>
              <span>{component.explanation}</span>
            </p>
          ))}
          {item.conflicts.map((conflict) => (
            <p className="shared-behavior-conflict" key={conflict}>
              {formatBehaviorConflict(conflict)}
            </p>
          ))}
          {item.decision_id && <p className="shared-access-id">策略记录编号：{item.decision_id}</p>}
          {item.action_id && <p className="shared-access-id">处置记录编号：{item.action_id}</p>}
          {item.rule_version && <p className="shared-access-id">规则版本：{item.rule_version}</p>}
          <EventReferences ids={item.event_ids} />
        </details>
      )}
      <Link
        to={detailPath(
          `/shared-access/observations/${encodeURIComponent(item.observation_id)}`,
          locationPath,
        )}
      >
        查看完整核查详情
      </Link>
    </div>
  )
}
