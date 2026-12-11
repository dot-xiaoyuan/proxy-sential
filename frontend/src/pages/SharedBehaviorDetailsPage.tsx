import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { useEffect } from 'react'
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Card, Space, Tag } from 'antd'
import { request } from '../shared/api/client'
import { sharedQueryKeys } from '../shared/api/sharedQueryKeys'
import { detailPath, safeReturnTo } from '../shared/routing/returnTo'
import {
  AppErrorAlert,
  AppFactBar,
  AppLoadingState,
  AppPageHeader,
  ConfidenceBadge,
  DeviceTypeChips,
} from '../shared/ui'
import { Notice as Alert } from '../shared/ui/Notice'
import {
  LatestPolicyActionCell,
  SharedTimelineList,
  routerSummaryInfo,
  useSharedTraceData,
} from '../features/shared-access/SharedTraceDrawer'
import { routerSourceLabels } from '../entities/device/routerLabels'
import {
  EventReferences,
  behaviorSignals,
  behaviorStates,
  currentBehaviorLabel,
  historicalBehaviorLabel,
  routerProfileLabel,
  time,
  timeRange,
  visibleBehaviorSignal,
  type SharedBehaviorDetail,
} from './sharedAccessShared'

// 将后端核验限制/采集冲突英文码翻译为一线可理解的中文说明。
function formatBehaviorConflict(raw: string): string {
  const [code, source] = raw.split(':')
  const sourceName =
    source === 'handshake-sidecar'
      ? '握手采集'
      : source === 'packet-sidecar'
        ? '报文采集'
        : source === 'flow-syn-sidecar'
          ? 'TCP SYN 采集'
          : source || ''
  const prefix = sourceName ? `${sourceName}：` : ''
  switch (code) {
    case 'capture_interval_incomplete':
      return `${prefix}观测时间窗覆盖不完整（仅按已采集到的有效证据判定）`
    case 'capture_unlocated_loss':
      return `${prefix}存在未定位丢包（不作为加分项，不影响已确认的共享证据）`
    case 'coverage_not_verified':
      return `${prefix}采集覆盖状态尚未核验`
    case 'identity_conflict':
      return '该接入地址在同一时段存在多个认证账号关联冲突'
    default:
      return raw
  }
}

function normalizeMac(raw?: string): string {
  if (!raw) return ''
  return raw.replace(/^mac:/i, '').trim().toLowerCase()
}

function scoringBasisExplanation(item: SharedBehaviorDetail): string {
  if (item.confirmation_basis === 'authenticated_router') {
    return '采用「认证终端路由器直连确认」路径：深澜认证会话记录的终端 MAC 与镜像采集到的路由器角色证据一致，直接按确认档（95%）定性；下方列出本次命中的特征分项。'
  }
  if (item.strong_anchor === 'ieee1905_association') {
    return '采用「多终端关联核心依据确认」路径：通过路由器组网协议（IEEE 1905 / EasyMesh）观测到多台下挂终端同时关联，按确认档定性。'
  }
  if (item.status === 'confirmed') {
    return '采用「多维特征交叉印证」路径：综合 TTL 路径差异、握手特征与同窗共现信号累计评分达到确认线（≥80%）。'
  }
  if (item.status === 'likely') {
    return '当前命中部分共享特征，共享置信度处于「疑似待核验」区间（60%–79%），建议结合下挂设备与人工核验确认。'
  }
  return '当前仅命中初步线索（<60%），需等待更多独立协议证据汇入后再判定。'
}

export function SharedBehaviorDetailsPage() {
  const [params] = useSearchParams()
  const location = useLocation()
  const navigate = useNavigate()
  const { observationId = '' } = useParams()
  const isLiveFollow = params.get('live') === '1'
  const detail = useQuery({
    queryKey: sharedQueryKeys.sharedObservationDetail(observationId),
    queryFn: ({ signal }) =>
      request<SharedBehaviorDetail>(
        `/shared-access/observations/${encodeURIComponent(observationId)}`,
        { signal },
      ),
    staleTime: 15_000,
  })
  const item = detail.data
  const latestActiveId = item?.latest_active_observation_id
  const shouldRedirectToLatest = Boolean(
    isLiveFollow &&
      item &&
      item.current === false &&
      latestActiveId &&
      latestActiveId !== item.observation_id,
  )
  useEffect(() => {
    if (!shouldRedirectToLatest || !latestActiveId) return
    const nextParams = new URLSearchParams(params)
    nextParams.set('live', '1')
    void navigate(
      `/shared-access/observations/${encodeURIComponent(latestActiveId)}?${nextParams.toString()}`,
      { replace: true },
    )
  }, [shouldRedirectToLatest, latestActiveId, navigate, params])
  // 与详情页共享同一 observationId 缓存键并跳过二次详情拉取；非 live 跳转场景下可与详情并行加载策略与命中记录。
  const trace = useSharedTraceData({
    open: isLiveFollow ? Boolean(item) && !shouldRedirectToLatest : Boolean(observationId),
    observationId,
    observation: item ?? null,
    skipDetailFetch: true,
  })

  if (detail.isLoading || shouldRedirectToLatest) return <AppLoadingState rows={5} />
  if (detail.isError || !item) return <AppErrorAlert title="共享上网记录读取失败" />
  const latestParams = new URLSearchParams(params)
  latestParams.set('live', '1')
  const latestHref =
    latestActiveId && latestActiveId !== item.observation_id
      ? `/shared-access/observations/${encodeURIComponent(latestActiveId)}?${latestParams.toString()}`
      : undefined
  const routerInfo = routerSummaryInfo(item.router)
  const hasRouterAuth =
    item.confirmation_basis === 'authenticated_router' || Boolean(routerInfo.label)
  const totalDevices = Math.max(
    item.known_devices?.length ?? 0,
    item.known_device_count ?? 0,
    item.device_lower_bound ?? 0,
  )
  return (
    <section className="page shared-access-page">
      <AppPageHeader
        title={`${item.current === false ? '历史共享记录' : '共享上网详情'}：${item.ip}`}
        subtitle={
          item.current === false ? historicalBehaviorLabel(item) : currentBehaviorLabel(item)
        }
        extra={
          <Space wrap>
            <ConfidenceBadge
              value={item.confidence}
              statusText={
                item.current === false ? historicalBehaviorLabel(item) : currentBehaviorLabel(item)
              }
              danger={item.current !== false && item.status === 'confirmed'}
            />
            <Link to={safeReturnTo(params.get('return_to'), '/shared-access')}>
              返回共享上网排查
            </Link>
          </Space>
        }
      />
      {item.current === false && latestHref && (
        <Alert
          type="info"
          showIcon
          title="当前查看的是历史快照，该地址目前仍在线共享"
          description="该记录为历史监测窗口留档，当前已有最新在线监测记录。"
          action={<Link to={latestHref}>查看最新在线记录</Link>}
        />
      )}
      {item.current === false && !latestHref && (
        <Alert
          type="warning"
          showIcon
          title="该条共享监测窗口已结束（历史留档）"
          description="近 20 分钟未再观测到该地址持续共享流量，下方保留当时判定结论与取证信息，仅供追溯。"
        />
      )}
      <AppFactBar
        label="判定口径"
        items={[
          '校园网账号直接使用路由器接入，或同一账号下同时发现多台终端时确认共享',
          '白名单自动豁免，当前处于观察模式（仅记录，不自动断网）',
        ]}
      />
      {item.review_reason && <p>{item.review_reason}</p>}
      {item.whitelist_match && <p>白名单豁免：{item.whitelist_match.reason}</p>}
      {item.case_id && <Link to={'/cases/' + encodeURIComponent(item.case_id)}>查看核查记录</Link>}
      {item.action_id && <Tag color="blue">已生成处置记录（仅记录）</Tag>}
      <Link
        to={`/shared-access?observation_id=${encodeURIComponent(item.observation_id)}`}
      >
        在列表追溯打击时间线
      </Link>
      <Card title="判定摘要">
        <Space wrap>
          <Tag
            color={
              item.current === false
                ? undefined
                : item.status === 'confirmed'
                  ? 'gold'
                  : item.status === 'likely'
                    ? 'gold'
                    : 'default'
            }
          >
            {item.current === false ? historicalBehaviorLabel(item) : currentBehaviorLabel(item)}
          </Tag>
          {item.signal_groups
            .filter((signal) => visibleBehaviorSignal(item, signal))
            .map((signal) => (
              <Tag key={signal}>
                {item.current === false && signal === 'router_identity'
                  ? '历史关联路由器'
                  : behaviorSignals[signal] || signal}
              </Tag>
            ))}
        </Space>
        {timeRange(item.window_start, item.window_end) && (
          <p>监测时段：{timeRange(item.window_start, item.window_end)}</p>
        )}
        <p>最近活跃：{time(item.last_seen)}</p>
        {item.account_id && <p className="shared-access-id">上网账号：{item.account_id}</p>}
        {item.router?.assessment_id && (
          <p className={item.current === false ? 'shared-access-muted' : ''}>
            {item.current === false ? '历史关联路由器：' : '关联路由器：'}
            <Link
              to={detailPath(
                `/discovery/routers/${encodeURIComponent(item.router.assessment_id)}`,
                location.pathname + location.search,
              )}
            >
              {routerProfileLabel(item.router, item.current !== false) || '查看路由器详情'}
            </Link>
          </p>
        )}
      </Card>
      {item.strong_anchor === 'ieee1905_association' && item.device_lower_bound! > 1 && (
        <Card title={`至少确认 ${item.device_lower_bound} 台设备同时共享`}>
          <p className="shared-access-muted">
            已通过多终端关联状态确认同一接入下存在多台设备同时使用。
          </p>
        </Card>
      )}
      <Card title="策略动作与打击时间线">
        <Space orientation="vertical" size={12} className="router-detail-devices-stack">
          <LatestPolicyActionCell
            policyId={item.latest_policy_id}
            decisionResult={item.latest_decision_result}
            actionType={item.latest_action_type || (item.action_id ? 'record_only' : undefined)}
            actionStatus={item.latest_action_status}
            actionMode={item.latest_action_mode}
            actionAt={item.latest_action_at}
            whitelistMatch={item.whitelist_match}
          />
          <SharedTimelineList items={trace.timelineItems} />
        </Space>
      </Card>
      <Card
        title={`已识别下挂设备明细${item.known_devices.length > 0 ? `（${item.known_devices.length} 台）` : ''}`}
      >
        <Space orientation="vertical" size={10} className="router-detail-devices-stack">
          <DeviceTypeChips
            mode="summary"
            devices={item.known_devices}
            featureSamples={item.feature_samples}
            totalCount={totalDevices}
            hasRouterAuth={hasRouterAuth}
            routerDetail={routerInfo.detail}
          />
          <DeviceTypeChips
            mode="detail"
            devices={item.known_devices}
            totalCount={totalDevices}
            hasRouterAuth={hasRouterAuth}
            routerDetail={routerInfo.detail}
          />
        </Space>
      </Card>
      <Card title="判定依据、MAC 匹配与打分机制">
        <div className="shared-behavior-evidence">
          <p>
            <strong>共享置信度与打分机制（当前 {item.confidence}%）</strong>
            <span>{scoringBasisExplanation(item)}</span>
          </p>
          {(item.authenticated_outlet?.gateway_mac || item.endpoint_id || item.router?.role_source) && (
            <div className="shared-behavior-mac-match">
              <p>
                <strong>MAC 与路由器设备匹配证据</strong>
                {(() => {
                  const authMac = normalizeMac(item.authenticated_outlet?.gateway_mac)
                  const mirrorMac = normalizeMac(item.endpoint_id)
                  const matched = Boolean(authMac && mirrorMac && authMac === mirrorMac)
                  return matched ? <Tag color="green">认证与镜像 MAC 完全一致</Tag> : null
                })()}
              </p>
              {item.authenticated_outlet?.gateway_mac && (
                <p className="shared-access-id">
                  认证终端 MAC：{item.authenticated_outlet.gateway_mac}
                  {item.authenticated_outlet.vlan ? ` · VLAN ${item.authenticated_outlet.vlan}` : ''}
                  {item.authenticated_outlet.started_at
                    ? ` · 会话开始 ${time(item.authenticated_outlet.started_at)}`
                    : ''}
                </p>
              )}
              {item.endpoint_id && (
                <p className="shared-access-id">
                  镜像观测终端 MAC：{normalizeMac(item.endpoint_id)}
                </p>
              )}
              {item.router && (
                <p>
                  匹配路由器设备：
                  {[item.router.brand, item.router.model].filter(Boolean).join(' ') || '路由器设备'}
                  {item.router.role_source
                    ? ` · 证据来源：${routerSourceLabels[item.router.role_source] || item.router.role_source}`
                    : ''}
                  {item.router.role_rule ? `（规则 ${item.router.role_rule}）` : ''}
                </p>
              )}
              {item.router?.role_value_excerpt && (
                <p className="shared-access-id shared-access-muted">
                  协议原始摘录：{item.router.role_value_excerpt}
                </p>
              )}
            </div>
          )}
          {item.score_components.map((component) => (
            <p key={component.signal}>
              <strong>
                {behaviorSignals[component.signal] || component.signal}
                {typeof component.score === 'number' ? `（+${component.score} 分）` : ''}
              </strong>
              <span>{component.explanation}</span>
            </p>
          ))}
          {item.reasons.map((reason) => (
            <p key={reason}>{reason}</p>
          ))}
          {item.conflicts.map((conflict) => (
            <p className="shared-behavior-conflict" key={conflict}>
              {formatBehaviorConflict(conflict)}
            </p>
          ))}
        </div>
      </Card>
      <Card title={item.current === false ? '历史判定记录' : '判定变化记录'}>
        <div className="shared-behavior-list">
          {item.history.map((entry, index) => (
            <article
              className={`shared-behavior-card shared-behavior-card-${item.current === false ? 'history' : entry.status}`}
              key={`${entry.rule_version}-${entry.observed_at}-${index}`}
            >
              <Space wrap>
                <Tag
                  color={
                    item.current === false
                      ? undefined
                      : entry.status === 'confirmed'
                        ? 'green'
                        : entry.status === 'likely'
                          ? 'gold'
                          : 'default'
                  }
                >
                  {behaviorStates[entry.status]}
                </Tag>
                <span className={item.current === false ? 'shared-access-muted' : ''}>
                  {entry.confidence}%
                </span>
                {entry.signal_groups.map((signal) => (
                  <Tag key={signal}>{behaviorSignals[signal] || signal}</Tag>
                ))}
              </Space>
              <p>{time(entry.observed_at)}</p>
            </article>
          ))}
        </div>
      </Card>
      <details className="shared-trace-tech-details">
        <summary>技术取证详情（供运维/开发展开）</summary>
        {(() => {
          const sampleEntries = Object.entries(item.feature_samples ?? {}).filter(
            ([, values]) => values && typeof values === 'object' && Object.keys(values).length > 0,
          )
          if (sampleEntries.length === 0) return null
          return (
            <div className="shared-behavior-evidence">
              {sampleEntries.map(([family, values]) => (
                <section key={family}>
                  <strong>{behaviorSignals[family] || family}</strong>
                  {Object.entries(values ?? {}).map(([value, sample]) => (
                    <p className="shared-access-id" key={value}>
                      {value}（出现 {sample?.count ?? 0} 次）
                    </p>
                  ))}
                </section>
              ))}
            </div>
          )
        })()}
        <p className="shared-access-muted">
          记录编号：{item.observation_id} · 规则版本：{item.rule_version}
          {item.action_id ? ` · 处置编号：${item.action_id}` : ''}
        </p>
        <EventReferences ids={item.event_ids ?? []} />
      </details>
    </section>
  )
}

