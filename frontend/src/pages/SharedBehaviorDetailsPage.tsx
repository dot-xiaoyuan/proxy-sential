import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { Link, useLocation, useParams, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Card, Space, Tag } from 'antd'
import { request } from '../shared/api/client'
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

export function SharedBehaviorDetailsPage() {
  const [params] = useSearchParams()
  const location = useLocation()
  const { observationId = '' } = useParams()
  const detail = useQuery({
    queryKey: ['shared-access-observation', observationId],
    queryFn: () =>
      request<SharedBehaviorDetail>(
        `/shared-access/observations/${encodeURIComponent(observationId)}`,
      ),
  })
  const item = detail.data
  const trace = useSharedTraceData({
    open: Boolean(item),
    observationId,
    observation: item ?? null,
  })

  if (detail.isLoading) return <AppLoadingState rows={5} />
  if (detail.isError || !item) return <AppErrorAlert title="共享上网记录读取失败" />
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
      {item.current === false && (
        <Alert
          type="warning"
          showIcon
          title="历史记录，当前状态已下线"
          description="下方保留历史判定结论与取证信息，仅供追溯，不代表当前仍在共享上网。"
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
        to={`/actions?tab=decisions&observation_id=${encodeURIComponent(item.observation_id)}&decision_result=all`}
      >
        查看违规处置记录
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
            已通过多终端关联状态确认同一出口下存在多台设备同时使用。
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
      <Card title="判定依据与说明">
        <div className="shared-behavior-evidence">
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
        {Object.keys(item.feature_samples).length > 0 && (
          <div className="shared-behavior-evidence">
            {Object.entries(item.feature_samples).map(([family, values]) => (
              <section key={family}>
                <strong>{behaviorSignals[family] || family}</strong>
                {Object.entries(values).map(([value, sample]) => (
                  <p className="shared-access-id" key={value}>
                    {value}（出现 {sample.count} 次）
                  </p>
                ))}
              </section>
            ))}
          </div>
        )}
        <p className="shared-access-muted">
          记录编号：{item.observation_id} · 规则版本：{item.rule_version}
          {item.action_id ? ` · 处置编号：${item.action_id}` : ''}
        </p>
        <EventReferences ids={item.event_ids} />
      </details>
    </section>
  )
}

