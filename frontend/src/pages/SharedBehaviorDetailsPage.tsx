import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { Link, useLocation, useParams, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Card, Space, Tag } from 'antd'
import { request } from '../shared/api/client'
import { detailPath, safeReturnTo } from '../shared/routing/returnTo'
import { AppErrorAlert, AppFactBar, AppLoadingState, AppPageHeader } from '../shared/ui'
import { Notice as Alert } from '../shared/ui/Notice'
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
  const { observationId } = useParams()
  const detail = useQuery({
    queryKey: ['shared-access-observation', observationId],
    queryFn: () =>
      request<SharedBehaviorDetail>(
        `/shared-access/observations/${encodeURIComponent(observationId ?? '')}`,
      ),
  })
  if (detail.isLoading) return <AppLoadingState rows={5} />
  if (detail.isError || !detail.data) return <AppErrorAlert title="共享网关识别记录读取失败" />
  const item = detail.data
  return (
    <section className="page shared-access-page">
      <AppPageHeader
        title={`${item.current === false ? '历史共享观察' : item.signal_groups.includes('ieee1905_association') ? '共享网关识别记录' : '共享行为记录'}：${item.ip}`}
        subtitle={
          item.current === false ? historicalBehaviorLabel(item) : currentBehaviorLabel(item)
        }
        extra={
          <Link to={safeReturnTo(params.get('return_to'), '/shared-access')}>返回共享发现</Link>
        }
      />
      {item.current === false && (
        <Alert
          type="warning"
          showIcon
          title="历史记录，当前判定已失效"
          description="下方保留当时规则的判定与原始证据，仅供追溯，不作为当前共享状态。"
        />
      )}
      <AppFactBar
        label="共享确认口径"
        items={[
          '认证出口接入明确的路由器，或可直接关联多个终端时确认共享',
          '白名单豁免，处置仅记录',
        ]}
      />
      {item.review_reason && <p>{item.review_reason}</p>}
      {item.whitelist_match && (
        <p>
          {item.whitelist_match.reason} · 版本 {item.whitelist_match.revision}
        </p>
      )}
      {item.case_id && <Link to={'/cases/' + encodeURIComponent(item.case_id)}>查看共享案件</Link>}
      {item.action_id && <p className="shared-access-id">仅记录处置 {item.action_id}</p>}
      <Link
        to={`/actions?tab=decisions&observation_id=${encodeURIComponent(item.observation_id)}&decision_result=all`}
      >
        查看对应策略记录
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
                  ? '历史路由画像'
                  : behaviorSignals[signal] || signal}
              </Tag>
            ))}
          <Tag
            color={
              item.current === false
                ? undefined
                : item.coverage_state === 'verified'
                  ? 'green'
                  : 'orange'
            }
          >
            {item.coverage_state === 'verified' ? '采集覆盖已验证' : '采集覆盖待完善'}
          </Tag>
        </Space>
        {timeRange(item.window_start, item.window_end) && (
          <p>观察窗口：{timeRange(item.window_start, item.window_end)}</p>
        )}
        <p>
          最近证据：{time(item.last_seen)} · 规则：{item.rule_version}
        </p>
        {item.account_id && <p className="shared-access-id">观察时段认证账号：{item.account_id}</p>}
        {item.endpoint_id && <p className="shared-access-id">终端：{item.endpoint_id}</p>}
        {item.router?.assessment_id && (
          <p className={item.current === false ? 'shared-access-muted' : ''}>
            {item.current === false ? '当时关联画像：' : '关联路由画像：'}
            <Link
              to={detailPath(
                `/discovery/routers/${encodeURIComponent(item.router.assessment_id)}`,
                location.pathname + location.search,
              )}
            >
              {routerProfileLabel(item.router, item.current !== false) || '查看画像记录'}
            </Link>
          </p>
        )}
      </Card>
      {item.strong_anchor === 'ieee1905_association' && item.device_lower_bound! > 1 && (
        <Card title={`关联终端下界：${item.device_lower_bound} 台`}>
          <p className="shared-access-muted">
            {item.strong_anchor === 'ieee1905_association'
              ? '多终端接入状态提供设备下界。'
              : 'UA 型号仅作参考，不能计为物理设备。'}
            历史型号、操作系统和应用指纹数量不直接计为当前设备数。
          </p>
        </Card>
      )}
      {item.known_devices.length > 0 && (
        <details className="surface filter-disclosure">
          <summary>近 24 小时型号参考（不计入当前共享判定）</summary>
          <div className="filter-disclosure-content shared-access-grid">
            {item.known_devices.map((device) => (
              <article className="shared-access-item" key={device.identity_id}>
                <strong>{[device.brand, device.model].filter(Boolean).join(' ')}</strong>
                <p className="shared-access-muted">
                  观测 {device.observations} 次 · 最近：{time(device.last_seen)}
                </p>
              </article>
            ))}
          </div>
        </details>
      )}
      <Card title="辅助线索与核验限制">
        <p className="shared-access-muted">
          应用协议差异不证明物理设备数量；接入关系尚不能证明路由 / NAT 转发。
        </p>
        {item.current === false && (
          <details>
            <summary>查看当时规则评分</summary>
            <p className="shared-access-muted">
              当时评分：{item.confidence} 分，不作为当前风险分数。
            </p>
          </details>
        )}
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
      <Card title="特征样本与证据引用">
        <div className="shared-behavior-evidence">
          {Object.entries(item.feature_samples).map(([family, values]) => (
            <section key={family}>
              <strong>{behaviorSignals[family] || family}</strong>
              {Object.entries(values).map(([value, sample]) => (
                <p className="shared-access-id" key={value}>
                  {value} · {sample.count} 个去重观测 · {sample.buckets.length} 个共现桶
                </p>
              ))}
            </section>
          ))}
          <EventReferences ids={item.event_ids} />
        </div>
      </Card>
      <Card title={item.current === false ? '当时规则判定历史' : '判定历史'}>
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
                  {item.current === false
                    ? '当时规则状态：' + behaviorStates[entry.status]
                    : behaviorStates[entry.status]}
                </Tag>
                <span className={item.current === false ? 'shared-access-muted' : ''}>
                  {item.current === false ? '当时评分：' : ''}
                  {entry.confidence} 分
                </span>
                {entry.signal_groups.map((signal) => (
                  <Tag key={signal}>{behaviorSignals[signal] || signal}</Tag>
                ))}
              </Space>
              <p>
                {time(entry.observed_at)} · {entry.rule_version}
              </p>
            </article>
          ))}
        </div>
      </Card>
    </section>
  )
}

