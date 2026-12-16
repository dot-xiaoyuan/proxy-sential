import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { Notice as Alert } from '../shared/ui/Notice'
import { safeReturnTo } from '../shared/routing/returnTo'
import { useQuery } from '@tanstack/react-query'
import { Descriptions, Space, Tag, Timeline, Typography } from 'antd'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { api } from '../shared/api/client'
import type { RouterEvidence } from '../shared/api/types'
import {
  AppEmptyState,
  AppErrorAlert,
  AppLoadingState,
  ConfidenceBadge,
  formatDateTime,
} from '../shared/ui'
import { RouterEnforcementSection } from '../features/shared-access/RouterTraceDrawer'
import { routerDeviceRecognitionPercent } from '../entities/device/deviceConfidence'
import {
  routerAssociationLabels,
  routerConflictLabels,
  routerRoleLabels,
  routerSourceLabels,
  routerStatusLabels,
  routerStrengthLabels,
} from './routerLabels'
import { routerVerdictExplanation } from './routerVerdictExplanation'

const conflictLabels = routerConflictLabels

export function RouterObservationDetailsPage() {
  const [params] = useSearchParams()
  const { assessmentId = '' } = useParams()
  const query = useQuery({
    queryKey: ['router-observation', assessmentId],
    queryFn: ({ signal }) => api.routerObservation(assessmentId, signal),
    enabled: Boolean(assessmentId),
  })
  if (query.isLoading)
    return (
      <main className="page router-detail-page">
        <AppLoadingState rows={8} />
      </main>
    )
  if (query.isError || !query.data)
    return (
      <main className="page router-detail-page">
        <AppErrorAlert title="路由器详情读取失败" message={query.error?.message || '记录不存在'} />
      </main>
    )
  const item = query.data
  const isAccessPoint = item.role === 'ap'
  const displayPercent = routerDeviceRecognitionPercent(item)
  const evidence = [...(item.evidence || [])].sort(
    (a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen),
  )
  const sources = item.sources || []
  const conflicts = item.conflicts || []
  const scoreComponents = item.score_components || []
  const history = meaningfulHistory(item.history || [])
  const evidenceConflicts = conflicts.filter(
    (value) => !['infrastructure_role', 'ambiguous_association'].includes(value),
  )
  const summaryItems = [
    {
      key: 'brand',
      label: item.brand_reference_only ? '厂商参考' : '品牌',
      children: item.brand || '',
    },
    { key: 'series', label: '系列', children: item.series || '' },
    { key: 'model', label: '型号', children: item.model || '' },
    {
      key: 'role',
      label: item.current ? '设备类型' : '历史设备类型',
      children: routerRoleLabels[item.role] || '',
    },
    { key: 'ip', label: 'IP 地址', children: item.ip || '' },
    { key: 'mac', label: '物理地址', children: item.mac || '' },
    { key: 'vlan', label: '所在网段', children: item.vlans?.join(', ') || '' },
    {
      key: 'association',
      label: '关联方式',
      children: routerAssociationLabels[item.association_quality] || '',
    },
    {
      key: 'sources',
      label: item.current ? '识别依据' : '历史依据',
      children: sources.length
        ? sources.map((source) => routerSourceLabels[source] || source).join('、')
        : '',
    },
    { key: 'first', label: '首次发现', children: formatTime(item.first_seen) },
    { key: 'last', label: '最近活跃', children: formatTime(item.last_seen) },
    {
      key: 'expires',
      label: item.current ? '有效至' : '下线时间',
      children: formatTime(item.expires_at),
    },
  ].filter((entry) => entry.children !== '')
  return (
    <main className="page router-detail-page">
      <header className="router-detail-header">
        <div>
          <Link to={safeReturnTo(params.get('return_to'), '/devices?tab=network')}>
            返回路由器列表
          </Link>
          <Typography.Title level={3}>
            {item.current
              ? [item.brand, item.model || item.series, routerRoleLabels[item.role]]
                  .filter(Boolean)
                  .join(' · ') || '路由器详情'
              : '历史路由器记录'}
          </Typography.Title>
        </div>
        {item.current ? (
          <ConfidenceBadge
            value={displayPercent}
            statusText={routerStatusLabels[item.status]}
            danger={item.status === 'confirmed'}
          />
        ) : (
          <Tag>已下线 · 历史 {displayPercent}%</Tag>
        )}
      </header>
      {!item.current && (
        <Alert
          type="info"
          showIcon
          title="该观察已失效"
          description="以下身份信息和判定仅供历史复核，不用于当前设备或共享确认。"
        />
      )}
      {item.current && item.status !== 'confirmed' && (
        <Alert
          type="info"
          showIcon
          title={
            isAccessPoint
              ? `接入点记录 · 设备识别度 ${displayPercent}%`
              : `设备识别度 ${displayPercent}%，尚未确认路由器`
          }
          description={
            isAccessPoint
              ? `${routerVerdictExplanation(item)}。接入点分类用于识别无线接入设备，不参与路由器确认。`
              : `${routerVerdictExplanation(item)}。设备识别度衡量协议证据匹配程度；确认还要求路由角色、至少两类独立来源、关键依据、唯一关联，且没有基础设施或排除标记。`
          }
        />
      )}
      {item.brand_reference_only && (
        <Alert
          type="info"
          showIcon
          title={
            isAccessPoint ? '仅为品牌参考，不足以确认接入点' : '仅为品牌参考，不足以确认路由器'
          }
          description="当前观察只有厂商或 OUI 线索，没有满足型号、角色关键依据和独立来源要求。"
        />
      )}
      {!!evidenceConflicts.length && (
        <AppErrorAlert
          title="存在角色排除或冲突证据"
          message={evidenceConflicts.map((value) => conflictLabels[value] || value).join('；')}
        />
      )}
      <section className="surface router-detail-summary">
        <Descriptions column={{ xs: 1, sm: 2, lg: 3 }} size="small" items={summaryItems} />
      </section>
      {!!item.auth_bindings?.length && (
        <section className="surface router-detail-section">
          <div className="router-detail-section-heading">
            <Typography.Title level={4}>认证身份</Typography.Title>
            <Typography.Text type="secondary">
              仅展示 MAC 或终端标识精确匹配，认证信息不参与设备识别度计算
            </Typography.Text>
          </div>
          {item.auth_bindings.some((binding) => binding.ambiguous) && (
            <Alert
              type="warning"
              showIcon
              title="存在多个当前认证会话"
              description="以下记录均为精确命中，但不能作为唯一归属展示。"
            />
          )}
          <div className="router-auth-binding-list">
            {item.auth_bindings.map((binding) => (
              <article
                className={
                  binding.ambiguous
                    ? 'router-auth-binding router-auth-binding-ambiguous'
                    : 'router-auth-binding'
                }
                key={`${binding.source}-${binding.session_id}`}
              >
                <div>
                  <strong>{binding.account_id}</strong>
                  {binding.ambiguous && <Tag color="warning">归属有歧义</Tag>}
                </div>
                <Descriptions
                  column={{ xs: 1, sm: 2, lg: 3 }}
                  size="small"
                  items={[
                    { key: 'ips', label: '认证分配 IP', children: binding.assigned_ips.join('、') },
                    { key: 'mac', label: '认证 MAC', children: binding.mac || '' },
                    {
                      key: 'basis',
                      label: '匹配依据',
                      children:
                        binding.match_basis === 'exact_endpoint'
                          ? '终端标识精确匹配'
                          : 'MAC 精确匹配',
                    },
                    { key: 'vlan', label: 'VLAN', children: binding.vlan || '' },
                    { key: 'nas', label: 'NAS', children: binding.nas_ip || '' },
                    { key: 'access', label: '接入标识', children: binding.access_id || '' },
                    { key: 'started', label: '会话开始', children: formatTime(binding.started_at) },
                    {
                      key: 'confirmed',
                      label: '最近校准',
                      children: formatTime(binding.last_confirmed_at),
                    },
                    { key: 'source', label: '来源', children: binding.source },
                  ].filter((entry) => entry.children !== '')}
                />
              </article>
            ))}
          </div>
        </section>
      )}
      {item.current ? (
        <section className="surface router-detail-section">
          <Typography.Title level={4}>设备识别度构成</Typography.Title>
          <ConfidenceBadge
            value={displayPercent}
            statusText={routerStatusLabels[item.status]}
            danger={item.status === 'confirmed'}
          />
          <ScoreComponents components={scoreComponents} />
        </section>
      ) : (
        <section className="surface router-detail-section">
          <details className="router-historical-score">
            <summary>查看历史设备识别度（{displayPercent}%）</summary>
            <Typography.Paragraph type="secondary">
              历史判定：{routerStatusLabels[item.status]}。历史设备识别度不代表当前风险或设备确认。
            </Typography.Paragraph>
            <ScoreComponents components={scoreComponents} />
          </details>
        </section>
      )}
      <section className="surface router-detail-section">
        <RouterEnforcementSection item={item} open />
      </section>
      <section className="surface router-detail-section">
        <div className="router-detail-section-heading">
          <Typography.Title level={4}>当前有效证据</Typography.Title>
          <Typography.Text type="secondary">
            {evidence.length} 条，已隐藏过期和旧规则记录
          </Typography.Text>
        </div>
        {evidence.length ? (
          <Timeline
            items={evidence.map((entry) => ({
              color:
                entry.conflict || entry.exclusion
                  ? 'red'
                  : entry.strength === 'strong'
                    ? 'green'
                    : 'blue',
              content: <EvidenceItem item={entry} />,
            }))}
          />
        ) : (
          <AppEmptyState description="暂无有效证据" />
        )}
      </section>
      <section className="surface router-detail-section">
        <div className="router-detail-section-heading">
          <Typography.Title level={4}>判定历史</Typography.Title>
          <Typography.Text type="secondary">相同状态和分数的重复计算已折叠</Typography.Text>
        </div>
        <Timeline
          items={history.map((entry) => ({
            content: (
              <div className="router-history-item">
                <strong>
                  {routerStatusLabels[entry.status]} · {entry.confidence}%
                </strong>
                <span>{formatTime(entry.changed_at)}</span>
                {entry.conflicts.length > 0 && (
                  <span>
                    {entry.conflicts.map((value) => conflictLabels[value] || value).join('；')}
                  </span>
                )}
              </div>
            ),
          }))}
        />
      </section>
      <details className="shared-trace-tech-details">
        <summary>技术明细（供开发/排障展开）</summary>
        <div className="shared-trace-tech-body">
          <span>评估编号：{item.assessment_id}</span>
          {item.rule_version && <span>规则版本：{item.rule_version}</span>}
          {evidence.flatMap((entry) => entry.event_ids).length > 0 && (
            <span>
              原始事件：
              {Array.from(new Set(evidence.flatMap((entry) => entry.event_ids)))
                .slice(0, 12)
                .map((eventId, index) => (
                  <Link
                    key={eventId}
                    className="shared-trace-tech-link"
                    to={`/events/${encodeURIComponent(eventId)}`}
                  >
                    事件 #{index + 1}
                  </Link>
                ))}
            </span>
          )}
        </div>
      </details>
    </main>
  )
}

function ScoreComponents({
  components,
}: {
  components: { source_family: string; evidence_id: string; score: number; explanation: string }[]
}) {
  return (
    <div className="router-score-grid">
      {components.map((component) => (
        <article key={`${component.source_family}-${component.evidence_id}`}>
          <strong>
            {routerSourceLabels[component.source_family] || component.source_family} ·{' '}
            {component.score > 0 ? '+' : ''}
            {component.score}
          </strong>
          <span>{component.explanation}</span>
        </article>
      ))}
    </div>
  )
}

function EvidenceItem({ item }: { item: RouterEvidence }) {
  const strength = routerStrengthLabels[item.strength] || ''
  const association = routerAssociationLabels[item.association_quality] || ''
  return (
    <article className="router-evidence-item">
      <div className="router-evidence-heading">
        <strong>{routerSourceLabels[item.source_family] || item.source_family}</strong>
        <Space wrap>
          {strength && <Tag>{strength}</Tag>}
          <Tag>
            {item.score > 0 ? '+' : ''}
            {item.score}%
          </Tag>
          {item.exclusion && <Tag color="error">排除规则</Tag>}
          {item.ambiguous && <Tag color="warning">关联不唯一</Tag>}
        </Space>
      </div>
      {item.raw_value && <div className="router-evidence-value">{item.raw_value}</div>}
      <Typography.Text>{item.explanation}</Typography.Text>
      <Typography.Text type="secondary">
        观测时间：{formatTime(item.first_seen)} 至 {formatTime(item.last_seen)}
      </Typography.Text>
      {association && (
        <Typography.Text type="secondary">
          关联方式：{association}
          {item.association_reason ? ` · ${item.association_reason}` : ''}
        </Typography.Text>
      )}
    </article>
  )
}

function meaningfulHistory<T extends { status: string; confidence: number; conflicts?: string[] }>(
  items: T[] = [],
) {
  return (items || []).filter((item, index) => {
    if (index === 0) return true
    const previous = items[index - 1]
    return (
      item.status !== previous.status ||
      item.confidence !== previous.confidence ||
      [...(item.conflicts || [])].sort().join('|') !==
        [...(previous.conflicts || [])].sort().join('|')
    )
  })
}

function formatTime(value?: string) {
  return formatDateTime(value)
}
