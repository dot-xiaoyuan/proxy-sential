import '../styles/pages/overview.css'
import '../styles/pages/reports.css'
import { lazy, Suspense, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  AlertOutlined,
  CheckCircleOutlined,
  DatabaseOutlined,
  DeploymentUnitOutlined,
  RightOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons'
import { Card, Select, Tag, Typography } from 'antd'

import { routerStatusLabels } from './routerLabels'
import { request } from '../shared/api/client'
import type { components } from '../shared/api/generated'
import { useOrganization, useOverview, useSession, useSystemStatus } from '../shared/api/queries'
import type { RiskLevel } from '../shared/api/types'
import { can } from '../shared/auth/permissions'
import {
  AppErrorAlert,
  AppLoadingState,
  AppMetricCard,
  AppPageHeader,
  StatisticsTime,
  type ReportWindow,
} from '../shared/ui'
import { Notice as Alert } from '../shared/ui/Notice'
import { useUrlState } from '../shared/ui/useUrlState'

const SharedTrendChart = lazy(() =>
  import('../features/reports/SharedTrendChart').then((module) => ({
    default: module.SharedTrendChart,
  })),
)

type RouterObservationReport = components['schemas']['RouterObservationReport']
type SharedDecisionTrend = components['schemas']['SharedDecisionTrend']

const levelOrder: RiskLevel[] = ['confirmed', 'high', 'suspicious', 'normal']

const levelNames: Record<RiskLevel, string> = {
  confirmed: '确认违规',
  high: '高风险',
  suspicious: '疑似线索',
  normal: '正常终端',
}

const windowLabels: Record<string, string> = {
  '10m': '近 10 分钟',
  '1h': '近 1 小时',
  '24h': '近 24 小时',
  '7d': '近 7 天',
  '30d': '近 30 天',
}

function PanelHeader({ icon, title, meta }: { icon: ReactNode; title: string; meta?: ReactNode }) {
  return (
    <div className="overview-panel-header">
      <div className="overview-panel-heading">
        <span className="overview-panel-icon">{icon}</span>
        <Typography.Title level={4}>{title}</Typography.Title>
      </div>
      {meta && <div className="overview-panel-meta">{meta}</div>}
    </div>
  )
}

export function OverviewPage() {
  const [windowValue, setQuickWindow] = useUrlState('window', '1h', [
    '10m',
    '1h',
    '24h',
    '7d',
    '30d',
  ])
  const quickWindow = windowValue as ReportWindow
  const [campusId, setCampusId] = useUrlState('campus_id', '')
  const [sensorId] = useUrlState('sensor_id', '')
  const session = useSession()

  const context = new URLSearchParams({
    window: quickWindow,
    ...(campusId ? { campus_id: campusId } : {}),
    ...(sensorId ? { sensor_id: sensorId } : {}),
  }).toString()

  const canReadIdentity = can(session.data, 'identity:read')
  const canReadPolicies = can(session.data, 'policies:read')
  const canReadCases = can(session.data, 'cases:read')
  const canReadActions = can(session.data, 'actions:read')
  const canReadIngest = can(session.data, 'ingest:read')

  const organization = useOrganization(can(session.data, 'organization:read'))
  const overview = useOverview({
    window: quickWindow,
    sensor_id: sensorId || undefined,
    campus_id: campusId || undefined,
  })
  const system = useSystemStatus()

  const routerSummary = useQuery({
    queryKey: ['overview-router-summary'],
    queryFn: ({ signal }) =>
      request<RouterObservationReport>('/router-observations/summary', { signal }),
    enabled: canReadIdentity,
    staleTime: 60_000,
    retry: 0,
  })

  const sharedTrend = useQuery({
    queryKey: ['overview-shared-trend', '1h'],
    queryFn: ({ signal }) =>
      request<SharedDecisionTrend>('/policy-decisions/shared-trend?window=1h', { signal }),
    enabled: canReadPolicies,
    staleTime: 60_000,
    retry: 0,
  })

  if (overview.isLoading) {
    return <AppLoadingState rows={6} />
  }

  if (overview.isError || !overview.data) {
    return <AppErrorAlert title="防代理总览读取失败" message={overview.error?.message} />
  }

  const levelCounts = overview.data.level_counts
  const totalRiskObjects = levelOrder.reduce((total, level) => total + levelCounts[level], 0)
  const openCases = overview.data.open_case_count ?? overview.data.pending_reviews
  const overdueCases = overview.data.overdue_case_count ?? 0

  const routerTotal = routerSummary.data
    ? (routerSummary.data.candidate ?? 0) +
      (routerSummary.data.likely ?? 0) +
      (routerSummary.data.confirmed ?? 0)
    : undefined

  const trendTotals = (sharedTrend.data?.buckets ?? []).reduce(
    (acc, item) => ({
      matched: acc.matched + (item.matched ?? 0),
      insufficient: acc.insufficient + (item.insufficient ?? 0),
      expired: acc.expired + (item.expired ?? 0),
    }),
    { matched: 0, insufficient: 0, expired: 0 },
  )

  const healthComponents = Object.entries(system.data?.components ?? {}).filter(([, item]) =>
    Boolean(item.status),
  )
  const degradedComponents = healthComponents.filter(([, item]) =>
    ['unavailable', 'stale', 'delayed'].includes(item.status ?? ''),
  )

  return (
    <main className="page overview-page">
      <AppPageHeader
        onQuickWindowChange={setQuickWindow}
        quickWindow={quickWindow}
        quickWindows={['10m', '1h', '24h', '7d', '30d']}
        extra={
          <>
            <Tag color="blue">观察模式（仅记录，不自动断网）</Tag>
            {degradedComponents.length > 0 ? (
              canReadIngest ? (
                <Link to="/settings/sources?tab=diagnostics">
                  <Tag color="orange">系统提示：{degradedComponents.length} 项需排查</Tag>
                </Link>
              ) : (
                <Tag color="orange">系统提示：{degradedComponents.length} 项需排查</Tag>
              )
            ) : system.data ? (
              <Tag color="green">系统检测正常</Tag>
            ) : null}
            <Select
              aria-label="校区筛选"
              className="campus-filter"
              value={campusId}
              onChange={setCampusId}
              options={[
                { value: '', label: '全部校区' },
                ...(organization.data?.campuses ?? []).map((item) => ({
                  value: item.campus_id,
                  label: item.name,
                })),
              ]}
            />
          </>
        }
      />

      <StatisticsTime
        freshness={overview.data.data_freshness}
        value={overview.data.statistics_as_of}
      />

      <section className="metric-grid overview-metric-grid" aria-label="防代理核心治理指标">
        <Link className="overview-metric-link" to="/shared-access">
          <AppMetricCard
            icon={<AlertOutlined className="text-danger-color" />}
            statusColor={overdueCases > 0 ? 'red' : 'blue'}
            statusText={overdueCases > 0 ? `超时 ${overdueCases} 条` : '进入排查'}
            title="待处理共享事件"
            value={openCases}
          />
        </Link>
        {canReadPolicies ? (
          <Link className="overview-metric-link" to="/actions?tab=decisions">
            <AppMetricCard
              icon={<SafetyCertificateOutlined className="text-primary-color" />}
              statusColor="blue"
              statusText="近 1 小时 · 仅记录"
              title="确认违规命中"
              value={trendTotals ? trendTotals.matched : 0}
            />
          </Link>
        ) : (
          <AppMetricCard
            icon={<SafetyCertificateOutlined className="text-primary-color" />}
            statusColor="blue"
            statusText="疑似共享"
            title="疑似共享记录"
            value={overview.data.throughput.evidence}
          />
        )}
        {canReadIdentity ? (
          <Link className="overview-metric-link" to="/devices?tab=network&routers_view=router">
            <AppMetricCard
              icon={<DeploymentUnitOutlined className="text-primary-color" />}
              statusColor="green"
              statusText={
                routerSummary.data ? `已确认 ${routerSummary.data.confirmed} 台` : '查看路由器'
              }
              title="在线路由器数"
              value={routerTotal ?? 0}
            />
          </Link>
        ) : (
          <AppMetricCard
            icon={<CheckCircleOutlined className="text-success-color" />}
            statusColor="green"
            statusText="当前在线"
            title="异常账号"
            value={overview.data.throughput.risks}
          />
        )}
        <Link className="overview-metric-link" to="/reports">
          <AppMetricCard
            icon={<DatabaseOutlined className="text-primary-color" />}
            statusColor="blue"
            statusText={windowLabels[overview.data.window ?? quickWindow] ?? quickWindow}
            title="累计监测记录"
            value={overview.data.throughput.events}
          />
        </Link>
      </section>

      {(canReadPolicies || canReadIdentity) && (
        <section className="overview-cockpit-grid" aria-label="防代理治理态势">
          {canReadPolicies && (
            <Card className="surface-card overview-panel" size="small">
              <PanelHeader
                icon={<SafetyCertificateOutlined />}
                title="近 1 小时共享上网趋势"
                meta={
                  <Link className="overview-panel-link" to="/reports">
                    统计报表 <RightOutlined />
                  </Link>
                }
              />
              {sharedTrend.isPending ? (
                <AppLoadingState rows={3} />
              ) : sharedTrend.isError || !sharedTrend.data ? (
                <Alert type="warning" showIcon title="共享上网趋势暂不可用" />
              ) : (
                <div className="overview-trend-body">
                  <dl className="report-facts">
                    <div>
                      <dt>确认违规</dt>
                      <dd>{(trendTotals?.matched ?? 0).toLocaleString('zh-CN')}</dd>
                    </div>
                    <div>
                      <dt>疑似待核查</dt>
                      <dd>{(trendTotals?.insufficient ?? 0).toLocaleString('zh-CN')}</dd>
                    </div>
                    <div>
                      <dt>已下线</dt>
                      <dd>{(trendTotals?.expired ?? 0).toLocaleString('zh-CN')}</dd>
                    </div>
                  </dl>
                  <Suspense fallback={<AppLoadingState rows={3} />}>
                    <SharedTrendChart buckets={sharedTrend.data.buckets} />
                  </Suspense>
                </div>
              )}
            </Card>
          )}

          <Card className="surface-card overview-panel" size="small">
            <PanelHeader
              icon={<AlertOutlined />}
              title="路由器识别与快捷入口"
              meta={
                <Link className="overview-panel-link" to="/shared-access">
                  共享上网排查 <RightOutlined />
                </Link>
              }
            />
            <div className="overview-cockpit-stack">
              {canReadIdentity && routerSummary.data && (
                <div className="report-meters" role="group" aria-label="路由器识别分布">
                  {[
                    {
                      label: routerStatusLabels.confirmed,
                      value: routerSummary.data.confirmed ?? 0,
                      tone: 'blue',
                    },
                    {
                      label: routerStatusLabels.likely,
                      value: routerSummary.data.likely ?? 0,
                      tone: 'amber',
                    },
                    {
                      label: routerStatusLabels.candidate,
                      value: routerSummary.data.candidate ?? 0,
                      tone: 'slate',
                    },
                  ].map((item) => (
                    <div className={`report-meter tone-${item.tone}`} key={item.label}>
                      <div className="report-meter-label">
                        <span>{item.label}</span>
                        <strong>{(item.value ?? 0).toLocaleString('zh-CN')}</strong>
                      </div>
                      <meter min={0} max={Math.max(routerTotal ?? 1, 1)} value={item.value ?? 0} />
                    </div>
                  ))}
                </div>
              )}

              <div className="overview-quick-links">
                {canReadCases && (
                  <Link className="overview-quick-link" to={`/shared-access?${context}`}>
                    <span>共享上网排查</span>
                    <RightOutlined />
                  </Link>
                )}
                {canReadActions && (
                  <Link className="overview-quick-link" to="/actions?tab=decisions">
                    <span>违规处置记录</span>
                    <RightOutlined />
                  </Link>
                )}
                {canReadPolicies && (
                  <Link className="overview-quick-link" to="/policies">
                    <span>防代理策略配置</span>
                    <RightOutlined />
                  </Link>
                )}
                {canReadIdentity && (
                  <Link className="overview-quick-link" to="/devices?tab=network">
                    <span>在线路由器列表</span>
                    <RightOutlined />
                  </Link>
                )}
              </div>
            </div>
          </Card>
        </section>
      )}

      {totalRiskObjects > 0 && (
        <section className="overview-risk-summary">
          <Card className="surface-card overview-panel" size="small">
            <PanelHeader
              icon={<SafetyCertificateOutlined />}
              title="风险等级分布"
              meta={`${totalRiskObjects.toLocaleString()} 个终端`}
            />
            <div className="overview-risk-list">
              {levelOrder.map((level) => {
                const count = levelCounts[level]
                const percent = totalRiskObjects > 0 ? (count / totalRiskObjects) * 100 : 0
                if (count <= 0) return null
                return (
                  <div className={`overview-risk-item overview-risk-item-${level}`} key={level}>
                    <span className="overview-risk-dot" />
                    <span className="overview-risk-name">{levelNames[level]}</span>
                    <strong>{count.toLocaleString()}</strong>
                    <span className="overview-risk-percent">
                      {percent.toFixed(percent > 0 && percent < 1 ? 1 : 0)}%
                    </span>
                  </div>
                )
              })}
            </div>
          </Card>
        </section>
      )}
    </main>
  )
}
