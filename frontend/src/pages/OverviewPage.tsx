import '../styles/pages/overview.css'
import '../styles/pages/reports.css'
import { lazy, Suspense, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  AlertOutlined,
  CheckCircleOutlined,
  DashboardOutlined,
  DeploymentUnitOutlined,
  LaptopOutlined,
  RightOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons'
import { Card, Select, Tag, Typography } from 'antd'

import { request } from '../shared/api/client'
import type { components } from '../shared/api/generated'
import {
  useDeviceRecognitionSummary,
  useOrganization,
  useOverview,
  useSession,
  useSystemStatus,
} from '../shared/api/queries'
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
import { DeviceTypeDistributionChart } from '../features/reports/DeviceTypeDistributionChart'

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
  const recognitionSummary = useDeviceRecognitionSummary(canReadIdentity)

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
  const onlineEndpointsCount = recognitionSummary.data?.total_endpoints ?? totalRiskObjects
  const typeRecognitionRate = recognitionSummary.data?.coverage?.device_type?.rate
  const hostRuntime = system.data?.runtime?.host
  const hostCpuText =
    typeof hostRuntime?.cpu_used_percent === 'number'
      ? `CPU ${hostRuntime.cpu_used_percent.toFixed(1)}%`
      : typeof hostRuntime?.load_1 === 'number'
        ? `负载 ${hostRuntime.load_1.toFixed(2)}`
        : ''
  const hostMemText =
    typeof hostRuntime?.memory_used_percent === 'number'
      ? `内存 ${hostRuntime.memory_used_percent.toFixed(1)}%`
      : ''
  const hostDiskText =
    typeof hostRuntime?.root_filesystem?.used_percent === 'number'
      ? `磁盘 ${hostRuntime.root_filesystem.used_percent.toFixed(1)}%`
      : ''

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

      <section className="metric-grid overview-metric-grid" aria-label="防代理核心实时指标">
        {canReadIdentity ? (
          <Link className="overview-metric-link" to="/devices?tab=terminal">
            <AppMetricCard
              icon={<LaptopOutlined className="text-primary-color" />}
              statusColor="blue"
              statusText={
                typeof typeRecognitionRate === 'number'
                  ? `类型识别 ${(typeRecognitionRate * 100).toFixed(1)}%`
                  : '查看终端'
              }
              title="当前在线终端数"
              value={onlineEndpointsCount}
            />
          </Link>
        ) : (
          <AppMetricCard
            icon={<CheckCircleOutlined className="text-success-color" />}
            statusColor="green"
            statusText="实时统计"
            title="当前监测终端"
            value={totalRiskObjects}
          />
        )}
        <Link className="overview-metric-link" to="/shared-access">
          <AppMetricCard
            icon={<AlertOutlined className="text-danger-color" />}
            statusColor={overdueCases > 0 ? 'red' : 'blue'}
            statusText={overdueCases > 0 ? `超时 ${overdueCases} 条` : '进入排查'}
            title="当前共享上网账号"
            value={openCases}
          />
        </Link>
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
        {canReadPolicies ? (
          <Link className="overview-metric-link" to="/actions?tab=decisions">
            <AppMetricCard
              icon={<SafetyCertificateOutlined className="text-primary-color" />}
              statusColor="blue"
              statusText="近 1 小时 · 仅记录"
              title="策略命中记录"
              value={trendTotals.matched}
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
      </section>

      <section className="overview-cockpit-grid" aria-label="实时设备分布与防代理脉搏">
        {canReadIdentity ? (
          <Card className="surface-card overview-panel" size="small">
            <PanelHeader
              icon={<LaptopOutlined />}
              title="当前在线终端类型分布"
              meta={
                <Link className="overview-panel-link" to="/devices?tab=terminal">
                  终端列表 <RightOutlined />
                </Link>
              }
            />
            {recognitionSummary.isPending ? (
              <AppLoadingState rows={4} />
            ) : recognitionSummary.isError || !recognitionSummary.data ? (
              <Alert type="warning" showIcon title="终端类型分布暂不可用" />
            ) : (
              <DeviceTypeDistributionChart summary={recognitionSummary.data} compact />
            )}
          </Card>
        ) : totalRiskObjects > 0 ? (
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
        ) : null}

        <Card className="surface-card overview-panel" size="small">
          <PanelHeader
            icon={<SafetyCertificateOutlined />}
            title="近 1 小时防代理打击脉搏与入口"
            meta={
              <Link className="overview-panel-link" to="/reports">
                完整报表 <RightOutlined />
              </Link>
            }
          />
          <div className="overview-cockpit-stack">
            {canReadPolicies && (
              <>
                {sharedTrend.isPending ? (
                  <AppLoadingState rows={2} />
                ) : sharedTrend.isError || !sharedTrend.data ? (
                  <Alert type="warning" showIcon title="共享趋势暂不可用" />
                ) : (
                  <Suspense fallback={<AppLoadingState rows={2} />}>
                    <SharedTrendChart buckets={sharedTrend.data.buckets} />
                  </Suspense>
                )}
              </>
            )}

            <div className="overview-quick-links">
              {canReadCases && (
                <Link className="overview-quick-link" to={`/shared-access?${context}`}>
                  <span>共享上网排查</span>
                  <RightOutlined />
                </Link>
              )}
              {canReadIdentity && (
                <Link className="overview-quick-link" to="/devices?tab=network">
                  <span>路由器台账与打击时间线</span>
                  <RightOutlined />
                </Link>
              )}
              {canReadActions && (
                <Link className="overview-quick-link" to="/actions?tab=decisions">
                  <span>策略处置台账（仅记录）</span>
                  <RightOutlined />
                </Link>
              )}
              {canReadPolicies && (
                <Link className="overview-quick-link" to="/policies">
                  <span>防代理策略配置</span>
                  <RightOutlined />
                </Link>
              )}
            </div>
          </div>
        </Card>
      </section>

      {system.data && (
        <section aria-label="系统运行状态简报">
          <Card className="surface-card overview-health-summary-card" size="small">
            <div className="overview-health-summary-bar">
              <div className="overview-health-summary-title">
                <DashboardOutlined />
                <span>系统负载简报</span>
              </div>
              <div className="overview-health-summary-chips">
                {hostCpuText && <Tag>{hostCpuText}</Tag>}
                {hostMemText && <Tag>{hostMemText}</Tag>}
                {hostDiskText && <Tag>{hostDiskText}</Tag>}
                <Tag color={degradedComponents.length > 0 ? 'orange' : 'green'}>
                  {degradedComponents.length > 0
                    ? `${degradedComponents.length} 项组件需关注`
                    : '服务全部正常'}
                </Tag>
                <Link className="overview-panel-link" to="/reports">
                  查看系统负载与完整报表 <RightOutlined />
                </Link>
              </div>
            </div>
          </Card>
        </section>
      )}
    </main>
  )
}
