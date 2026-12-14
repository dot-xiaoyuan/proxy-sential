import '../../styles/pages/reports.css'
import { lazy, Suspense, useMemo, type ReactNode } from 'react'
import type { UseQueryResult } from '@tanstack/react-query'
import {
  BarChartOutlined,
  DeploymentUnitOutlined,
  LaptopOutlined,
  SafetyCertificateOutlined,
  TeamOutlined,
} from '@ant-design/icons'
import { Select, Tag } from 'antd'
import { Link } from 'react-router-dom'

import { routerStatusLabels } from '../../entities/device/routerLabels'
import { request } from '../../shared/api/client'
import type { components } from '../../shared/api/generated'
import {
  useDeviceRecognitionSummary,
  useSession,
} from '../../shared/api/queries'
import { sharedQueryKeys } from '../../shared/api/sharedQueryKeys'
import { can } from '../../shared/auth/permissions'
import { AppErrorAlert, AppLoadingState, formatDateTime } from '../../shared/ui'
import { AppChart, type AppChartOption } from '../../shared/ui/AppChart'
import { displayField, statusColor, statusText } from '../../shared/ui/status'
import { useUrlState } from '../../shared/ui/useUrlState'
import { EndpointRecognitionChart } from './EndpointRecognitionChart'
import { useReportQuery } from './useReportQuery'

type RouterObservationReport = components['schemas']['RouterObservationReport']
type SharedDecisionTrend = components['schemas']['SharedDecisionTrend']

const SharedTrendChart = lazy(() =>
  import('./SharedTrendChart').then((module) => ({ default: module.SharedTrendChart })),
)

type SharedStatus = {
  checked_at?: string
  collection?: {
    state?: string
    sources?: {
      source?: string
      sensor_id?: string
      campus_id?: string
      access_domain?: string
      state?: string
      covered_to?: string | null
    }[]
  }
  materialization?: {
    state?: string
    pending?: number
    failed?: number
    oldest_pending_at?: string | null
  }
  policy?: { coverage_partial?: number }
  attribution?: { insufficient?: number }
}

const sourceLabels: Record<string, string> = {
  'packet-sidecar': '报文采集',
  'handshake-sidecar': '握手采集',
  'flow-syn-sidecar': 'TCP SYN 采集',
}

const coverageLabels: Record<string, string> = {
  healthy: '覆盖完整',
  partial: '覆盖不足',
  insufficient: '覆盖不足',
  waiting: '等待覆盖',
  pending: '等待检查',
  stale: '覆盖已过期',
  unavailable: '来源不可用',
  failed: '采集失败',
  disabled: '已停用',
}

const decisionLabels = { matched: '策略命中', insufficient: '待确认', expired: '已结束' }

const windowOptions = [
  { value: '15m', label: '近 15 分钟' },
  { value: '1h', label: '近 1 小时' },
]

const recognitionWindowOptions = [
  { value: '15m', label: '近 15 分钟' },
  { value: '1h', label: '近 1 小时' },
  { value: '24h', label: '近 24 小时' },
  { value: '7d', label: '近 7 天' },
]

const recognitionWindowFooterLabels: Record<string, string> = {
  '15m': '近 15 分钟活跃',
  '1h': '近 1 小时活跃',
  '24h': '近 24 小时活跃',
  '7d': '近 7 天活跃',
}

function ReportPanel<T>({
  icon,
  title,
  query,
  extra,
  children,
}: {
  icon?: ReactNode
  title: string
  query: UseQueryResult<T, Error>
  extra?: ReactNode
  children: (data: T) => ReactNode
}) {
  return (
    <section className="surface report-panel" aria-label={title}>
      <header className="report-panel-heading">
        <div className="overview-panel-heading">
          {icon && <span className="overview-panel-icon">{icon}</span>}
          <h2>{title}</h2>
        </div>
        {extra}
      </header>
      {query.isPending ? (
        <AppLoadingState rows={3} />
      ) : query.isError || query.data === undefined ? (
        <AppErrorAlert title={`${title}读取失败`} message="刷新报表可重试。" />
      ) : (
        children(query.data)
      )}
    </section>
  )
}

type Metric = { label: string; value: number; tone?: 'blue' | 'amber' | 'slate' }

function MeterChart({ label, items, max }: { label: string; items: Metric[]; max: number }) {
  return (
    <div className="report-meters" role="group" aria-label={label}>
      {items.map((item, index) => (
        <div className={`report-meter tone-${item.tone ?? 'blue'}`} key={item.label}>
          <div className="report-meter-label">
            <span id={`${label}-${index}`}>{item.label}</span>
            <strong>{(item.value ?? 0).toLocaleString('zh-CN')}</strong>
          </div>
          <meter
            min={0}
            max={Math.max(max || 1, 1)}
            value={item.value ?? 0}
            aria-labelledby={`${label}-${index}`}
          />
        </div>
      ))}
    </div>
  )
}

function RouterBrandBarChart({
  brands,
}: {
  brands: Array<{ brand: string; count: number }>
}) {
  const option = useMemo<AppChartOption>(() => {
    const rev = [...brands].slice(0, 6).reverse()
    return {
      animation: false,
      tooltip: {
        trigger: 'axis',
        appendToBody: true,
        confine: true,
        axisPointer: { type: 'none' },
        backgroundColor: '#ffffff',
        borderColor: '#e2e8f0',
        borderWidth: 1,
        textStyle: { color: '#0f172a', fontSize: 12 },
        extraCssText:
          'box-shadow: 0 8px 24px rgba(15, 23, 42, 0.12); border-radius: 8px; padding: 8px 12px;',
        formatter: (params: unknown) => {
          const item = Array.isArray(params) ? params[0] : params
          const row = item as { name?: string; value?: unknown }
          if (!row?.name) return ''
          return `${row.name}：<strong>${Number(row.value ?? 0).toLocaleString('zh-CN')}</strong> 台`
        },
      },
      grid: { left: 96, right: 44, top: 6, bottom: 6, containLabel: false },
      xAxis: { type: 'value', show: false },
      yAxis: {
        type: 'category',
        data: rev.map((b) => b.brand),
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: { color: '#334155', fontSize: 12, width: 88, overflow: 'truncate' },
      },
      series: [
        {
          type: 'bar',
          barWidth: 14,
          showBackground: true,
          backgroundStyle: { color: '#f1f5f9', borderRadius: 4 },
          data: rev.map((b, i) => ({
            value: b.count,
            itemStyle: {
              borderRadius: 4,
              color:
                i === rev.length - 1 ? '#2257a7' : i >= rev.length - 3 ? '#3b82f6' : '#60a5fa',
            },
          })),
          label: {
            show: true,
            position: 'right',
            distance: 8,
            color: '#0f172a',
            fontSize: 12,
            fontWeight: 600,
            formatter: (p: { value?: unknown }) => Number(p.value ?? 0).toLocaleString('zh-CN'),
          },
        },
      ],
    }
  }, [brands])

  return (
    <AppChart
      ariaLabel="路由器品牌 Top 分布"
      className="report-brand-echarts"
      option={option}
    />
  )
}

export function RouterReport() {
  const query = useReportQuery(sharedQueryKeys.routerSummary, (signal) =>
    request<RouterObservationReport>('/router-observations/summary', { signal }),
  )
  return (
    <ReportPanel icon={<DeploymentUnitOutlined />} title="路由器识别与品牌分布" query={query}>
      {({ as_of, candidate = 0, likely = 0, confirmed = 0, top_brands = [] }) => {
        const total = candidate + likely + confirmed
        return (
          <>
            <div className="report-total">
              <strong>{total.toLocaleString('zh-CN')}</strong>
              <span>台有效观测路由（已确认 {confirmed.toLocaleString('zh-CN')} 台）</span>
            </div>
            <dl className="report-facts">
              <div>
                <dt>{routerStatusLabels.confirmed}</dt>
                <dd>{confirmed.toLocaleString('zh-CN')}</dd>
              </div>
              <div>
                <dt>{routerStatusLabels.likely}</dt>
                <dd>{likely.toLocaleString('zh-CN')}</dd>
              </div>
              <div>
                <dt>{routerStatusLabels.candidate}</dt>
                <dd>{candidate.toLocaleString('zh-CN')}</dd>
              </div>
            </dl>
            {top_brands.length > 0 && (
              <div className="report-brand-ranking">
                <h3>路由器品牌 Top 分布</h3>
                <RouterBrandBarChart brands={top_brands} />
              </div>
            )}
            <footer className="report-panel-footer">
              <time className="report-meta" dateTime={as_of}>
                {formatDateTime(as_of)}
              </time>
              <Link className="report-link" to="/devices?tab=network&routers_view=router">
                查看路由器台账
              </Link>
            </footer>
          </>
        )
      }}
    </ReportPanel>
  )
}

export function EndpointCoverageReport() {
  const { data: session } = useSession()
  const canReadIdentity = can(session, 'identity:read')
  const [window, setWindow] = useUrlState('recognition_window', '15m', ['15m', '1h', '24h', '7d'])
  const query = useDeviceRecognitionSummary(canReadIdentity, window)

  if (!canReadIdentity) return null

  return (
    <ReportPanel
      icon={<LaptopOutlined />}
      title="终端识别覆盖率与系统/厂商分布"
      query={query}
      extra={
        <Select
          className="report-select"
          aria-label="终端统计时段"
          value={window}
          options={recognitionWindowOptions}
          onChange={setWindow}
          virtual={false}
        />
      }
    >
      {(summary) => (
        <>
          <EndpointRecognitionChart summary={summary} window={window} />
          <footer className="report-panel-footer">
            <span className="report-meta">
              <time dateTime={summary.as_of}>{formatDateTime(summary.as_of)}</time> ·{' '}
              {recognitionWindowFooterLabels[window] ?? '近 15 分钟活跃'}
            </span>
            <Link className="report-link" to={`/devices?tab=terminal&window=${window}`}>
              查看终端列表
            </Link>
          </footer>
        </>
      )}
    </ReportPanel>
  )
}

export function SharingTrendReport() {
  const [window, setWindow] = useUrlState('window', '1h', ['15m', '1h'])
  const query = useReportQuery(sharedQueryKeys.sharedTrend(window), (signal) =>
    request<SharedDecisionTrend>(`/policy-decisions/shared-trend?window=${window}`, { signal }),
  )
  return (
    <ReportPanel
      icon={<BarChartOutlined />}
      title="共享上网判定趋势"
      query={query}
      extra={
        <Select
          className="report-select"
          aria-label="共享趋势时间窗口"
          value={window}
          options={windowOptions}
          onChange={setWindow}
          virtual={false}
        />
      }
    >
      {({ to, buckets, bucket_minutes }) => {
        const totals = buckets.reduce(
          (total, item) => ({
            matched: total.matched + item.matched,
            insufficient: total.insufficient + item.insufficient,
            expired: total.expired + item.expired,
          }),
          { matched: 0, insufficient: 0, expired: 0 },
        )
        return (
          <>
            <dl className="report-facts">
              {(Object.keys(decisionLabels) as Array<keyof typeof decisionLabels>).map((key) => (
                <div key={key}>
                  <dt>{decisionLabels[key]}</dt>
                  <dd>{totals[key].toLocaleString('zh-CN')}</dd>
                </div>
              ))}
            </dl>
            {totals.matched + totals.insufficient + totals.expired > 0 ? (
              <Suspense fallback={<AppLoadingState rows={2} />}>
                <SharedTrendChart buckets={buckets} />
              </Suspense>
            ) : (
              <p className="report-no-trend">窗口内暂无已记录的判定</p>
            )}
            <p className="report-meta">
              每 {bucket_minutes} 分钟的判定记录数，同一对象可能多次判定。
            </p>
            <footer className="report-panel-footer">
              <span className="report-meta">
                截至 <time dateTime={to}>{formatDateTime(to)}</time>
              </span>
              <Link className="report-link" to="/shared-access">
                进入共享监测与处置
              </Link>
            </footer>
          </>
        )
      }}
    </ReportPanel>
  )
}

function CoverageTag({ state, aggregate = false }: { state?: string; aggregate?: boolean }) {
  const label =
    aggregate && state === 'healthy'
      ? '覆盖正常'
      : (coverageLabels[state ?? ''] ?? displayField(statusText(state)))
  return label ? (
    <Tag className="report-status" color={statusColor(state)}>
      {label}
    </Tag>
  ) : null
}

export function SharedBehaviorReport() {
  const [window, setWindow] = useUrlState('sharing_window', '15m', ['15m', '1h', 'today'])
  const query = useReportQuery(sharedQueryKeys.sharedSummary(window), (signal) =>
    request<components['schemas']['SharedBehaviorReport']>(
      '/shared-access/observations/summary?window=' + window,
      { signal },
    ),
  )
  return (
    <ReportPanel
      icon={<TeamOutlined />}
      title="共享上网账号统计"
      query={query}
      extra={
        <Select
          aria-label="共享统计时段"
          value={window}
          onChange={setWindow}
          options={[...windowOptions, { value: 'today', label: '今日' }]}
        />
      }
    >
      {(report) => {
        const secondaryRows = [
          ['outlets', '疑似共享终端', report.outlets],
          ['accounts', '已关联认证账号', report.accounts],
          ['unattributed', '暂未关联账号', report.unattributed],
          ['router_pending', '待复核路由器', report.router_pending],
          ['exempt', '白名单豁免', report.exempt],
          ['cases', '生成案件数', report.cases],
          ['actions', '仅记录打击数', report.actions],
        ] as const
        const link = (outcome: string) =>
          '/shared-access?' +
          new URLSearchParams({
            from: report.from ?? '',
            to: report.as_of,
            outcome,
          })
        return (
          <>
            <dl className="report-facts">
              <div>
                <dt>确认共享账号</dt>
                <dd>{(report.confirmed ?? 0).toLocaleString('zh-CN')}</dd>
              </div>
              <div>
                <dt>路由器共享</dt>
                <dd>{(report.router ?? 0).toLocaleString('zh-CN')}</dd>
              </div>
              <div>
                <dt>多终端共享</dt>
                <dd>{(report.multiple ?? 0).toLocaleString('zh-CN')}</dd>
              </div>
            </dl>
            <div className="sharing-metric-tiles">
              {secondaryRows.map(([key, label, count]) => (
                <Link className="sharing-metric-tile" key={key} to={link(key)}>
                  <span>{label}</span>
                  <strong>{(count ?? 0).toLocaleString('zh-CN')}</strong>
                </Link>
              ))}
            </div>
            <footer className="report-panel-footer">
              <span className="report-meta">
                {formatDateTime(report.from)} 至 {formatDateTime(report.as_of)}
              </span>
              <Link className="report-link" to={link('outlets')}>
                进入共享监测与处置
              </Link>
            </footer>
          </>
        )
      }}
    </ReportPanel>
  )
}

export function SharingCoverageReport() {
  const query = useReportQuery(sharedQueryKeys.sharedCoverageStatus, (signal) =>
    request<SharedStatus>('/shared-access/status', { signal }),
  )
  return (
    <ReportPanel icon={<SafetyCertificateOutlined />} title="共享识别卡点" query={query}>
      {({ collection, materialization, policy, attribution, checked_at }) => {
        const issues = [
          { label: '采集覆盖不足', value: policy?.coverage_partial },
          { label: '暂未关联账号', value: attribution?.insufficient },
          { label: '判定待处理', value: materialization?.pending },
          { label: '判定处理失败', value: materialization?.failed },
        ].filter((item): item is { label: string; value: number } => item.value !== undefined)
        const sources = collection?.sources ?? []
        return (
          <>
            <div className="report-coverage-grid">
              <div>
                <h3>当前共享任务</h3>
                {issues.length ? (
                  <>
                    <MeterChart
                      label="当前共享任务卡点"
                      max={Math.max(...issues.map((item) => item.value))}
                      items={issues}
                    />
                    <p className="report-meta">各项可能重叠，数量按任务统计。</p>
                    {formatDateTime(materialization?.oldest_pending_at) && (
                      <p className="report-meta">
                        最早待办 {formatDateTime(materialization?.oldest_pending_at)}
                      </p>
                    )}
                  </>
                ) : (
                  <p className="report-meta">暂无任务统计</p>
                )}
              </div>
              <div>
                <h3 className="report-coverage-heading">
                  采集覆盖水位 <CoverageTag state={collection?.state} aggregate />
                </h3>
                {sources.length ? (
                  <ul className="report-coverage-list">
                    {sources.map((item, index) => (
                      <li
                        key={`${item.source}/${item.sensor_id}/${item.campus_id}/${item.access_domain}/${index}`}
                      >
                        <div className="report-coverage-source">
                          <strong>
                            {sourceLabels[item.source ?? ''] ?? item.source ?? '采集来源'}
                          </strong>
                          {[item.sensor_id, item.campus_id, item.access_domain].some(Boolean) && (
                            <span className="report-meta">
                              {[item.sensor_id, item.campus_id, item.access_domain]
                                .filter(Boolean)
                                .join(' · ')}
                            </span>
                          )}
                        </div>
                        <CoverageTag state={item.state} />
                        {formatDateTime(item.covered_to) && (
                          <time className="report-meta" dateTime={item.covered_to ?? undefined}>
                            {formatDateTime(item.covered_to)}
                          </time>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="report-meta">暂无采集覆盖记录</p>
                )}
                {formatDateTime(checked_at) && (
                  <p className="report-meta">检查于 {formatDateTime(checked_at)}</p>
                )}
              </div>
            </div>
          </>
        )
      }}
    </ReportPanel>
  )
}
