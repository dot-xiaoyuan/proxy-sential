import '../../styles/pages/reports.css'
import { lazy, Suspense, type ReactNode } from 'react'
import type { UseQueryResult } from '@tanstack/react-query'
import { Progress, Segmented, Select, Tag } from 'antd'
import { Link } from 'react-router-dom'

import { routerStatusLabels } from '../../entities/device/routerLabels'
import { request } from '../../shared/api/client'
import type { components } from '../../shared/api/generated'
import {
  useActivityReport,
  useDeviceRecognitionSummary,
  useSession,
} from '../../shared/api/queries'
import { can } from '../../shared/auth/permissions'
import { AppErrorAlert, AppLoadingState, formatDateTime } from '../../shared/ui'
import { displayField, statusColor, statusText } from '../../shared/ui/status'
import { useUrlState } from '../../shared/ui/useUrlState'
import { DeviceTypeDistributionChart } from './DeviceTypeDistributionChart'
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

function ReportPanel<T>({
  title,
  query,
  extra,
  children,
}: {
  title: string
  query: UseQueryResult<T, Error>
  extra?: ReactNode
  children: (data: T) => ReactNode
}) {
  return (
    <section className="surface report-panel" aria-label={title}>
      <header className="report-panel-heading">
        <h2>{title}</h2>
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

export function RouterReport() {
  const query = useReportQuery('router-summary', (signal) =>
    request<RouterObservationReport>('/router-observations/summary', { signal }),
  )
  return (
    <ReportPanel title="路由器识别与品牌分布" query={query}>
      {({ as_of, candidate = 0, likely = 0, confirmed = 0, top_brands = [] }) => {
        const total = candidate + likely + confirmed
        const topMax = top_brands.length ? Math.max(...top_brands.map((b) => b.count), 1) : 1
        return (
          <>
            <div className="report-total">
              <strong>{total.toLocaleString('zh-CN')}</strong>
              <span>台当前在线路由（已确认 {confirmed.toLocaleString('zh-CN')} 台）</span>
            </div>
            <MeterChart
              label="路由器身份状态"
              max={total}
              items={[
                { label: routerStatusLabels.confirmed, value: confirmed, tone: 'blue' },
                { label: routerStatusLabels.likely, value: likely, tone: 'amber' },
                { label: routerStatusLabels.candidate, value: candidate, tone: 'slate' },
              ]}
            />
            {top_brands.length > 0 && (
              <div className="report-brand-ranking">
                <h3>路由器品牌 Top 分布</h3>
                <div className="report-brand-list">
                  {top_brands.slice(0, 6).map((item) => (
                    <div className="report-brand-row" key={item.brand}>
                      <div className="report-meter-label">
                        <span>{item.brand}</span>
                        <strong>
                          {item.count.toLocaleString('zh-CN')} 台（
                          {total > 0 ? ((item.count / total) * 100).toFixed(1) : '0'}%）
                        </strong>
                      </div>
                      <Progress
                        percent={Math.round((item.count / topMax) * 100)}
                        showInfo={false}
                        size="small"
                      />
                    </div>
                  ))}
                </div>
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

export function HighRiskAreaReport() {
  const { data: session } = useSession()
  const canReadDpi = can(session, 'dpi:read')
  const [dimension, setDimension] = useUrlState('area_dim', 'campus', ['campus', 'department'])
  const query = useActivityReport({ window: '24h', dimension, limit: 6 }, canReadDpi)

  if (!canReadDpi) return null

  return (
    <ReportPanel
      title="活跃区域分布（近 24 小时）"
      query={query}
      extra={
        <Segmented
          size="small"
          aria-label="区域统计维度"
          value={dimension}
          options={[
            { label: '按校区', value: 'campus' },
            { label: '按院系', value: 'department' },
          ]}
          onChange={(val) => setDimension(String(val))}
        />
      }
    >
      {(report) => {
        const items = (report.items ?? []).filter((item) => item.label && item.count > 0)
        return (
          <>
            <div className="report-total">
              <strong>{report.total.toLocaleString('zh-CN')}</strong>
              <span>条区域活跃记录（已归属 {report.classified_count.toLocaleString('zh-CN')} 条）</span>
            </div>
            {items.length > 0 ? (
              <div className="report-brand-list">
                {items.map((item) => {
                  const pct = Math.round(item.share * 1000) / 10
                  return (
                    <div className="report-brand-row" key={item.key || item.label}>
                      <div className="report-meter-label">
                        <span>{item.label}</span>
                        <strong>
                          {item.count.toLocaleString('zh-CN')}（{pct.toFixed(1)}%）
                        </strong>
                      </div>
                      <Progress percent={Math.min(100, pct)} showInfo={false} size="small" />
                    </div>
                  )
                })}
              </div>
            ) : (
              <p className="report-no-trend">当前时段暂无可统计的区域分布</p>
            )}
            <footer className="report-panel-footer">
              <span className="report-meta">统计口径：近 24 小时可归属活跃事件</span>
              <Link className="report-link" to="/shared-access">
                进入共享排查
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
  const query = useDeviceRecognitionSummary(canReadIdentity)

  if (!canReadIdentity) return null

  return (
    <ReportPanel title="在线终端类型分布与识别覆盖率" query={query}>
      {(summary) => (
        <>
          <DeviceTypeDistributionChart summary={summary} />
          <footer className="report-panel-footer">
            <span className="report-meta">
              统计时间 {formatDateTime(summary.as_of)} · 分母为实际在线可观测设备
            </span>
            <Link className="report-link" to="/devices?tab=terminal">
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
  const query = useReportQuery(`shared-trend-${window}`, (signal) =>
    request<SharedDecisionTrend>(`/policy-decisions/shared-trend?window=${window}`, { signal }),
  )
  return (
    <ReportPanel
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
      {({ from, to, buckets, bucket_minutes }) => {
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
              <Link
                className="report-link"
                to={`/actions?${new URLSearchParams({
                  tab: 'decisions',
                  decision_result: 'all',
                  decision_from: from,
                  decision_to: to,
                })}`}
              >
                查看策略打击记录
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
  const query = useReportQuery('shared-observation-summary-' + window, (signal) =>
    request<components['schemas']['SharedBehaviorReport']>(
      '/shared-access/observations/summary?window=' + window,
      { signal },
    ),
  )
  return (
    <ReportPanel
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
        const rows = [
          ['outlets', '疑似共享出口', report.outlets],
          ['accounts', '已关联认证账号', report.accounts],
          ['unattributed', '暂未关联账号', report.unattributed],
          ['router_pending', '待复核路由器账号', report.router_pending],
          ['exempt', '白名单豁免账号', report.exempt],
          ['confirmed', '确认共享账号', report.confirmed],
          ['router', '路由器共享账号', report.router],
          ['multiple', '多终端共享账号', report.multiple],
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
            <div className="report-total">
              <strong>{report.confirmed}</strong>
              <span>个账号确认共享上网</span>
            </div>
            <dl className="sharing-report-counts">
              {rows.map(([key, label, count]) => (
                <div key={key}>
                  <dt>
                    <Link to={link(key)}>{label}</Link>
                  </dt>
                  <dd>{count?.toLocaleString('zh-CN')}</dd>
                </div>
              ))}
            </dl>
            <footer className="report-panel-footer">
              <span className="report-meta">
                {formatDateTime(report.from)} 至 {formatDateTime(report.as_of)}
              </span>
              <Link to={link('outlets')}>查看共享上网排查</Link>
            </footer>
          </>
        )
      }}
    </ReportPanel>
  )
}

export function SharingCoverageReport() {
  const query = useReportQuery('shared-coverage', (signal) =>
    request<SharedStatus>('/shared-access/status', { signal }),
  )
  return (
    <ReportPanel title="共享识别卡点" query={query}>
      {({ collection, materialization, policy, attribution, checked_at }) => {
        const issues = [
          { label: '采集覆盖不足', value: policy?.coverage_partial },
          { label: '身份归因不足', value: attribution?.insufficient },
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
