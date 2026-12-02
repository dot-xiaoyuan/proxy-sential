import { Progress, Tag, Typography } from 'antd'
import {
  CloudServerOutlined,
  DashboardOutlined,
  HddOutlined,
} from '@ant-design/icons'
import { Link } from 'react-router-dom'
import { useIngestStatus, useSession, useSystemStatus } from '../../shared/api/queries'
import { can } from '../../shared/auth/permissions'
import { AppErrorAlert, AppLoadingState, formatDateTime } from '../../shared/ui'

const componentNames: Record<string, string> = {
  storage: 'PostgreSQL / 存储',
  authentication: '用户认证服务',
  authentication_oidc: '单点登录 (OIDC)',
  collector: '流量采集器',
  operations: '策略与处置引擎',
  operations_workers: '后台工作线程',
  identity_ingest: '认证身份入库',
  identity_pipeline: '身份流水线',
  inventory_projection: '终端台账投影',
  application_read_model: '应用识别汇总',
  statistics_read_model: '统计分析汇总',
  discovery_pipeline: '设备发现流水线',
  passive_stream_capture: '旁路实时抓包',
}

const componentStateText: Record<string, string> = {
  ready: '正常',
  file_mode: '文件模式',
  memory_mode: '内存模式',
  delayed: '有延迟',
  degraded: '降级运行',
  stale: '状态过期',
  idle: '空闲',
  no_data: '暂无数据',
  initializing: '初始化中',
  unavailable: '不可用',
  disabled: '未启用',
}

export function formatBytesGiB(bytes?: number): string {
  if (bytes === undefined || bytes === null || !Number.isFinite(bytes) || bytes <= 0) return ''
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GiB`
  return `${(bytes / 1024 ** 2).toFixed(0)} MiB`
}

export function formatUptime(seconds?: number): string {
  if (seconds === undefined || seconds === null || !Number.isFinite(seconds) || seconds < 0) {
    return ''
  }
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const mins = Math.floor((seconds % 3600) / 60)
  if (days > 0) return `${days} 天 ${hours} 小时`
  if (hours > 0) return `${hours} 小时 ${mins} 分钟`
  return `${mins} 分钟`
}

// 系统负载与运行监控面板：展示主机 CPU/负载/内存/磁盘、进程资源及旁路采集管道健康度。
export function SystemLoadPanel() {
  const session = useSession()
  const canReadIngest = can(session.data, 'ingest:read')
  const system = useSystemStatus()
  const ingest = useIngestStatus(canReadIngest)

  if (system.isLoading) {
    return (
      <section className="surface report-panel" aria-label="系统负载与运行监控">
        <AppLoadingState rows={4} />
      </section>
    )
  }

  if (system.isError || !system.data) {
    return <AppErrorAlert title="系统负载状态读取失败" message={system.error?.message} />
  }

  const runtime = system.data.runtime
  const host = runtime?.host
  const proc = runtime?.process
  const rootFs = host?.root_filesystem

  const hostCpuPercent =
    typeof host?.cpu_used_percent === 'number'
      ? Math.min(100, Math.round(host.cpu_used_percent * 10) / 10)
      : undefined
  const estimatedLoadPercent =
    hostCpuPercent === undefined &&
    typeof host?.load_1 === 'number' &&
    typeof host?.logical_cpus === 'number' &&
    host.logical_cpus > 0
      ? Math.min(100, Math.round((host.load_1 / host.logical_cpus) * 1000) / 10)
      : undefined
  const displayCpuPercent = hostCpuPercent ?? estimatedLoadPercent ?? 0

  const memPercent =
    typeof host?.memory_used_percent === 'number'
      ? Math.min(100, Math.round(host.memory_used_percent * 10) / 10)
      : 0
  const diskPercent =
    typeof rootFs?.used_percent === 'number'
      ? Math.min(100, Math.round(rootFs.used_percent * 10) / 10)
      : 0

  const components = Object.entries(system.data.components ?? {}).filter(
    ([, comp]) => comp.status && comp.status !== 'disabled',
  )
  const degradedCount = components.filter(([, comp]) =>
    ['unavailable', 'degraded', 'stale', 'delayed'].includes(comp.status ?? ''),
  ).length

  return (
    <section className="surface report-panel system-load-panel" aria-label="系统负载与运行监控">
      <header className="report-panel-heading">
        <div className="overview-panel-heading">
          <span className="overview-panel-icon">
            <DashboardOutlined />
          </span>
          <h2>系统负载与采集运行监控</h2>
        </div>
        <div className="system-load-header-meta">
          <Tag color={degradedCount > 0 ? 'orange' : 'green'}>
            {degradedCount > 0 ? `${degradedCount} 项运行需排查` : '全链路运行正常'}
          </Tag>
          {canReadIngest && (
            <Link className="report-link" to="/settings/sources?tab=diagnostics">
              采集诊断详情
            </Link>
          )}
        </div>
      </header>

      <div className="overview-runtime-grid">
        <div className="system-load-subpanel">
          <div className="system-load-card-head">
            <CloudServerOutlined />
            <strong>主机资源负载</strong>
            {host?.logical_cpus && <span className="report-meta">{host.logical_cpus} 核 CPU</span>}
          </div>
          <div className="overview-load-stack">
            <div className="overview-load-row">
              <div className="overview-load-label">
                <span>
                  {hostCpuPercent !== undefined ? '主机 CPU 使用率' : '核载比率（基于 1m 负载）'}
                </span>
                <strong>{displayCpuPercent.toFixed(1)}%</strong>
              </div>
              <Progress
                percent={displayCpuPercent}
                showInfo={false}
                size="small"
                status={displayCpuPercent >= 85 ? 'exception' : 'normal'}
              />
            </div>
            <div className="overview-load-row">
              <div className="overview-load-label">
                <span>
                  内存使用
                  {host?.memory_used_bytes && host?.memory_total_bytes
                    ? `（${formatBytesGiB(host.memory_used_bytes)} / ${formatBytesGiB(host.memory_total_bytes)}）`
                    : ''}
                </span>
                <strong>{memPercent.toFixed(1)}%</strong>
              </div>
              <Progress
                percent={memPercent}
                showInfo={false}
                size="small"
                status={memPercent >= 90 ? 'exception' : 'normal'}
              />
            </div>
            {rootFs && (
              <div className="overview-load-row">
                <div className="overview-load-label">
                  <span>
                    系统盘占用
                    {rootFs.used_bytes && rootFs.total_bytes
                      ? `（${formatBytesGiB(rootFs.used_bytes)} / ${formatBytesGiB(rootFs.total_bytes)}）`
                      : ''}
                  </span>
                  <strong>{diskPercent.toFixed(1)}%</strong>
                </div>
                <Progress
                  percent={diskPercent}
                  showInfo={false}
                  size="small"
                  status={diskPercent >= 85 ? 'exception' : 'normal'}
                />
              </div>
            )}
          </div>
          {typeof host?.load_1 === 'number' && (
            <div className="overview-inline-stats overview-inline-stats-3">
              <div>
                <span>1 分钟负载</span>
                <strong>{host.load_1.toFixed(2)}</strong>
              </div>
              <div>
                <span>5 分钟负载</span>
                <strong>{(host.load_5 ?? 0).toFixed(2)}</strong>
              </div>
              <div>
                <span>15 分钟负载</span>
                <strong>{(host.load_15 ?? 0).toFixed(2)}</strong>
              </div>
            </div>
          )}
        </div>

        <div className="system-load-subpanel">
          <div className="system-load-card-head">
            <HddOutlined />
            <strong>控制面进程与采集吞吐</strong>
            {proc?.uptime_seconds ? (
              <span className="report-meta">已运行 {formatUptime(proc.uptime_seconds)}</span>
            ) : null}
          </div>
          <div className="overview-runtime-metrics">
            {proc && (
              <>
                <div className="overview-runtime-stat">
                  <span>控制面进程 CPU</span>
                  <strong>{proc.cpu_percent.toFixed(1)}%</strong>
                </div>
                <div className="overview-runtime-stat">
                  <span>进程常驻内存 / 堆</span>
                  <strong>
                    {formatBytesGiB(proc.resident_memory_bytes) ||
                      formatBytesGiB(proc.heap_alloc_bytes)}{' '}
                    / {formatBytesGiB(proc.heap_alloc_bytes)}
                  </strong>
                </div>
                <div className="overview-runtime-stat">
                  <span>活跃并发协程</span>
                  <strong>{proc.goroutines.toLocaleString('zh-CN')}</strong>
                </div>
              </>
            )}
            {ingest.data && (
              <>
                <div className="overview-runtime-stat">
                  <span>旁路采集接口</span>
                  <strong>
                    {ingest.data.collector.kind.toUpperCase()} · {ingest.data.collector.interface}
                  </strong>
                </div>
                <div className="overview-runtime-stat">
                  <span>最近轮次事件产出</span>
                  <strong>
                    {(ingest.data.last_counters.emitted ?? 0).toLocaleString('zh-CN')} / 读取{' '}
                    {(ingest.data.last_counters.read ?? 0).toLocaleString('zh-CN')}
                  </strong>
                </div>
              </>
            )}
          </div>
        </div>

        <div className="system-load-subpanel">
          <div className="system-load-card-head">
            <DashboardOutlined />
            <strong>后台核心管道状态</strong>
          </div>
          <div className="overview-health-list">
            {components.map(([key, comp]) => {
              const status = comp.status ?? 'ready'
              return (
                <div className="overview-health-item" key={key}>
                  <span title={componentNames[key] || key}>{componentNames[key] || key}</span>
                  <span className={`overview-health-state overview-health-state-${status}`}>
                    {componentStateText[status] || status}
                  </span>
                </div>
              )
            })}
          </div>
          {runtime?.sampled_at && (
            <Typography.Text className="overview-panel-footnote">
              最近采样：{formatDateTime(runtime.sampled_at)}
            </Typography.Text>
          )}
        </div>
      </div>
    </section>
  )
}
