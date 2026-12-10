import '../styles/pages/system.css'
import { AppListHeader, AppTable, formatCount, formatDateTime, useMediaQuery } from '../shared/ui'
import { Notice as Alert } from '../shared/ui/Notice'
import { statusText } from '../shared/ui/status'
import { detailPath } from '../shared/routing/returnTo'
import { useUrlState } from '../shared/ui/useUrlState'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CodeOutlined } from '@ant-design/icons'
import { Button, Descriptions, Drawer, Space, Tabs, Tag, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'

import {
  useEvents,
  useEventsCount,
  useIngestDiagnostics,
  useIngestEventTypes,
  useIngestErrors,
  useIngestStatus,
  useSession,
} from '../shared/api/queries'
import { can } from '../shared/auth/permissions'
import type { IngestDiagnostic, NormalizedEventSummary } from '../shared/api/types'
import {
  AppErrorAlert,
  AppListSection,
  AppLoadingState,
  AppMetricCard,
  AppPageHeader,
  AppServerPagination,
  useServerPagination,
} from '../shared/ui'
import {
  RecordCursorPagination,
  useRecordCursorPagination,
} from '../shared/ui/RecordCursorPagination'

export function IngestPage({ embedded = false }: { embedded?: boolean } = {}) {
  const session = useSession()
  const canReadEvents = can(session.data, 'events:read')
  const isCompact = useMediaQuery('(max-width: 768px)')
  const tableScroll = isCompact ? { x: 'max-content' as const } : { x: 'max-content' as const, y: 420 }
  const allowedTabs = canReadEvents
    ? ['nodes', 'types', 'diagnostics', 'errors', 'events']
    : ['nodes', 'types', 'diagnostics', 'errors']
  const [activeTab, setActiveTab] = useUrlState('diagnostic_tab', 'nodes', allowedTabs)
  const [inspectJson, setInspectJson] = useState<{
    title: string
    data: unknown
  } | null>(null)
  const errorPage = useServerPagination('errors_')
  const eventPage = useRecordCursorPagination('ingest-events')
  const [eventCountRequested, setEventCountRequested] = useState(false)
  const diagnosticPage = useServerPagination('diagnostics_')

  const status = useIngestStatus()
  const eventTypes = useIngestEventTypes(activeTab === 'types')
  const diagnostics = useIngestDiagnostics(
    { limit: diagnosticPage.pageSize, cursor: diagnosticPage.cursor },
    activeTab === 'nodes' || activeTab === 'diagnostics',
  )
  const errors = useIngestErrors(
    { limit: errorPage.pageSize, cursor: errorPage.cursor },
    activeTab === 'errors',
  )
  const events = useEvents(
    { limit: eventPage.pageSize, cursor: eventPage.cursor || undefined },
    canReadEvents && activeTab === 'events',
  )
  const eventCount = useEventsCount({}, canReadEvents && activeTab === 'events' && eventCountRequested)

  if (status.isLoading) {
    return <AppLoadingState rows={6} />
  }

  if (status.isError || !status.data) {
    return <AppErrorAlert title="采集诊断节点读取失败" />
  }

  const severityType =
    status.data.severity === 'error'
      ? 'error'
      : status.data.severity === 'warning'
        ? 'warning'
        : 'success'
  const latestDiagnostic = diagnostics.data?.diagnostics?.[0]
  const zeekStatus = stringDetail(latestDiagnostic, 'zeek_status') || 'not_configured'
  const zeekNormalized = normalizedDetail(latestDiagnostic, 'zeek_normalized')
  const zeekDeviceCount = zeekNormalized?.by_type?.device ?? 0

  const diagnosticColumns: ColumnsType<IngestDiagnostic> = [
    {
      title: '时间戳',
      dataIndex: 'timestamp',
      width: 170,
      render: (value: string) => <span className="mono-path">{formatDateTime(value)}</span>,
    },
    { title: '阶段', dataIndex: 'stage', width: 100 },
    { title: '类型', dataIndex: 'type', width: 120 },
    {
      title: '级别',
      dataIndex: 'severity',
      width: 90,
      render: (value: IngestDiagnostic['severity']) => {
        const color = value === 'error' ? 'red' : value === 'warning' ? 'gold' : 'green'
        return (
          <Tag className="dpi-badge-tag" color={color}>
            {statusText(value)}
          </Tag>
        )
      },
    },
    {
      title: '诊断说明',
      dataIndex: 'summary',
      width: 260,
      render: (value: string) => (
        <Typography.Text className="list-cell-nowrap" title={value}>
          {value}
        </Typography.Text>
      ),
    },
    {
      title: '计数指标',
      dataIndex: 'counters',
      width: 220,
      render: (value: Record<string, number> | undefined, record) =>
        renderCounters(value, () =>
          setInspectJson({
            title: `诊断指标详情 #${record.diagnostic_id}`,
            data: record.counters ?? {},
          }),
        ),
    },
    {
      title: '操作',
      width: 90,
      render: (_, record) => (
        <Link
          className="list-cell-nowrap"
          to={detailPath(
            `/settings/sources/diagnostics/${encodeURIComponent(record.diagnostic_id)}`,
            `/settings/sources?tab=diagnostics&diagnostic_tab=${activeTab}`,
          )}
        >
          查看详情
        </Link>
      ),
    },
  ]

  const eventColumns: ColumnsType<NormalizedEventSummary> = [
    {
      title: 'Event ID',
      dataIndex: 'event_id',
      width: 180,
      render: (value: string) => <span className="mono-path">{value}</span>,
    },
    {
      title: '类型',
      dataIndex: 'type',
      width: 90,
      render: (v: string) => (
        <Tag className="dpi-badge-tag" color="blue">
          {v}
        </Tag>
      ),
    },
    {
      title: '时间戳',
      dataIndex: 'timestamp',
      width: 170,
      render: (value: string) => <span className="mono-path">{formatDateTime(value)}</span>,
    },
    {
      title: 'Subject (主体识别)',
      dataIndex: 'subject',
      width: 220,
      render: (value: Record<string, unknown> | undefined, event) =>
        renderSubject(value, () =>
          setInspectJson({
            title: `Subject 元数据 #${event.event_id}`,
            data: event.subject,
          }),
        ),
    },
    {
      title: 'Flow / Payload 概要',
      width: 320,
      render: (_, event) =>
        renderFlowPayloadSummary(event, () =>
          setInspectJson({
            title: `标准事件元数据 #${event.event_id}`,
            data: event,
          }),
        ),
    },
  ]

  const summaryText = (() => {
    const raw = status.data.summary || ''
    if (raw === 'collector and normalization pipeline are producing standard events') {
      return '采集与标准化管道运行正常（下方计数为各采集源最新单个微批）'
    }
    if (raw === 'no collector runs found') {
      return '尚未检测到采集批次记录'
    }
    if (raw === 'input log was truncated or rotated during the latest run') {
      return '最新批次检测到输入日志截断或轮转'
    }
    if (raw === 'latest run contains malformed input records') {
      return '最新批次包含格式异常的原始记录'
    }
    return raw
  })()
  const showZeekDetails = zeekStatus !== 'disabled' || zeekDeviceCount > 0

  const Shell = embedded ? 'section' : 'main'
  return (
    <Shell className={embedded ? 'page-content' : 'page'}>
      {!embedded && <AppPageHeader />}

      <Alert
        className="ingest-status-alert"
        showIcon
        title={summaryText}
        type={severityType}
      />

      <section className="ingest-metric-grid ingest-summary-grid">
        <AppMetricCard
          statusColor="blue"
          statusText="最新微批"
          title="最近单批读取"
          value={status.data.last_counters?.read ?? 0}
        />
        <AppMetricCard
          statusColor="green"
          statusText="已标准化"
          title="最近单批有效"
          value={status.data.last_counters?.emitted ?? 0}
        />
        <AppMetricCard
          statusColor="orange"
          statusText="已过滤"
          title="最近单批跳过"
          value={status.data.last_counters?.skipped ?? 0}
        />
        <AppMetricCard
          statusColor="red"
          statusText="异常解析"
          title="最近单批异常"
          value={status.data.last_counters?.malformed ?? 0}
        />
        {showZeekDetails && (
          <AppMetricCard
            statusColor={
              zeekStatus === 'ok' ? 'green' : zeekStatus === 'no_dhcp_events' ? 'blue' : 'orange'
            }
            statusText={zeekStatusText(zeekStatus)}
            title="终端解析事件"
            value={zeekDeviceCount}
          />
        )}
      </section>

      <section className="surface operations-tabs-surface">
        <Tabs
          activeKey={activeTab}
          destroyOnHidden
          onChange={setActiveTab}
          items={[
            {
              key: 'nodes',
              label: '节点状态',
              children: (
                <div className="tab-content-stack">
                  <AppListHeader title="采集服务节点" />
                  <Descriptions column={{ xs: 1, sm: 2, md: 4 }} size="small">
                    <Descriptions.Item label="Sensor ID">{status.data.sensor_id}</Descriptions.Item>
                    <Descriptions.Item label="采集器">
                      {status.data.collector.kind}
                    </Descriptions.Item>
                    <Descriptions.Item label="版本">
                      {status.data.collector.version}
                    </Descriptions.Item>
                    <Descriptions.Item label="接口">
                      {status.data.collector.interface}
                    </Descriptions.Item>
                    {status.data.latest_run_at && (
                      <Descriptions.Item label="最新批次时间">
                        {formatDateTime(status.data.latest_run_at)}
                      </Descriptions.Item>
                    )}
                    {showZeekDetails && (
                      <>
                        <Descriptions.Item label="Zeek 状态">
                          {zeekStatusText(zeekStatus)}
                        </Descriptions.Item>
                        <Descriptions.Item label="DHCP Log">
                          <span className="mono-path">
                            {stringDetail(latestDiagnostic, 'zeek_dhcp_path') || ''}
                          </span>
                        </Descriptions.Item>
                        <Descriptions.Item label="DHCP Offset">{`${numberDetail(latestDiagnostic, 'zeek_previous_offset')} → ${numberDetail(latestDiagnostic, 'zeek_new_offset')}`}</Descriptions.Item>
                        <Descriptions.Item label="终端事件">{zeekDeviceCount}</Descriptions.Item>
                        <Descriptions.Item label="日志轮转">
                          {boolDetail(latestDiagnostic, 'zeek_truncated') ? '是' : '否'}
                        </Descriptions.Item>
                        <Descriptions.Item label="采集说明">
                          {stringDetail(latestDiagnostic, 'zeek_reason') ||
                            zeekStatusDescription(zeekStatus)}
                        </Descriptions.Item>
                      </>
                    )}
                  </Descriptions>
                </div>
              ),
            },
            {
              key: 'types',
              label: '事件类型报表',
              children: (
                <AppListSection
                  isLoading={eventTypes.isLoading}
                  isError={eventTypes.isError}
                  errorTitle="事件类型统计读取失败"
                  isEmpty={(eventTypes.data?.event_types?.length ?? 0) === 0}
                  emptyText="暂无事件类型统计数据"
                >
                  <Space className="ingest-event-type-tags" size="middle" wrap>
                    {(eventTypes.data?.event_types ?? []).map((item) => (
                      <div className="ingest-event-type-bar" key={item.type}>
                        <span className="ingest-event-type-name">{item.type.toUpperCase()}</span>
                        <Tag className="dpi-badge-tag" color="blue">
                          标准事件
                        </Tag>
                        <span className="ingest-event-type-count">
                          {formatCount(item.count)} msg
                        </span>
                      </div>
                    ))}
                  </Space>
                </AppListSection>
              ),
            },
            {
              key: 'diagnostics',
              label: '诊断',
              children: (
                <div className="ingest-table-container">
                  <AppListHeader
                    title="采集诊断"
                    count={diagnostics.data ? `${diagnostics.data.page.total} 条` : undefined}
                  />
                  <AppListSection
                    isLoading={diagnostics.isLoading}
                    isError={diagnostics.isError}
                    errorTitle="采集诊断记录读取失败"
                    isEmpty={(diagnostics.data?.diagnostics?.length ?? 0) === 0}
                    emptyText="暂无采集诊断记录"
                  >
                    <AppTable<IngestDiagnostic>
                      columns={diagnosticColumns}
                      dataSource={diagnostics.data?.diagnostics ?? []}
                      pagination={false}
                      rowKey="diagnostic_id"
                      scroll={tableScroll}
                      size="small"
                    />
                  </AppListSection>
                  <AppServerPagination
                    page={diagnosticPage.page}
                    pageSize={diagnosticPage.pageSize}
                    total={diagnostics.data?.page.total}
                    onChange={diagnosticPage.update}
                  />
                </div>
              ),
            },
            {
              key: 'errors',
              label: '错误记录',
              children: (
                <div className="ingest-table-container">
                  <AppListHeader
                    title="采集错误"
                    count={errors.data ? `${errors.data.page.total} 条` : undefined}
                  />
                  <AppListSection
                    isLoading={errors.isLoading}
                    isError={errors.isError}
                    errorTitle="采集错误记录读取失败"
                    isEmpty={(errors.data?.diagnostics?.length ?? 0) === 0}
                    emptyText="暂无采集错误记录"
                  >
                    <AppTable<IngestDiagnostic>
                      columns={diagnosticColumns}
                      dataSource={errors.data?.diagnostics ?? []}
                      pagination={false}
                      rowKey="diagnostic_id"
                      scroll={tableScroll}
                      size="small"
                    />
                  </AppListSection>
                  <AppServerPagination
                    page={errorPage.page}
                    pageSize={errorPage.pageSize}
                    total={errors.data?.page.total}
                    onChange={errorPage.update}
                  />
                </div>
              ),
            },
            ...(canReadEvents
              ? [
                  {
                    key: 'events',
                    label: '最近事件',
                    children: (
                      <div className="ingest-table-container">
                        <AppListHeader
                          title="最近事件"
                          count={
                            events.isError
                              ? undefined
                              : eventCountRequested
                                ? eventCount.isPending
                                  ? '统计中'
                                  : eventCount.isError
                                    ? '统计失败'
                                    : `共 ${eventCount.data?.total ?? 0} 条`
                                : events.data
                                  ? `本页 ${events.data.events.length} 条`
                                  : undefined
                          }
                          actions={
                            <Button size="small" onClick={() => setEventCountRequested(true)}>
                              统计总数
                            </Button>
                          }
                        />
                        <AppListSection
                          isLoading={events.isLoading}
                          isError={events.isError}
                          errorTitle="最近事件读取失败"
                          isEmpty={(events.data?.events?.length ?? 0) === 0}
                          emptyText="暂无最近事件"
                        >
                          <AppTable<NormalizedEventSummary>
                            columns={eventColumns}
                            dataSource={events.data?.events ?? []}
                            pagination={false}
                            rowKey="event_id"
                            scroll={tableScroll}
                            size="small"
                          />
                        </AppListSection>
                        {((events.data?.events.length ?? 0) > 0 || eventPage.page > 1) && (
                          <RecordCursorPagination
                            page={eventPage.page}
                            pageSize={eventPage.pageSize}
                            count={events.data?.events.length ?? 0}
                            nextCursor={events.data?.page.next_cursor ?? ''}
                            fetching={events.isFetching}
                            visitedPages={eventPage.visitedPages}
                            onFirst={eventPage.first}
                            onPageChange={eventPage.goToPage}
                            onNext={() => eventPage.next(events.data?.page.next_cursor ?? '')}
                            onPrevious={eventPage.previous}
                            onPageSizeChange={eventPage.changePageSize}
                          />
                        )}
                      </div>
                    ),
                  },
                ]
              : []),
          ]}
        />
      </section>

      <Drawer
        onClose={() => setInspectJson(null)}
        open={!!inspectJson}
        title={inspectJson?.title ?? '原始元数据 JSON'}
        size={640}
      >
        {Boolean(inspectJson?.data) && (
          <pre className="ingest-drawer-pre">{JSON.stringify(inspectJson?.data, null, 2)}</pre>
        )}
      </Drawer>
    </Shell>
  )
}

type NormalizedDetail = {
  by_type?: Record<string, number>
}

function renderCounters(counters: Record<string, number> | undefined, onInspect: () => void) {
  if (!counters || Object.keys(counters).length === 0) return null
  const entries = Object.entries(counters)
  return (
    <div className="ingest-counters-wrap">
      {entries.slice(0, 3).map(([k, v]) => (
        <Tag className="dpi-badge-tag" color="blue" key={k}>
          {k}: {v}
        </Tag>
      ))}
      {entries.length > 3 && (
        <Button className="ingest-json-preview-btn" onClick={onInspect} size="small" type="link">
          +{entries.length - 3} 更多
        </Button>
      )}
    </div>
  )
}

function renderSubject(subject: Record<string, unknown> | undefined, onInspect: () => void) {
  if (!subject || Object.keys(subject).length === 0) return null
  const ip = typeof subject.ip === 'string' ? subject.ip : ''
  const mac = typeof subject.mac === 'string' ? subject.mac : ''
  const hostname = typeof subject.hostname === 'string' ? subject.hostname : ''

  return (
    <Space size="small" wrap>
      {ip && <span className="mono-path">{ip}</span>}
      {hostname && <Tag className="dpi-badge-tag">{hostname}</Tag>}
      {mac && <span className="mono-path">{mac}</span>}
      {!ip && !hostname && !mac && (
        <Button className="ingest-json-preview-btn" onClick={onInspect} size="small" type="dashed">
          查看 Subject
        </Button>
      )}
    </Space>
  )
}

function renderFlowPayloadSummary(event: NormalizedEventSummary, onInspect: () => void) {
  const flow = event.flow as Record<string, unknown> | undefined
  const payload = event.payload as Record<string, unknown> | undefined

  const src = flow?.src_ip ? `${flow.src_ip}:${flow.src_port ?? ''}` : ''
  const dst = flow?.dst_ip ? `${flow.dst_ip}:${flow.dst_port ?? ''}` : ''
  const flowStr = src && dst ? `${src} -> ${dst}` : ''

  const sni = typeof payload?.sni === 'string' ? payload.sni : ''
  const query = typeof payload?.query === 'string' ? payload.query : ''
  const method = typeof payload?.method === 'string' ? payload.method : ''
  const uri = typeof payload?.uri === 'string' ? payload.uri : ''

  const summary = sni ? `SNI: ${sni}` : query ? `DNS: ${query}` : method ? `${method} ${uri}` : ''

  return (
    <Space size="small" wrap>
      {flowStr && (
        <Tag className="dpi-badge-tag" color="cyan">
          {flowStr}
        </Tag>
      )}
      {summary && <span className="mono-path">{summary}</span>}
      <Button
        className="ingest-json-preview-btn"
        icon={<CodeOutlined />}
        onClick={onInspect}
        size="small"
        type="link"
      >
        JSON
      </Button>
    </Space>
  )
}

function detailValue(diagnostic: IngestDiagnostic | undefined, key: string) {
  const details = diagnostic?.details
  if (!details || typeof details !== 'object') {
    return undefined
  }
  return details[key]
}

function stringDetail(diagnostic: IngestDiagnostic | undefined, key: string) {
  const value = detailValue(diagnostic, key)
  return typeof value === 'string' ? value : ''
}

function numberDetail(diagnostic: IngestDiagnostic | undefined, key: string) {
  const value = detailValue(diagnostic, key)
  return typeof value === 'number' ? value : 0
}

function boolDetail(diagnostic: IngestDiagnostic | undefined, key: string) {
  return detailValue(diagnostic, key) === true
}

function normalizedDetail(
  diagnostic: IngestDiagnostic | undefined,
  key: string,
): NormalizedDetail | undefined {
  const value = detailValue(diagnostic, key)
  return value && typeof value === 'object' ? (value as NormalizedDetail) : undefined
}

function zeekStatusText(status: string) {
  switch (status) {
    case 'ok':
      return '正常'
    case 'no_dhcp_events':
      return '无设备数据'
    case 'unavailable':
      return '日志不可用'
    case 'log_truncated':
      return '日志轮转'
    default:
      return '未启用'
  }
}

function zeekStatusDescription(status: string) {
  switch (status) {
    case 'no_dhcp_events':
      return 'Zeek 日志存在，但最新 shadow run 没有转换出终端事件。'
    case 'unavailable':
      return 'Zeek 日志路径不可读，需检查 Zeek 服务、日志目录和权限。'
    case 'log_truncated':
      return 'Zeek 日志发生轮转或截断，offset 已重置。'
    default:
      return '最新 shadow run 未包含 Zeek 设备日志输入。'
  }
}
