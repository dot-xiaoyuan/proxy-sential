import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { useEffect, useMemo, useState } from 'react'
import { Link, Navigate, useLocation, useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Button, Drawer, Segmented, Select, Space, Switch, Tag, Typography } from 'antd'
import { ReloadOutlined, SlidersOutlined, UnorderedListOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import { request } from '../shared/api/client'
import { useSession } from '../shared/api/queries'
import { sharedQueryKeys } from '../shared/api/sharedQueryKeys'
import { can } from '../shared/auth/permissions'
import { BehaviorReportRecords } from './BehaviorReportsPage'
import { useUrlState } from '../shared/ui/useUrlState'
import { detailPath } from '../shared/routing/returnTo'
import { isRouterConfirmationBasis } from '../shared/sharedAccessBasis'
import {
  AppListHeader,
  AppListSection,
  AppServerPagination,
  AppTable,
  AppTableBar,
  ConfidenceBadge,
  CsvExportButton,
  DeviceTypeChips,
  SubjectIdentityCell,
  useServerPagination,
} from '../shared/ui'
import { SharedScoringConfigDrawer } from '../features/shared-access/SharedScoringConfigDrawer'
import {
  GUIDE_CLOSE_TRACE_EVENT,
  GUIDE_OPEN_TRACE_EVENT,
} from '../features/guide/guideSteps'
import {
  LatestPolicyActionCell,
  SharedTraceDrawer,
  formatDurationText,
  routerSummaryInfo,
} from '../features/shared-access/SharedTraceDrawer'
import { EndpointBehaviorTags } from '../entities/device/EndpointBehaviorTags'
import type { SharedBehaviorReport } from '../entities/device/endpointBehaviorTagUtils'
import { SharedBehaviorFeatureSummary } from './SharedBehaviorFeatureSummary'
import {
  behaviorSignals,
  currentBehaviorLabel,
  historicalBehaviorLabel,
  time,
  timeRange,
  type CursorPage,
  type SharedBehavior,
} from './sharedAccessShared'

export { SharedBehaviorDetailsPage } from './SharedBehaviorDetailsPage'
export { SharedReviewDetailsPage } from './SharedReviewDetailsPage'

export function SharedAccessPage() {
  const [searchParams] = useSearchParams()
  const rawTab = searchParams.get('tab')
  if (rawTab === 'routers' || rawTab === 'devices') {
    const next = new URLSearchParams(searchParams)
    next.delete('tab')
    next.delete('network_view')
    return <Navigate replace to={`/devices?tab=network&${next.toString()}`} />
  }
  if (rawTab === 'history') {
    const next = new URLSearchParams(searchParams)
    next.delete('tab')
    next.set('behavior_view', 'history')
    return <Navigate replace to={`/shared-access?${next.toString()}`} />
  }
  if (rawTab === 'reviews') {
    const next = new URLSearchParams(searchParams)
    next.delete('tab')
    if (!next.has('status')) next.set('status', 'likely')
    return <Navigate replace to={`/shared-access?${next.toString()}`} />
  }
  return <SharedAccessContent />
}

function SharedAccessContent() {
  const [behaviorView, setBehaviorView] = useUrlState(
    'behavior_view',
    'active',
    ['active', 'history'],
    ['status', 'confidence_range', 'sort', 'observations_cursors', 'observations_page'],
  )
  const isHistory = behaviorView === 'history'
  const location = useLocation()
  const [searchParams, setSearchParams] = useSearchParams()
  const session = useSession()
  const canReadBehaviorReports =
    can(session.data, 'behavior-reports:read') || can(session.data, 'behavior-reports:manage')
  const [behaviorStatus, setBehaviorStatus] = useUrlState('status', '', undefined, [
    'observations_cursors',
    'observations_page',
  ])
  const [confidenceRange, setConfidenceRange] = useUrlState(
    'confidence_range',
    'all',
    ['all', 'high', 'medium', 'low'],
    ['observations_cursors', 'observations_page'],
  )
  const [sortOrder, setSortOrder] = useUrlState(
    'sort',
    'confidence_desc',
    ['confidence_desc', 'confidence_asc', 'last_seen', 'confidence'],
    ['observations_cursors', 'observations_page'],
  )
  const normalizedSort =
    sortOrder === 'confidence' || sortOrder === 'confidence_desc'
      ? 'confidence_desc'
      : sortOrder === 'confidence_asc'
        ? 'confidence_asc'
        : 'last_seen'
  const [behaviorKeyword, setBehaviorKeyword] = useUrlState('keyword', '', undefined, [
    'observations_cursors',
    'observations_page',
  ])
  const [routerOnlyRaw, setRouterOnlyRaw] = useUrlState('router_only', '', ['', '1'], [
    'observations_cursors',
    'observations_page',
  ])
  const routerOnly = routerOnlyRaw === '1'
  const setRouterOnly = (checked: boolean) => setRouterOnlyRaw(checked ? '1' : '')
  const period = new URLSearchParams(location.search)
  const isPeriodDrilldown = !isHistory && period.has('from') && period.has('to')
  const periodQuery = isPeriodDrilldown
    ? new URLSearchParams({
        from: period.get('from')!,
        to: period.get('to')!,
        outcome: period.get('outcome') ?? 'outlets',
      }).toString()
    : ''
  const clearPeriodAndSwitchView = (nextView: 'active' | 'history') => {
    const next = new URLSearchParams(searchParams)
    next.delete('from')
    next.delete('to')
    next.delete('outcome')
    next.delete('observations_cursors')
    next.delete('observations_page')
    if (nextView === 'active') next.delete('behavior_view')
    else next.set('behavior_view', nextView)
    setSearchParams(next, { replace: true })
  }
  const behaviorPagination = useServerPagination('observations_')
  const urlObservationId = searchParams.get('observation_id') || ''
  const urlReportsDrawer = searchParams.get('reports_drawer') === '1'
  const [inspectObservationId, setInspectObservationId] = useState<string | null>(
    urlObservationId || null,
  )
  const [reportsDrawerOpen, setReportsDrawerOpen] = useState<boolean>(urlReportsDrawer)
  const [scoringDrawerOpen, setScoringDrawerOpen] = useState(false)
  const [behaviorSearchInput, setBehaviorSearchInput] = useState(behaviorKeyword)

  useEffect(() => {
    if (urlObservationId) {
      setInspectObservationId(urlObservationId)
    }
  }, [urlObservationId])
  useEffect(() => {
    if (urlReportsDrawer) {
      setReportsDrawerOpen(true)
    }
  }, [urlReportsDrawer])

  const closeTraceDrawer = () => {
    setInspectObservationId(null)
    if (searchParams.has('observation_id')) {
      const next = new URLSearchParams(searchParams)
      next.delete('observation_id')
      setSearchParams(next, { replace: true })
    }
  }
  const closeReportsDrawer = () => {
    setReportsDrawerOpen(false)
    if (searchParams.has('reports_drawer')) {
      const next = new URLSearchParams(searchParams)
      next.delete('reports_drawer')
      setSearchParams(next, { replace: true })
    }
  }

  useEffect(() => {
    setBehaviorSearchInput((cur) => (cur.trim() === behaviorKeyword ? cur : behaviorKeyword))
  }, [behaviorKeyword])
  useEffect(() => {
    const timer = globalThis.setTimeout(() => {
      const next = behaviorSearchInput.trim()
      if (next !== behaviorKeyword) setBehaviorKeyword(next)
    }, 300)
    return () => globalThis.clearTimeout(timer)
  }, [behaviorSearchInput, behaviorKeyword, setBehaviorKeyword])

  const confidenceBounds = useMemo(() => {
    if (confidenceRange === 'high') return { min: '80', max: '' }
    if (confidenceRange === 'medium') return { min: '60', max: '79' }
    if (confidenceRange === 'low') return { min: '', max: '59' }
    return { min: '', max: '' }
  }, [confidenceRange])

  const behavior = useQuery({
    queryKey: [
      'shared-access-observations',
      behaviorPagination.page,
      behaviorPagination.pageSize,
      behaviorStatus,
      confidenceRange,
      normalizedSort,
      behaviorKeyword,
      routerOnly,
      behaviorView,
      periodQuery,
    ],
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams({
        limit: String(behaviorPagination.pageSize),
        page: String(behaviorPagination.page),
        view: isHistory ? 'history' : 'traffic',
      })
      if (isHistory) qs.set('history_basis', 'shared')
      if (behaviorStatus) qs.set('status', behaviorStatus)
      if (behaviorKeyword) qs.set('keyword', behaviorKeyword)
      if (confidenceBounds.min) qs.set('confidence_min', confidenceBounds.min)
      if (confidenceBounds.max) qs.set('confidence_max', confidenceBounds.max)
      if (routerOnly) qs.set('router_only', 'true')
      qs.set('sort', normalizedSort)
      const base = qs.toString()
      const url = periodQuery
        ? `/shared-access/observations?${base}&view=period&${periodQuery}`
        : `/shared-access/observations?${base}`
      return request<CursorPage<SharedBehavior>>(url, { signal })
    },
    placeholderData: keepPreviousData,
  })

  const summaryQuery = useQuery({
    queryKey: sharedQueryKeys.sharedSummary('15m'),
    queryFn: ({ signal }) =>
      request<SharedBehaviorReport>('/shared-access/observations/summary?window=15m', { signal }),
    enabled: !isHistory && !isPeriodDrilldown && can(session.data, 'cases:read'),
    staleTime: 60_000,
    retry: 0,
  })

  const todaySummaryQuery = useQuery({
    queryKey: sharedQueryKeys.sharedSummary('today'),
    queryFn: ({ signal }) =>
      request<SharedBehaviorReport>('/shared-access/observations/summary?window=today', { signal }),
    enabled: !isHistory && !isPeriodDrilldown && can(session.data, 'cases:read'),
    staleTime: 60_000,
    retry: 0,
  })

  const refreshAll = () => {
    void behavior.refetch()
    if (!isHistory && !isPeriodDrilldown && can(session.data, 'cases:read')) {
      void summaryQuery.refetch()
      void todaySummaryQuery.refetch()
    }
  }

  const [pendingGuideTrace, setPendingGuideTrace] = useState(false)
  const behaviorItems = useMemo(() => behavior.data?.items ?? [], [behavior.data?.items])

  useEffect(() => {
    const handleOpen = () => setPendingGuideTrace(true)
    const handleClose = () => {
      setPendingGuideTrace(false)
      setInspectObservationId(null)
    }
    window.addEventListener(GUIDE_OPEN_TRACE_EVENT, handleOpen)
    window.addEventListener(GUIDE_CLOSE_TRACE_EVENT, handleClose)
    return () => {
      window.removeEventListener(GUIDE_OPEN_TRACE_EVENT, handleOpen)
      window.removeEventListener(GUIDE_CLOSE_TRACE_EVENT, handleClose)
    }
  }, [])

  useEffect(() => {
    if (!pendingGuideTrace || behaviorItems.length === 0) return
    // 优先展示已确认共享或已归因账号的典型记录，便于直观查看策略命中与打击时间线。
    const preferred =
      behaviorItems.find((item) => item.status === 'confirmed') ??
      behaviorItems.find((item) => Boolean(item.account_id)) ??
      behaviorItems[0]
    if (preferred) {
      setInspectObservationId(preferred.observation_id)
      setPendingGuideTrace(false)
    }
  }, [pendingGuideTrace, behaviorItems])

  const inspectObservationIndex = inspectObservationId
    ? behaviorItems.findIndex((item) => item.observation_id === inspectObservationId)
    : -1
  const inspectObservation =
    inspectObservationIndex >= 0 ? behaviorItems[inspectObservationIndex] : null

  const behaviorColumns: ColumnsType<SharedBehavior> = [
    {
      title: '上网账号 / IP',
      key: 'identity',
      width: 170,
      render: (_, item) => {
        const deviceTarget = item.endpoint_id
          ? detailPath(
              `/devices/${encodeURIComponent(item.endpoint_id)}`,
              location.pathname + location.search,
            )
          : item.ip
            ? `/devices?tab=terminal&q=${encodeURIComponent(item.ip)}`
            : ''
        return (
          <SubjectIdentityCell
            accountId={item.account_id}
            ip={item.ip}
            endpointId={item.endpoint_id}
            extra={
              deviceTarget ? (
                <Link className="shared-access-device-link" to={deviceTarget}>
                  查看终端档案
                </Link>
              ) : undefined
            }
          />
        )
      },
    },
    {
      title: '接入方式',
      key: 'router',
      width: 155,
      render: (_, item) => {
        const hasAuthRouter = isRouterConfirmationBasis(item.confirmation_basis)
        const info = routerSummaryInfo(item.router)
        const label = isHistory ? historicalBehaviorLabel(item) : currentBehaviorLabel(item)
        const reviewReason =
          item.status !== 'confirmed' && item.review_reason?.trim() ? item.review_reason.trim() : ''
        const isCurrentConfirmed = !isHistory && item.current !== false && item.status === 'confirmed'
        const routerTagColor = isHistory
          ? undefined
          : isCurrentConfirmed && (hasAuthRouter || info.color === 'red')
            ? 'red'
            : hasAuthRouter || info.color === 'red' || info.color === 'orange'
              ? 'orange'
              : undefined
        const statusTagColor = isHistory
          ? undefined
          : item.status === 'confirmed'
            ? 'red'
            : item.status === 'likely'
              ? 'orange'
              : undefined
        return (
          <div className="shared-device-summary-cell">
            {hasAuthRouter || info.label ? (
              <>
                <Tag color={routerTagColor}>
                  {hasAuthRouter ? '确认路由器接入' : info.label}
                </Tag>
                {info.detail && <span className="shared-access-muted">{info.detail}</span>}
              </>
            ) : (
              <Tag color={statusTagColor}>{label}</Tag>
            )}
            {reviewReason && (
              <span className="shared-access-muted" title={reviewReason}>
                {reviewReason}
              </span>
            )}
          </div>
        )
      },
    },
    {
      title: '共享设备',
      key: 'devices',
      width: 270,
      render: (_, item) => {
        const devices = item.known_devices ?? []
        const total = Math.max(
          devices.length,
          item.known_device_count ?? 0,
          item.device_lower_bound ?? 0,
        )
        const hasRouterAuth =
          isRouterConfirmationBasis(item.confirmation_basis) ||
          Boolean(routerSummaryInfo(item.router).label)
        const routerDetail = routerSummaryInfo(item.router).detail
        const hasSampleDevices =
          Object.keys(item.feature_samples?.device_model ?? {}).length > 0 ||
          Object.keys(item.feature_samples?.ua_os ?? {}).length > 0
        const hasDeviceChips = devices.length > 0 || hasSampleDevices || hasRouterAuth || total > 1
        const signalLabels = (item.signal_groups ?? [])
          .slice(0, 2)
          .map((sig) => behaviorSignals[sig] || sig)
        return (
          <div className="shared-device-summary-cell">
            {hasDeviceChips ? (
              <DeviceTypeChips
                devices={devices}
                featureSamples={item.feature_samples}
                totalCount={total}
                hasRouterAuth={hasRouterAuth}
                routerDetail={routerDetail}
              />
            ) : (
              <>
                <span className="shared-device-count-strong">多设备上网特征</span>
                {signalLabels.length > 0 && item.score_components.length === 0 && (
                  <span className="shared-access-muted">{signalLabels.join(' · ')}</span>
                )}
              </>
            )}
            <EndpointBehaviorTags item={item} />
          </div>
        )
      },
    },
    {
      title: '共享置信度',
      key: 'confidence',
      width: 155,
      sorter: true,
      sortDirections: ['descend', 'ascend'],
      sortOrder:
        normalizedSort === 'confidence_desc'
          ? 'descend'
          : normalizedSort === 'confidence_asc'
            ? 'ascend'
            : null,
      render: (_, item) => (
        <ConfidenceBadge
          value={item.confidence}
          statusText={isHistory ? '历史留档' : currentBehaviorLabel(item)}
          compact
          danger={!isHistory && item.status === 'confirmed'}
        />
      ),
    },
    {
      title: '活跃时长',
      key: 'duration',
      width: 145,
      render: (_, item) => {
        const dur = formatDurationText(
          item.first_seen || item.window_start,
          item.last_seen || item.window_end,
        )
        return (
          <div className="shared-duration-cell">
            {dur && <span className="shared-duration-strong">持续 {dur}</span>}
            <span className="shared-access-muted">{time(item.last_seen)}</span>
          </div>
        )
      },
    },
    {
      title: '策略与执行动作',
      key: 'enforcement',
      width: 175,
      render: (_, item) => (
        <LatestPolicyActionCell
          policyId={item.latest_policy_id}
          decisionResult={item.latest_decision_result}
          actionType={item.latest_action_type || (item.action_id ? 'record_only' : undefined)}
          actionStatus={item.latest_action_status}
          actionMode={item.latest_action_mode}
          actionAt={item.latest_action_at}
          whitelistMatch={item.whitelist_match}
        />
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 135,
      fixed: 'right',
      render: (_, item) => {
        const baseDetail = detailPath(
          `/shared-access/observations/${encodeURIComponent(item.observation_id)}`,
          location.pathname + location.search,
        )
        const target = !isHistory && !isPeriodDrilldown ? `${baseDetail}&live=1` : baseDetail
        return (
          <div className="shared-behavior-row-actions">
            <Button type="link" onClick={() => setInspectObservationId(item.observation_id)}>
              打击时间线
            </Button>
            <Link to={target}>详情</Link>
          </div>
        )
      },
    },
  ]

  return (
    <section className="page shared-access-page">
      <AppTableBar
        searchPlaceholder={
          !isHistory && can(session.data, 'identity:read')
            ? '搜索账号、IP、品牌或型号'
            : '搜索 IP、品牌或型号'
        }
        searchValue={behaviorSearchInput}
        onSearchChange={setBehaviorSearchInput}
        filters={
          <Space wrap>
            <Segmented
              className="shared-account-range"
              aria-label="共享行为视图"
              value={isPeriodDrilldown ? 'period' : behaviorView}
              options={[
                { label: '当前在线', value: 'active' },
                { label: '历史记录', value: 'history' },
                ...(isPeriodDrilldown ? [{ label: '时段钻取', value: 'period' }] : []),
              ]}
              onChange={(value) => {
                const nextView = String(value)
                if (nextView === 'period') return
                if (isPeriodDrilldown) {
                  clearPeriodAndSwitchView(nextView === 'history' ? 'history' : 'active')
                } else {
                  setBehaviorView(nextView)
                }
              }}
            />
            {!isHistory && (
              <>
                <Select
                  aria-label="判定结论"
                  allowClear
                  placeholder="全部结论"
                  value={behaviorStatus || undefined}
                  onChange={(value) => setBehaviorStatus(value || '')}
                  options={[
                    { value: 'confirmed', label: '已确认共享' },
                    { value: 'likely', label: '高度疑似' },
                    { value: 'candidate', label: '疑似线索' },
                  ]}
                />
                <Select
                  aria-label="置信度区间"
                  value={confidenceRange}
                  onChange={(value) => setConfidenceRange(value)}
                  options={[
                    { value: 'all', label: '全部置信度' },
                    { value: 'high', label: '≥80% 高置信' },
                    { value: 'medium', label: '60%–79% 高度疑似' },
                    { value: 'low', label: '<60% 疑似线索' },
                  ]}
                />
              </>
            )}
            <Select
              aria-label="排序方式"
              value={normalizedSort}
              onChange={(value) => setSortOrder(value)}
              options={[
                { value: 'last_seen', label: '最近活跃优先' },
                { value: 'confidence_desc', label: '置信度从高到低' },
                { value: 'confidence_asc', label: '置信度从低到高' },
              ]}
            />
            <Space size={6}>
              <Switch size="small" checked={routerOnly} onChange={setRouterOnly} />
              <Typography.Text type="secondary">仅看接入路由器</Typography.Text>
            </Space>
          </Space>
        }
      />
      <SharedBehaviorFeatureSummary
        items={behaviorItems}
        summary={summaryQuery.data}
        todaySummary={todaySummaryQuery.data}
        isHistory={isHistory}
      />
      <section className="surface" data-guide="shared-access-list">
        <AppListHeader
          title={
            isPeriodDrilldown
              ? '时段共享上网排查'
              : isHistory
                ? '历史共享违规记录'
                : '实时共享上网监测与处置'
          }
          count={
            behavior.data
              ? behavior.data.page.total_capped
                ? '共 10,000+ 条'
                : typeof behavior.data.page.total === 'number'
                  ? `共 ${behavior.data.page.total.toLocaleString('zh-CN')} 条`
                  : `本页 ${behaviorItems.length} 条`
              : undefined
          }
          actions={
            <Space wrap size={8}>
              <Tag color="blue">观察模式：仅记录，不自动断网</Tag>
              {behavior.dataUpdatedAt > 0 && (
                <Typography.Text type="secondary">
                  更新于 {time(new Date(behavior.dataUpdatedAt).toISOString())}
                </Typography.Text>
              )}
              <Button
                size="small"
                icon={<ReloadOutlined aria-hidden="true" />}
                loading={behavior.isFetching || summaryQuery.isFetching}
                onClick={refreshAll}
              >
                刷新
              </Button>
              <Button
                size="small"
                icon={<SlidersOutlined aria-hidden="true" />}
                onClick={() => setScoringDrawerOpen(true)}
              >
                评分规则配置
              </Button>
              {can(session.data, 'actions:read') && (
                <CsvExportButton kind="actions" label="导出处置 CSV" />
              )}
              {canReadBehaviorReports && (
                <Button
                  size="small"
                  icon={<UnorderedListOutlined aria-hidden="true" />}
                  onClick={() => setReportsDrawerOpen(true)}
                >
                  行为上报流水
                </Button>
              )}
            </Space>
          }
        />
        {periodQuery && (
          <Space wrap size={8} className="shared-access-muted">
            <span>统计时段 {timeRange(period.get('from')!, period.get('to')!)}</span>
            <Button
              type="link"
              size="small"
              onClick={() => clearPeriodAndSwitchView('active')}
            >
              返回当前在线
            </Button>
          </Space>
        )}
        <AppListSection
          isError={behavior.isError}
          errorTitle="共享发现读取失败"
          isLoading={behavior.isLoading}
          loadingRows={4}
          isEmpty={!behaviorItems.length}
          emptyText={
            routerOnly
              ? '本页暂无识别为路由器的共享账号'
              : isHistory
                ? '暂无历史共享记录'
                : '当前时段暂无共享发现'
          }
        >
          <AppTable
            rowKey="observation_id"
            columns={behaviorColumns}
            dataSource={behaviorItems}
            tableLayout="fixed"
            scroll={{ x: 1205 }}
            onChange={(_pagination, _filters, sorter) => {
              const activeSorter = Array.isArray(sorter) ? sorter[0] : sorter
              if (activeSorter?.order === 'descend') setSortOrder('confidence_desc')
              else if (activeSorter?.order === 'ascend') setSortOrder('confidence_asc')
              else setSortOrder('last_seen')
            }}
          />
        </AppListSection>
        <AppServerPagination
          disabled={behavior.isFetching}
          page={behaviorPagination.page}
          pageSize={behaviorPagination.pageSize}
          total={
            behavior.data?.page.total_capped
              ? (behavior.data.page.total ?? 10000)
              : behavior.data?.page.total
          }
          hasMore={Boolean(behavior.data?.page.has_more || behavior.data?.page.next_cursor)}
          totalText={
            behavior.isError
              ? '数量读取失败'
              : behavior.data?.page.total_capped
                ? '共 10,000+ 条'
                : undefined
          }
          onChange={behaviorPagination.update}
        />
      </section>
      <SharedTraceDrawer
        open={Boolean(inspectObservation || inspectObservationId)}
        observationId={inspectObservationId || undefined}
        onClose={closeTraceDrawer}
        observation={inspectObservation}
        hasPrev={inspectObservationIndex > 0}
        hasNext={inspectObservationIndex >= 0 && inspectObservationIndex < behaviorItems.length - 1}
        onPrev={() => {
          if (inspectObservationIndex > 0) {
            setInspectObservationId(behaviorItems[inspectObservationIndex - 1].observation_id)
          }
        }}
        onNext={() => {
          if (inspectObservationIndex >= 0 && inspectObservationIndex < behaviorItems.length - 1) {
            setInspectObservationId(behaviorItems[inspectObservationIndex + 1].observation_id)
          }
        }}
      />
      {canReadBehaviorReports && (
        <Drawer
          open={reportsDrawerOpen}
          onClose={closeReportsDrawer}
          title="行为上报流水（仅记录）"
          size="large"
          destroyOnHidden
        >
          {reportsDrawerOpen && <BehaviorReportRecords recordOnly />}
        </Drawer>
      )}
      <SharedScoringConfigDrawer
        open={scoringDrawerOpen}
        onClose={() => setScoringDrawerOpen(false)}
      />
    </section>
  )
}
