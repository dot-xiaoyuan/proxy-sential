import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { useEffect, useMemo, useState } from 'react'
import { Link, Navigate, useLocation, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Button, Segmented, Select, Space, Switch, Tabs, Tag, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { request } from '../shared/api/client'
import { useSession } from '../shared/api/queries'
import { can } from '../shared/auth/permissions'
import { useUrlState } from '../shared/ui/useUrlState'
import { detailPath } from '../shared/routing/returnTo'
import {
  RecordCursorPagination,
  useRecordCursorPagination,
} from '../shared/ui/RecordCursorPagination'
import {
  AppDetailDrawer,
  AppListHeader,
  AppListSection,
  AppTable,
  AppTableBar,
  SubjectIdentityCell,
} from '../shared/ui'
import {
  SharedTraceDrawer,
  formatDeviceDisplayName,
  formatDurationText,
  routerSummaryInfo,
} from '../features/shared-access/SharedTraceDrawer'
import {
  ReviewPagination,
  behaviorSignals,
  currentBehaviorLabel,
  historicalBehaviorLabel,
  states,
  time,
  timeRange,
  useReviewPagination,
  type CursorPage,
  type Page,
  type Review,
  type SharedBehavior,
} from './sharedAccessShared'

export { SharedBehaviorDetailsPage } from './SharedBehaviorDetailsPage'
export { SharedReviewDetailsPage } from './SharedReviewDetailsPage'

export function SharedAccessPage() {
  const [searchParams] = useSearchParams()
  const rawTab = searchParams.get('tab')
  if (rawTab === 'routers' || rawTab === 'devices') {
    const next = new URLSearchParams(searchParams)
    next.set('tab', 'network')
    next.set('network_view', rawTab === 'routers' ? 'candidates' : 'profiles')
    return <Navigate replace to={`/devices?${next.toString()}`} />
  }
  if (rawTab === 'history') {
    const next = new URLSearchParams(searchParams)
    next.set('tab', 'associations')
    next.set('behavior_view', 'history')
    return <Navigate replace to={`/shared-access?${next.toString()}`} />
  }
  return <SharedAccessContent />
}

function SharedAccessContent() {
  const [tab, setTab] = useUrlState(
    'tab',
    'associations',
    ['associations', 'reviews'],
    [
      'behavior_view',
      'status',
      'observations_cursors',
      'observations_page',
      'observations_limit',
    ],
  )
  const [behaviorView, setBehaviorView] = useUrlState(
    'behavior_view',
    'active',
    ['active', 'history'],
    ['status', 'observations_cursors', 'observations_page', 'observations_limit'],
  )
  const isHistory = tab === 'associations' && behaviorView === 'history'
  const location = useLocation()
  const session = useSession()
  const cursor = useReviewPagination('/shared-access/reviews', 'reviews', tab === 'reviews')
  const [behaviorStatus, setBehaviorStatus] = useUrlState('status', '', undefined, [
    'observations_cursors',
    'observations_page',
  ])
  const [behaviorKeyword, setBehaviorKeyword] = useUrlState('keyword', '', undefined, [
    'observations_cursors',
    'observations_page',
  ])
  const [routerOnly, setRouterOnly] = useState(false)
  const period = new URLSearchParams(location.search)
  const periodQuery =
    tab === 'associations' && !isHistory && period.has('from') && period.has('to')
      ? new URLSearchParams({
          from: period.get('from')!,
          to: period.get('to')!,
          outcome: period.get('outcome') ?? 'outlets',
        }).toString()
      : ''
  const behaviorPagination = useRecordCursorPagination(
    `${tab}:${behaviorView}:${behaviorStatus}:${behaviorKeyword}:${periodQuery}`,
  )
  const [inspectObservationId, setInspectObservationId] = useState<string | null>(null)
  const [inspectReviewId, setInspectReviewId] = useState<string | null>(null)
  const [behaviorSearchInput, setBehaviorSearchInput] = useState(behaviorKeyword)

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

  const reviews = useQuery({
    queryKey: ['shared-access-reviews', cursor.cursor, cursor.pageSize, cursor.snapshot],
    queryFn: () =>
      request<Page<Review>>(
        `/shared-access/reviews?limit=${cursor.pageSize}&cursor=${encodeURIComponent(cursor.cursor)}&snapshot=${encodeURIComponent(cursor.snapshot)}`,
      ),
    enabled: tab === 'reviews' && cursor.ready,
  })

  const behavior = useQuery({
    queryKey: [
      'shared-access-observations',
      behaviorPagination.cursor,
      behaviorPagination.pageSize,
      behaviorStatus,
      behaviorKeyword,
      tab,
      behaviorView,
      periodQuery,
    ],
    queryFn: () =>
      request<CursorPage<SharedBehavior>>(
        `/shared-access/observations?limit=${behaviorPagination.pageSize}&cursor=${encodeURIComponent(behaviorPagination.cursor)}&view=${periodQuery ? 'period&' + periodQuery : isHistory ? 'history' : 'traffic'}${isHistory ? '&history_basis=shared' : ''}&status=${encodeURIComponent(behaviorStatus)}&keyword=${encodeURIComponent(behaviorKeyword)}`,
      ),
    refetchInterval: 30000,
    enabled: tab === 'associations',
  })

  const rawBehaviorItems = behavior.data?.items ?? []
  const behaviorItems = useMemo(() => {
    if (!routerOnly) return rawBehaviorItems
    return rawBehaviorItems.filter(
      (item) =>
        item.confirmation_basis === 'authenticated_router' ||
        Boolean(routerSummaryInfo(item.router).label),
    )
  }, [rawBehaviorItems, routerOnly])

  const inspectObservationIndex = inspectObservationId
    ? behaviorItems.findIndex((item) => item.observation_id === inspectObservationId)
    : -1
  const inspectObservation =
    inspectObservationIndex >= 0 ? behaviorItems[inspectObservationIndex] : null

  const reviewItems = reviews.data?.items ?? []
  const inspectReviewIndex = inspectReviewId
    ? reviewItems.findIndex((item) => item.review_id === inspectReviewId)
    : -1
  const inspectReview = inspectReviewIndex >= 0 ? reviewItems[inspectReviewIndex] : null

  const behaviorColumns: ColumnsType<SharedBehavior> = [
    {
      title: '上网账号 / IP',
      key: 'identity',
      width: 170,
      render: (_, item) => (
        <SubjectIdentityCell
          accountId={item.account_id}
          ip={item.ip}
          endpointId={item.endpoint_id}
        />
      ),
    },
    {
      title: '接入设备',
      key: 'router',
      width: 155,
      render: (_, item) => {
        const hasAuthRouter = item.confirmation_basis === 'authenticated_router'
        const info = routerSummaryInfo(item.router)
        if (!hasAuthRouter && !info.label) return null
        return (
          <div className="shared-device-summary-cell">
            <Tag color={hasAuthRouter || info.color === 'red' ? 'red' : 'orange'}>
              {hasAuthRouter ? '已确认路由器' : info.label}
            </Tag>
            {info.detail && <span className="shared-access-muted">{info.detail}</span>}
          </div>
        )
      },
    },
    {
      title: '共享设备',
      key: 'devices',
      width: 220,
      render: (_, item) => {
        const devices = item.known_devices ?? []
        const total = Math.max(
          devices.length,
          item.known_device_count ?? 0,
          item.device_lower_bound ?? 0,
        )
        const names = devices
          .slice(0, 2)
          .map((d) => formatDeviceDisplayName(d))
          .filter(Boolean)
        const onlySelfRouter =
          total === 1 &&
          devices.length === 1 &&
          devices[0].device_type?.toLowerCase() === 'router'
        if (!onlySelfRouter && (total > 0 || names.length > 0)) {
          const extra = Math.max(0, total - names.length)
          return (
            <div className="shared-device-summary-cell">
              {total > 0 && <span className="shared-device-count-strong">{total} 台设备</span>}
              {names.length > 0 && (
                <Space wrap size={[4, 4]}>
                  {names.map((name, idx) => (
                    <Tag key={`${name}-${idx}`}>{name}</Tag>
                  ))}
                  {extra > 0 && <Tag color="blue">+{extra} 台</Tag>}
                </Space>
              )}
            </div>
          )
        }
        const hasAuthRouter = item.confirmation_basis === 'authenticated_router'
        const routerInfo = routerSummaryInfo(item.router)
        if (hasAuthRouter || routerInfo.label || onlySelfRouter) {
          return (
            <div className="shared-device-summary-cell">
              <span className="shared-device-count-strong">
                {routerInfo.detail || names[0] || '路由器直接认证接入'}
              </span>
              <span className="shared-access-muted">
                {routerInfo.detail || names[0] ? '路由器直接认证接入' : '已确认通过路由器共享'}
              </span>
            </div>
          )
        }
        const signalLabels = (item.signal_groups ?? [])
          .slice(0, 2)
          .map((sig) => behaviorSignals[sig] || sig)
        return (
          <div className="shared-device-summary-cell">
            <span className="shared-device-count-strong">多设备上网特征</span>
            {signalLabels.length > 0 && (
              <span className="shared-access-muted">{signalLabels.join(' · ')}</span>
            )}
          </div>
        )
      },
    },
    {
      title: '活跃时长',
      key: 'duration',
      width: 155,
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
      title: '判定结论',
      key: 'status',
      width: 150,
      render: (_, item) => {
        const label = isHistory ? historicalBehaviorLabel(item) : currentBehaviorLabel(item)
        return (
          <div className="shared-device-summary-cell">
            <Tag
              color={
                item.whitelist_match
                  ? 'default'
                  : item.status === 'confirmed'
                    ? 'red'
                    : item.status === 'likely'
                      ? 'orange'
                      : 'default'
              }
            >
              {label}
            </Tag>
            {item.whitelist_match ? (
              <span className="shared-access-muted">白名单豁免</span>
            ) : item.action_id || item.decision_id ? (
              <span className="shared-access-muted">已命中策略（仅记录）</span>
            ) : null}
          </div>
        )
      },
    },
    {
      title: '操作',
      key: 'actions',
      width: 110,
      fixed: 'right',
      render: (_, item) => (
        <Button type="link" onClick={() => setInspectObservationId(item.observation_id)}>
          查看详情
        </Button>
      ),
    },
  ]

  const reviewColumns: ColumnsType<Review> = [
    {
      title: '上网账号',
      key: 'account',
      width: 160,
      render: (_, review) => (
        <Link
          className="mono wrap-text"
          to={detailPath(
            `/shared-access/reviews/${review.review_id}`,
            location.pathname + location.search,
          )}
        >
          <strong>{review.account_id}</strong>
        </Link>
      ),
    },
    {
      title: '核查结论',
      key: 'state',
      width: 140,
      render: (_, review) =>
        states[review.latest_result.state] ? <Tag>{states[review.latest_result.state]}</Tag> : null,
    },
    {
      title: '校区 / 区域',
      key: 'scope',
      width: 180,
      render: (_, review) => [review.campus_id, review.access_domain].filter(Boolean).join(' / '),
    },
    {
      title: '设备数',
      key: 'devices',
      width: 110,
      render: (_, review) =>
        review.latest_result.quantity_known ? `${review.latest_result.device_lower_bound} 台` : '',
    },
    {
      title: '操作',
      key: 'action',
      width: 140,
      fixed: 'right',
      render: (_, review) => (
        <div className="shared-behavior-row-actions">
          <Button type="link" onClick={() => setInspectReviewId(review.review_id)}>
            快速预览
          </Button>
          <Link
            to={detailPath(
              `/shared-access/reviews/${review.review_id}`,
              location.pathname + location.search,
            )}
          >
            详情
          </Link>
        </div>
      ),
    },
  ]

  return (
    <section className="page shared-access-page">
      <div className="page-tabs-row">
        <Tabs
          className="page-section-tabs"
          activeKey={tab}
          onChange={setTab}
          items={[
            { key: 'associations', label: '共享发现' },
            { key: 'reviews', label: '人工核查' },
          ]}
        />
      </div>
      {tab === 'associations' && (
        <>
          <AppTableBar
            searchPlaceholder={
              !isHistory && can(session.data, 'identity:read')
                ? '搜索账号、IP 或设备'
                : '搜索 IP、品牌或型号'
            }
            searchValue={behaviorSearchInput}
            onSearchChange={setBehaviorSearchInput}
            filters={
              <Space wrap>
                <Segmented
                  className="shared-account-range"
                  aria-label="共享行为视图"
                  value={behaviorView}
                  options={[
                    { label: '当前在线', value: 'active' },
                    { label: '历史记录', value: 'history' },
                  ]}
                  onChange={(value) => setBehaviorView(String(value))}
                />
                {!isHistory && (
                  <Select
                    aria-label="判定结论"
                    allowClear
                    placeholder="全部结论"
                    value={behaviorStatus || undefined}
                    onChange={(value) => setBehaviorStatus(value || '')}
                    options={[
                      { value: 'confirmed', label: '已确认共享' },
                      { value: 'likely', label: '高度疑似共享' },
                      { value: 'candidate', label: '疑似共享' },
                    ]}
                  />
                )}
                <Space size={6}>
                  <Switch size="small" checked={routerOnly} onChange={setRouterOnly} />
                  <Typography.Text type="secondary">仅看本页路由器</Typography.Text>
                </Space>
              </Space>
            }
          />
          <section className="surface">
            <AppListHeader
              title={isHistory ? '历史共享记录' : '当前在线共享账号'}
              count={
                behavior.data
                  ? routerOnly
                    ? `本页命中 ${behaviorItems.length} / ${rawBehaviorItems.length} 条`
                    : `本页 ${behaviorItems.length} 条`
                  : undefined
              }
              actions={<Tag color="blue">观察模式：仅记录，不自动断网</Tag>}
            />
            {periodQuery && (
              <p className="shared-access-muted">
                统计时段 {timeRange(period.get('from')!, period.get('to')!)}
              </p>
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
                scroll={{ x: 960 }}
              />
            </AppListSection>
            <RecordCursorPagination
              page={behaviorPagination.page}
              pageSize={behaviorPagination.pageSize}
              count={rawBehaviorItems.length}
              nextCursor={behavior.data?.page.next_cursor ?? ''}
              fetching={behavior.isFetching}
              onFirst={behaviorPagination.first}
              onNext={() => behaviorPagination.next(behavior.data?.page.next_cursor ?? '')}
              onPrevious={behaviorPagination.previous}
              onPageSizeChange={behaviorPagination.changePageSize}
            />
          </section>
        </>
      )}
      {tab === 'reviews' && (
        <section className="surface">
          <AppListHeader
            title="人工核查队列"
            count={cursor.metadata.data ? `${cursor.metadata.data.total} 条` : undefined}
            actions={<Tag color="blue">观察模式：仅记录，不自动断网</Tag>}
          />
          <AppListSection
            isError={reviews.isError || cursor.metadata.isError || cursor.position.isError}
            errorTitle="人工核查队列读取失败"
            isLoading={reviews.isLoading || cursor.metadata.isPending || cursor.position.isLocating}
            loadingRows={3}
            isEmpty={!reviewItems.length}
            emptyText="暂无人工核查记录"
          >
            <AppTable
              rowKey="review_id"
              columns={reviewColumns}
              dataSource={reviewItems}
              tableLayout="fixed"
              scroll={{ x: 730 }}
            />
          </AppListSection>
          <ReviewPagination value={cursor} loading={reviews.isFetching} />
        </section>
      )}
      <SharedTraceDrawer
        open={Boolean(inspectObservation)}
        onClose={() => setInspectObservationId(null)}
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
      <AppDetailDrawer
        open={Boolean(inspectReview)}
        onClose={() => setInspectReviewId(null)}
        title={inspectReview ? `人工核查 · ${inspectReview.account_id}` : ''}
        subtitle={
          inspectReview
            ? [inspectReview.campus_id, inspectReview.access_domain].filter(Boolean).join(' / ')
            : undefined
        }
        badges={
          inspectReview && states[inspectReview.latest_result.state] ? (
            <Tag>{states[inspectReview.latest_result.state]}</Tag>
          ) : undefined
        }
        detailHref={
          inspectReview
            ? detailPath(
                `/shared-access/reviews/${inspectReview.review_id}`,
                location.pathname + location.search,
              )
            : undefined
        }
        hasPrev={inspectReviewIndex > 0}
        hasNext={inspectReviewIndex >= 0 && inspectReviewIndex < reviewItems.length - 1}
        onPrev={() => {
          if (inspectReviewIndex > 0) {
            setInspectReviewId(reviewItems[inspectReviewIndex - 1].review_id)
          }
        }}
        onNext={() => {
          if (inspectReviewIndex >= 0 && inspectReviewIndex < reviewItems.length - 1) {
            setInspectReviewId(reviewItems[inspectReviewIndex + 1].review_id)
          }
        }}
      >
        {inspectReview && (
          <section className="app-detail-section">
            <h3 className="app-detail-section-title">核查摘要</h3>
            <dl className="app-detail-kv-grid">
              {timeRange(inspectReview.latest_result.from, inspectReview.latest_result.to) && (
                <div className="app-detail-kv">
                  <dt>监测时段</dt>
                  <dd>
                    {timeRange(inspectReview.latest_result.from, inspectReview.latest_result.to)}
                  </dd>
                </div>
              )}
              {inspectReview.latest_result.quantity_known && (
                <div className="app-detail-kv">
                  <dt>确认设备数</dt>
                  <dd>{inspectReview.latest_result.device_lower_bound} 台</dd>
                </div>
              )}
            </dl>
            {inspectReview.last_conclusion && (
              <div className="shared-access-item">
                <strong>最近人工结论</strong>
                <p>{inspectReview.last_conclusion.reason}</p>
                <p className="shared-access-muted">操作者：{inspectReview.last_conclusion.operator_id}</p>
              </div>
            )}
          </section>
        )}
      </AppDetailDrawer>
    </section>
  )
}
