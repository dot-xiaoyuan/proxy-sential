import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { Notice as Alert } from '../shared/ui/Notice'
import { StreamRiskCutoverNotice } from '../widgets/StreamRiskCutoverNotice'
import { useUrlState } from '../shared/ui/useUrlState'
import { detailPath } from '../shared/routing/returnTo'
import { useEffect, useState } from 'react'
import { Link, Navigate, useLocation, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Button, Card, Popover, Segmented, Select, Space, Tabs, Tag, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { request } from '../shared/api/client'
import { useSession } from '../shared/api/queries'
import { can } from '../shared/auth/permissions'
import {
  RecordCursorPagination,
  useRecordCursorPagination,
} from '../shared/ui/RecordCursorPagination'
import {
  AppDetailDrawer,
  AppEmptyState,
  AppErrorAlert,
  AppFactBar,
  AppListHeader,
  AppListSection,
  AppLoadingState,
  AppTable,
  AppTableBar,
  SubjectIdentityCell,
} from '../shared/ui'
import {
  ReviewPagination,
  SharedBehaviorEvidence,
  behaviorSignals,
  behaviorStates,
  blockers,
  coverageLabels,
  currentBehaviorLabel,
  historicalBehaviorLabel,
  routerProfileLabel,
  states,
  time,
  timeRange,
  useReviewPagination,
  visibleBehaviorSignal,
  type CursorPage,
  type Page,
  type Review,
  type SharedBehavior,
  type Status,
} from './sharedAccessShared'

export { SharedBehaviorDetailsPage } from './SharedBehaviorDetailsPage'
export { SharedReviewDetailsPage } from './SharedReviewDetailsPage'

export function SharedAccessPage() {
  const [searchParams] = useSearchParams()
  const rawTab = searchParams.get('tab')
  // 兼容旧书签与跳转链接：将路由器核验、共享终端档案重定向至资产台账路由器视图，将历史观察切至共享行为历史视图。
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
      'history_basis',
      'observations_cursors',
      'observations_page',
      'observations_limit',
    ],
  )
  const [behaviorView, setBehaviorView] = useUrlState(
    'behavior_view',
    'active',
    ['active', 'history'],
    ['status', 'history_basis', 'observations_cursors', 'observations_page', 'observations_limit'],
  )
  const isHistory = tab === 'associations' && behaviorView === 'history'
  const location = useLocation()
  const session = useSession()
  const [healthOpen, setHealthOpen] = useState(false)
  const cursor = useReviewPagination('/shared-access/reviews', 'reviews', tab === 'reviews')
  const [behaviorStatus, setBehaviorStatus] = useUrlState('status', '', undefined, [
    'observations_cursors',
    'observations_page',
  ])
  const [historyBasis, setHistoryBasis] = useUrlState(
    'history_basis',
    'shared',
    ['shared', 'clues'],
    ['status', 'observations_cursors', 'observations_page'],
  )
  const [behaviorKeyword, setBehaviorKeyword] = useUrlState('keyword', '', undefined, [
    'observations_cursors',
    'observations_page',
  ])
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
    `${tab}:${behaviorView}:${behaviorStatus}:${historyBasis}:${behaviorKeyword}:${periodQuery}`,
  )
  const [inspectObservationId, setInspectObservationId] = useState<string | null>(null)
  const [inspectReviewId, setInspectReviewId] = useState<string | null>(null)
  const [behaviorSearchInput, setBehaviorSearchInput] = useState(behaviorKeyword)
  useEffect(() => {
    setBehaviorSearchInput(behaviorKeyword)
  }, [behaviorKeyword])
  useEffect(() => {
    const timer = globalThis.setTimeout(() => {
      const next = behaviorSearchInput.trim()
      if (next !== behaviorKeyword) setBehaviorKeyword(next)
    }, 300)
    return () => globalThis.clearTimeout(timer)
  }, [behaviorSearchInput, behaviorKeyword, setBehaviorKeyword])
  const status = useQuery({
    queryKey: ['shared-access-status'],
    queryFn: () => request<Status>('/shared-access/status'),
    refetchInterval: 5000,
    enabled: healthOpen && can(session.data, 'identity:read'),
  })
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
      historyBasis,
      periodQuery,
    ],
    queryFn: () =>
      request<CursorPage<SharedBehavior>>(
        `/shared-access/observations?limit=${behaviorPagination.pageSize}&cursor=${encodeURIComponent(behaviorPagination.cursor)}&view=${periodQuery ? 'period&' + periodQuery : isHistory ? 'history' : 'traffic'}${isHistory ? `&history_basis=${encodeURIComponent(historyBasis)}` : ''}&status=${encodeURIComponent(behaviorStatus)}&keyword=${encodeURIComponent(behaviorKeyword)}`,
      ),
    refetchInterval: 30000,
    enabled: tab === 'associations',
  })
  const behaviorItems = behavior.data?.items ?? []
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
  const reviewColumns: ColumnsType<Review> = [
    {
      title: '账号',
      key: 'account',
      width: 150,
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
      title: '判定状态',
      key: 'state',
      width: 135,
      render: (_, review) =>
        states[review.latest_result.state] ? <Tag>{states[review.latest_result.state]}</Tag> : null,
    },
    {
      title: '校区 / 接入域',
      key: 'scope',
      width: 155,
      render: (_, review) => `${review.campus_id} / ${review.access_domain}`,
    },
    {
      title: '独立轮次',
      dataIndex: 'episode',
      width: 96,
      render: (value: number) => `第 ${value} 轮`,
    },
    { title: '依据版本', dataIndex: 'latest_version', width: 96 },
    {
      title: '覆盖状态',
      key: 'coverage',
      width: 130,
      render: (_, review) => coverageLabels[review.coverage_state] ?? '',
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
            查看详情
          </Link>
        </div>
      ),
    },
  ]
  const behaviorColumns: ColumnsType<SharedBehavior> = [
    {
      title: '账号 / 出口 IP',
      key: 'identity',
      width: 175,
      render: (_, item) => (
        <SubjectIdentityCell
          accountId={item.account_id}
          ip={item.ip}
          endpointId={item.endpoint_id}
        />
      ),
    },
    {
      title: '核验状态',
      key: 'status',
      width: 112,
      render: (_, item) => (
        <div className="shared-behavior-verdict">
          <Tag
            color={
              isHistory
                ? undefined
                : item.status === 'confirmed'
                  ? 'gold'
                  : item.status === 'likely'
                    ? 'gold'
                    : 'default'
            }
          >
            {isHistory ? historicalBehaviorLabel(item) : currentBehaviorLabel(item)}
          </Tag>
        </div>
      ),
    },
    {
      title: '观察依据',
      key: 'signals',
      width: 185,
      render: (_, item) => (
        <div className="shared-behavior-signal-cell">
          <Space wrap size={[4, 4]}>
            {item.signal_groups
              .filter((signal) => isHistory || visibleBehaviorSignal(item, signal))
              .map((signal) => (
                <Tag key={signal}>
                  {isHistory && signal === 'router_identity'
                    ? '历史路由画像'
                    : behaviorSignals[signal] || signal}
                </Tag>
              ))}
          </Space>
          {!isHistory &&
            item.status !== 'confirmed' &&
            item.signal_groups.includes('router_identity') &&
            item.review_reason &&
            item.review_reason !== currentBehaviorLabel(item) && (
              <span className="shared-access-muted">{item.review_reason}</span>
            )}
          {!isHistory && item.strong_anchor && (item.device_lower_bound || 0) > 1 && (
            <Typography.Text type="secondary">
              关联终端下界：{item.device_lower_bound} 台
            </Typography.Text>
          )}
        </div>
      ),
    },
    {
      title: '覆盖状态',
      key: 'coverage',
      width: 126,
      render: (_, item) => (
        <Tag
          color={isHistory ? undefined : item.coverage_state === 'verified' ? 'green' : 'orange'}
        >
          {isHistory
            ? `当时覆盖${item.coverage_state === 'verified' ? '已验证' : '待完善'}`
            : item.coverage_state === 'verified'
              ? '采集覆盖已验证'
              : '采集覆盖待完善'}
        </Tag>
      ),
    },
    {
      title: '最近证据',
      dataIndex: 'last_seen',
      width: 148,
      render: (value: string) => time(value),
    },
    {
      title: '操作',
      key: 'actions',
      width: 142,
      fixed: 'right',
      render: (_, item) => (
        <div className="shared-behavior-row-actions">
          <Button
            type="link"
            aria-label="查看接入与原始证据"
            onClick={() => setInspectObservationId(item.observation_id)}
          >
            查看证据
          </Button>
          <Link
            to={detailPath(
              `/shared-access/observations/${encodeURIComponent(item.observation_id)}`,
              location.pathname + location.search,
            )}
          >
            查看详情
          </Link>
        </div>
      ),
    },
  ]
  const identityColumns: ColumnsType<Status['identity'][number]> = [
    {
      title: '校区 / 接入域',
      key: 'scope',
      width: 190,
      render: (_, source) => `${source.scope.campus_id} / ${source.scope.access_domain}`,
    },
    {
      title: '状态',
      key: 'state',
      width: 150,
      render: (_, source) =>
        states[source.state] ? (
          <Tag color={source.fresh ? 'green' : 'orange'}>{states[source.state]}</Tag>
        ) : null,
    },
    {
      title: '最近源观测',
      key: 'observed',
      width: 170,
      render: (_, source) => (source.observed_at ? time(source.observed_at) : ''),
    },
    {
      title: '地址关联',
      dataIndex: 'record_count',
      width: 100,
      render: (value: number) => `${value} 条`,
    },
    {
      title: '阻断原因',
      key: 'blocker',
      width: 180,
      render: (_, source) => blockers[source.blocker] ?? '',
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
            { key: 'associations', label: '共享行为' },
            { key: 'reviews', label: '人工核验' },
          ]}
        />
        {can(session.data, 'risks:read') && (
          <Popover
            trigger="click"
            placement="bottomRight"
            content={
              <div className="list-popover">
                <StreamRiskCutoverNotice
                  expanded
                  fallback={<p className="list-popover-empty">当前没有历史缺口记录。</p>}
                />
              </div>
            }
          >
            <Button size="small" className="page-tabs-action">
              历史缺口
            </Button>
          </Popover>
        )}
      </div>
      {tab === 'associations' && (
        <>
          <AppTableBar
            searchPlaceholder={
              !isHistory && can(session.data, 'identity:read')
                ? '账号、IP 或终端'
                : 'IP、终端、品牌或型号'
            }
            searchValue={behaviorSearchInput}
            onSearchChange={setBehaviorSearchInput}
            filters={
              <>
                <Segmented
                  className="shared-account-range"
                  aria-label="共享行为视图"
                  value={behaviorView}
                  options={[
                    { label: '当前活跃', value: 'active' },
                    { label: '历史记录', value: 'history' },
                  ]}
                  onChange={(value) => setBehaviorView(String(value))}
                />
                <Select
                  aria-label={isHistory ? '历史证据范围' : '判定状态'}
                  allowClear={!isHistory}
                  placeholder="全部判定状态"
                  value={isHistory ? historyBasis : behaviorStatus || undefined}
                  onChange={(value) =>
                    isHistory ? setHistoryBasis(value) : setBehaviorStatus(value || '')
                  }
                  options={
                    isHistory
                      ? [
                          { value: 'shared', label: '历史多终端证据' },
                          { value: 'clues', label: '旧规则线索复核' },
                        ]
                      : Object.entries(behaviorStates).map(([value, label]) => ({ value, label }))
                  }
                />
              </>
            }
          />
          <section className="surface">
            <AppListHeader
              title={
                isHistory
                  ? historyBasis === 'clues'
                    ? '旧规则线索复核'
                    : '历史共享观察'
                  : '镜像流量中的共享行为'
              }
              count={behavior.data ? `本页 ${behavior.data.items.length} 条` : undefined}
              actions={<Tag color="blue">仅记录，未执行</Tag>}
            />
            {isHistory && historyBasis === 'clues' && (
              <Alert
                type="warning"
                showIcon
                title="旧规则线索缺少可靠的多终端证据，不表示曾经确认共享，仅供追溯。"
              />
            )}
            {periodQuery && (
              <p className="shared-access-muted">
                报表统计时段 {timeRange(period.get('from')!, period.get('to')!)}
              </p>
            )}
            <AppListSection
              isError={behavior.isError}
              errorTitle="共享行为观察读取失败"
              isLoading={behavior.isLoading}
              loadingRows={4}
              isEmpty={!behaviorItems.length}
              emptyText={
                isHistory
                  ? historyBasis === 'clues'
                    ? '暂无旧规则复核线索'
                    : '暂无有明确多终端证据的历史记录'
                  : '当前时段暂无符合筛选条件的共享观察'
              }
            >
              <AppTable
                rowKey="observation_id"
                columns={behaviorColumns}
                dataSource={behaviorItems}
                tableLayout="fixed"
                scroll={{ x: 888 }}
              />
            </AppListSection>
            <RecordCursorPagination
              page={behaviorPagination.page}
              pageSize={behaviorPagination.pageSize}
              count={behaviorItems.length}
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
            title="账号归属核验"
            count={cursor.metadata.data ? `${cursor.metadata.data.total} 条` : undefined}
            actions={<Tag color="blue">仅记录，未执行</Tag>}
          />
          <AppListSection
            isError={reviews.isError || cursor.metadata.isError || cursor.position.isError}
            errorTitle="复核队列读取失败"
            isLoading={reviews.isLoading || cursor.metadata.isPending || cursor.position.isLocating}
            loadingRows={3}
            isEmpty={!reviewItems.length}
            emptyText="暂无人工账号归属复核记录"
          >
            <AppTable
              rowKey="review_id"
              columns={reviewColumns}
              dataSource={reviewItems}
              tableLayout="fixed"
              scroll={{ x: 902 }}
            />
          </AppListSection>
          <ReviewPagination value={cursor} loading={reviews.isFetching} />
        </section>
      )}
      <AppDetailDrawer
        open={Boolean(inspectObservation)}
        onClose={() => setInspectObservationId(null)}
        title={
          inspectObservation
            ? inspectObservation.account_id
              ? `${inspectObservation.account_id} · ${inspectObservation.ip}`
              : inspectObservation.ip
            : ''
        }
        subtitle={
          inspectObservation &&
          timeRange(inspectObservation.window_start, inspectObservation.window_end)
            ? `观察窗口：${timeRange(inspectObservation.window_start, inspectObservation.window_end)}`
            : undefined
        }
        badges={
          inspectObservation && (
            <Space wrap size={[6, 6]}>
              <Tag
                color={
                  isHistory
                    ? undefined
                    : inspectObservation.status === 'confirmed'
                      ? 'gold'
                      : 'default'
                }
              >
                {isHistory
                  ? historicalBehaviorLabel(inspectObservation)
                  : currentBehaviorLabel(inspectObservation)}
              </Tag>
              <Tag
                color={
                  isHistory
                    ? undefined
                    : inspectObservation.coverage_state === 'verified'
                      ? 'green'
                      : 'orange'
                }
              >
                {inspectObservation.coverage_state === 'verified'
                  ? '采集覆盖已验证'
                  : '采集覆盖待完善'}
              </Tag>
              <Tag color="blue">仅记录，未执行</Tag>
            </Space>
          )
        }
        detailHref={
          inspectObservation
            ? detailPath(
                `/shared-access/observations/${encodeURIComponent(inspectObservation.observation_id)}`,
                location.pathname + location.search,
              )
            : undefined
        }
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
      >
        {inspectObservation && (
          <>
            <section className="app-detail-section">
              <h3 className="app-detail-section-title">归属与上下文</h3>
              <dl className="app-detail-kv-grid">
                {inspectObservation.account_id && (
                  <div className="app-detail-kv">
                    <dt>认证账号</dt>
                    <dd className="mono">{inspectObservation.account_id}</dd>
                  </div>
                )}
                <div className="app-detail-kv">
                  <dt>出口 IP</dt>
                  <dd className="mono">{inspectObservation.ip}</dd>
                </div>
                {inspectObservation.endpoint_id && (
                  <div className="app-detail-kv">
                    <dt>终端标识</dt>
                    <dd className="mono">{inspectObservation.endpoint_id}</dd>
                  </div>
                )}
                {time(inspectObservation.last_seen) && (
                  <div className="app-detail-kv">
                    <dt>最近证据</dt>
                    <dd>{time(inspectObservation.last_seen)}</dd>
                  </div>
                )}
                <div className="app-detail-kv">
                  <dt>规则版本</dt>
                  <dd className="mono">{inspectObservation.rule_version}</dd>
                </div>
                {inspectObservation.router?.assessment_id && (
                  <div className="app-detail-kv">
                    <dt>{isHistory ? '当时关联画像' : '关联路由画像'}</dt>
                    <dd>
                      <Link
                        to={detailPath(
                          `/discovery/routers/${encodeURIComponent(inspectObservation.router.assessment_id)}`,
                          location.pathname + location.search,
                        )}
                      >
                        {routerProfileLabel(
                          inspectObservation.router,
                          !isHistory && inspectObservation.current !== false,
                        ) || '查看画像记录'}
                      </Link>
                    </dd>
                  </div>
                )}
              </dl>
            </section>
            <section className="app-detail-section">
              <h3 className="app-detail-section-title">判定依据与溯源</h3>
              <SharedBehaviorEvidence
                item={inspectObservation}
                historical={isHistory}
                locationPath={location.pathname + location.search}
              />
            </section>
          </>
        )}
      </AppDetailDrawer>
      <AppDetailDrawer
        open={Boolean(inspectReview)}
        onClose={() => setInspectReviewId(null)}
        title={inspectReview ? `账号归属核验 · ${inspectReview.account_id}` : ''}
        subtitle={
          inspectReview ? `${inspectReview.campus_id} / ${inspectReview.access_domain}` : undefined
        }
        badges={
          inspectReview && (
            <Space wrap size={[6, 6]}>
              {states[inspectReview.latest_result.state] && (
                <Tag>{states[inspectReview.latest_result.state]}</Tag>
              )}
              <Tag>第 {inspectReview.episode} 轮</Tag>
              <Tag>版本 {inspectReview.latest_version}</Tag>
            </Space>
          )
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
          if (inspectReviewIndex > 0)
            setInspectReviewId(reviewItems[inspectReviewIndex - 1].review_id)
        }}
        onNext={() => {
          if (inspectReviewIndex >= 0 && inspectReviewIndex < reviewItems.length - 1) {
            setInspectReviewId(reviewItems[inspectReviewIndex + 1].review_id)
          }
        }}
      >
        {inspectReview && (
          <section className="app-detail-section">
            <h3 className="app-detail-section-title">当前依据摘要</h3>
            <dl className="app-detail-kv-grid">
              <div className="app-detail-kv">
                <dt>覆盖状态</dt>
                <dd>{coverageLabels[inspectReview.coverage_state] ?? ''}</dd>
              </div>
              <div className="app-detail-kv">
                <dt>会话代次</dt>
                <dd className="mono">{inspectReview.session_generation}</dd>
              </div>
              {timeRange(inspectReview.latest_result.from, inspectReview.latest_result.to) && (
                <div className="app-detail-kv">
                  <dt>观察时间范围</dt>
                  <dd>
                    {timeRange(inspectReview.latest_result.from, inspectReview.latest_result.to)}
                  </dd>
                </div>
              )}
              {inspectReview.latest_result.quantity_known && (
                <div className="app-detail-kv">
                  <dt>确认设备下界</dt>
                  <dd>{inspectReview.latest_result.device_lower_bound} 台</dd>
                </div>
              )}
            </dl>
            {inspectReview.last_conclusion && (
              <div className="shared-access-item">
                <strong>最近人工结论</strong>
                <p>{inspectReview.last_conclusion.reason}</p>
                <p className="shared-access-muted">
                  操作者：{inspectReview.last_conclusion.operator_id} · 版本{' '}
                  {inspectReview.last_conclusion.evidence_version}
                </p>
              </div>
            )}
          </section>
        )}
      </AppDetailDrawer>
      <details
        onToggle={(e) => setHealthOpen(e.currentTarget.open)}
        className="surface filter-disclosure shared-health-disclosure"
      >
        <summary>链路与处置说明</summary>
        <div className="filter-disclosure-content">
          <AppFactBar
            items={[
              '共享确认记录策略只记录，不执行下线',
              '账号按事件窗口归责，覆盖不足和身份冲突会说明原因',
              '执行功能关闭为预期配置',
            ]}
          />
          {status.isError ? (
            <AppErrorAlert title="链路状态读取失败" />
          ) : status.isLoading ? (
            <AppLoadingState rows={2} />
          ) : (
            status.data && (
              <Card
                className="shared-health-card"
                title="链路状态"
                extra={
                  <span className="shared-access-muted">
                    检查时间：{time(status.data.checked_at)}
                  </span>
                }
              >
                <div className="shared-access-grid">
                  {(['collection', 'materialization', 'policy', 'controller'] as const).map(
                    (key, index) => (
                      <article className="shared-access-item" key={key}>
                        <strong>{['采集数据', '共享物化', '策略记录', '执行功能'][index]}</strong>
                        {states[status.data![key].state] && (
                          <Tag>
                            {key === 'controller' && status.data![key].state === 'disabled'
                              ? '执行功能关闭（预期配置）'
                              : states[status.data![key].state]}
                          </Tag>
                        )}
                        {blockers[status.data![key].blocker] && (
                          <p>{blockers[status.data![key].blocker]}</p>
                        )}
                      </article>
                    ),
                  )}
                </div>
                <AppListHeader title="认证身份" count={`${status.data.identity.length} 个来源`} />
                {status.data.identity.length === 0 ? (
                  <AppEmptyState description="尚未配置身份来源，请在处置网关设置身份来源与范围" />
                ) : (
                  <AppTable
                    rowKey={(source) =>
                      source.connector_id ||
                      `${source.scope.campus_id}/${source.scope.access_domain}`
                    }
                    columns={identityColumns}
                    dataSource={status.data.identity}
                    scroll={{ x: 780 }}
                  />
                )}
              </Card>
            )
          )}
        </div>
      </details>
    </section>
  )
}

