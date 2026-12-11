import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Card, Form, Input, Modal, Select, Space, Tag } from 'antd'
import { request } from '../shared/api/client'
import { useSession } from '../shared/api/queries'
import { can } from '../shared/auth/permissions'
import { safeReturnTo } from '../shared/routing/returnTo'
import { AppErrorAlert, AppListSection, AppLoadingState, AppPageHeader } from '../shared/ui'
import { Notice as Alert } from '../shared/ui/Notice'
import { statusText } from '../shared/ui/status'
import { SharedDisconnectPanel } from './SharedDisconnectPanel'
import {
  ReviewPagination,
  blockers,
  states,
  time,
  timeRange,
  useReviewPagination,
  type Page,
  type Review,
  type SharedResult,
  type Status,
} from './sharedAccessShared'

const signalLabels: Record<string, string> = {
  ua_os: 'UA 系统差异',
  ttl_path: 'TTL 路径差异',
  tls_stack: 'TLS 特征差异',
  dhcp_stack: 'DHCP 特征差异',
  ieee1905_association: 'EasyMesh 拓扑关联',
  router_identity: '路由器特征识别',
  confirmed_same_exit_endpoints: '同账号多终端',
}

export function SharedReviewDetailsPage() {
  const [params] = useSearchParams()
  const session = useSession()
  const { id } = useParams()
  const cache = useQueryClient()
  const [confirmVersion, setConfirmVersion] = useState<number>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [form] = Form.useForm<{ conclusion: string; reason: string }>()
  const root = `/shared-access/reviews/${encodeURIComponent(id ?? '')}`
  const evidenceCursor = useReviewPagination(`${root}/evidence`, 'evidence')
  const executionCursor = useReviewPagination(`${root}/executions`, 'executions')
  const canReadIdentity = can(session.data, 'identity:read')
  const identityStatus = useQuery({
    queryKey: ['shared-access-status'],
    queryFn: ({ signal }) => request<Status>('/shared-access/status', { signal }),
    enabled: canReadIdentity,
    refetchInterval: 15_000,
    refetchIntervalInBackground: false,
  })
  const detail = useQuery({
    queryKey: ['shared-review', id],
    queryFn: ({ signal }) => request<Review>(root, { signal }),
  })
  const evidence = useQuery({
    queryKey: [
      'shared-review-evidence',
      id,
      evidenceCursor.cursor,
      evidenceCursor.pageSize,
      evidenceCursor.snapshot,
    ],
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams({ limit: String(evidenceCursor.pageSize) })
      if (evidenceCursor.cursor) qs.set('cursor', evidenceCursor.cursor)
      if (evidenceCursor.snapshot) qs.set('snapshot', evidenceCursor.snapshot)
      return request<
        Page<{
          version: number
          evidence: {
            result: SharedResult
            window: {
              feature_samples?: Record<string, Record<string, { count: number; buckets: number[] }>>
              records?: { event_id: string; source: string }[]
            }
          }
          created_at: string
        }>
      >(`${root}/evidence?${qs}`, { signal })
    },
    enabled: evidenceCursor.ready,
    placeholderData: keepPreviousData,
  })
  const executions = useQuery({
    queryKey: [
      'shared-review-executions',
      id,
      executionCursor.cursor,
      executionCursor.pageSize,
      executionCursor.snapshot,
    ],
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams({ limit: String(executionCursor.pageSize) })
      if (executionCursor.cursor) qs.set('cursor', executionCursor.cursor)
      if (executionCursor.snapshot) qs.set('snapshot', executionCursor.snapshot)
      return request<Page<{ action_id: string; status: string; mode: string }>>(
        `${root}/executions?${qs}`,
        { signal },
      )
    },
    enabled: executionCursor.ready,
    placeholderData: keepPreviousData,
    refetchInterval: (query) => {
      const items = query.state.data?.items ?? []
      const hasInFlight = items.some(
        (item) => item.status === 'pending' || item.status === 'running' || item.status === 'queued',
      )
      return hasInFlight ? 10_000 : false
    },
    refetchIntervalInBackground: false,
  })
  if (detail.isLoading) return <AppLoadingState rows={4} />
  if (detail.isError || !detail.data) return <AppErrorAlert title="共享复核详情读取失败" />
  const review = detail.data
  const save = async () => {
    try {
      const values = await form.validateFields()
      setBusy(true)
      setError('')
      await request(`${root}/conclusion`, {
        method: 'POST',
        body: JSON.stringify({ ...values, evidence_version: confirmVersion }),
      })
      setConfirmVersion(undefined)
      form.resetFields()
      await cache.invalidateQueries({ queryKey: ['shared-review', id] })
    } catch (reason) {
      if (reason && typeof reason === 'object' && 'errorFields' in reason) return
      setError(reason instanceof Error ? reason.message : '复核保存失败')
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="page shared-access-page">
      <AppPageHeader
        title={`账号归属核验：${review.account_id}`}
        subtitle={`${review.campus_id} / ${review.access_domain}`}
        extra={
          <Space wrap>
            <Link to={safeReturnTo(params.get('return_to'), '/shared-access?tab=reviews')}>
              返回核验队列
            </Link>
            {can(session.data, 'cases:write') && (
              <Button
                onClick={() => {
                  setConfirmVersion(review.latest_version)
                  setError('')
                }}
              >
                记录人工结论
              </Button>
            )}
          </Space>
        }
      />
      <Alert
        type="warning"
        showIcon
        title="人工处置须通过身份、证据与指定账号授权检查"
        description="证据不足不能解释为恢复正常；人工结论不会自动执行处罚。"
      />
      {error && <AppErrorAlert title={error} />}
      <Card title="身份来源">
        {identityStatus.isError ? (
          <AppErrorAlert title="当前身份状态不可用，不能处置" />
        ) : (
          identityStatus.data?.identity
            .filter(
              (source) =>
                source.scope.campus_id === review.campus_id &&
                source.scope.access_domain === review.access_domain,
            )
            .map((source) => (
              <article
                className="shared-access-item"
                key={
                  source.connector_id || `${source.scope.campus_id}/${source.scope.access_domain}`
                }
              >
                {states[source.state] && (
                  <Tag color={source.fresh ? 'green' : 'orange'}>{states[source.state]}</Tag>
                )}
                <p>当前源观测：{time(source.observed_at)}</p>
                {blockers[source.blocker] && <p>{blockers[source.blocker]}</p>}
              </article>
            ))
        )}
      </Card>
      <Card title="当前依据">
        <Space wrap>
          {states[review.latest_result.state] && <Tag>{states[review.latest_result.state]}</Tag>}
          <Tag>版本 {review.latest_version}</Tag>
          <Tag>独立轮次 {review.episode}</Tag>
        </Space>
        {timeRange(review.latest_result.from, review.latest_result.to) && (
          <p>时间范围：{timeRange(review.latest_result.from, review.latest_result.to)}</p>
        )}
        {review.latest_result.quantity_known && (
          <p>已确认设备下界：{review.latest_result.device_lower_bound}</p>
        )}
        {!!review.latest_result.signal_groups?.length && (
          <p>
            独立信号：
            {review.latest_result.signal_groups
              .map((group) => signalLabels[group] ?? group)
              .join('、')}
          </p>
        )}
        {review.last_conclusion && (
          <article className="shared-access-item">
            <strong>
              最近人工结论：
              {(
                { shared: '共享依据成立', normal: '正常', insufficient: '证据不足' } as Record<
                  string,
                  string
                >
              )[review.last_conclusion.conclusion] ?? ''}
            </strong>
            <p>{review.last_conclusion.reason}</p>
            <p>
              操作者：{review.last_conclusion.operator_id} · 依据版本{' '}
              {review.last_conclusion.evidence_version}
            </p>
            {review.last_conclusion.evidence_version !== review.latest_version && (
              <Tag color="orange">依据已更新，需重新复核</Tag>
            )}
          </article>
        )}
      </Card>
      <Card title="证据版本与时间共现">
        {evidence.isError || evidenceCursor.position.isError ? (
          <AppErrorAlert title="证据历史读取失败" />
        ) : (evidence.isLoading || evidenceCursor.position.isLocating) && !evidence.data ? (
          <AppLoadingState rows={2} />
        ) : (
          evidence.data?.items.map((item) => (
            <article className="shared-access-item" key={item.version}>
              <strong>依据版本 {item.version}</strong>
              <p>{time(item.created_at)}</p>
              {Object.entries(item.evidence.window.feature_samples ?? {})
                .filter(
                  ([, features]) =>
                    features && typeof features === 'object' && Object.keys(features).length > 0,
                )
                .map(([family, features]) => (
                  <div key={family}>
                    <strong>{signalLabels[family] ?? family}</strong>
                    {Object.entries(features ?? {}).map(([value, sample]) => (
                      <p key={value}>
                        {value}：共命中 {sample?.count ?? 0} 次（跨{' '}
                        {sample?.buckets?.length ?? 0} 个观测时段）
                      </p>
                    ))}
                  </div>
                ))}
              {!!item.evidence.window.records?.length && (
                <details className="shared-trace-tech-details">
                  <summary>原始事件索引（{item.evidence.window.records.length} 条）</summary>
                  <div className="shared-trace-tech-body">
                    {item.evidence.window.records.slice(0, 12).map((record, index) =>
                      record.event_id ? (
                        <Link
                          key={`${record.source}-${record.event_id}-${index}`}
                          className="shared-trace-tech-link"
                          to={`/events/${encodeURIComponent(record.event_id)}`}
                        >
                          原始事件 #{index + 1}
                        </Link>
                      ) : null,
                    )}
                  </div>
                </details>
              )}
            </article>
          ))
        )}
        <ReviewPagination
          value={evidenceCursor}
          loading={evidence.isFetching}
          hasMore={Boolean(evidence.data?.next_cursor)}
        />
      </Card>
      <SharedDisconnectPanel id={review.review_id} />
      <Card title="关联执行记录">
        {
          <AppListSection
            isError={executions.isError || executionCursor.position.isError}
            errorTitle="执行记录读取失败"
            isLoading={
              (executions.isLoading || executionCursor.position.isLocating) && !executions.data
            }
            loadingRows={2}
            isEmpty={!executions.data?.items.length}
            emptyText="暂无执行记录；复核结论不会自动下线"
          >
            {(executions.data?.items ?? []).map((item) => (
              <article className="shared-access-item" key={item.action_id}>
                <Space wrap>
                  <Tag>{statusText(item.mode)}</Tag>
                  <Tag>{statusText(item.status)}</Tag>
                </Space>
                {can(session.data, 'actions:revoke') &&
                  ['pending', 'running', 'blocked'].includes(item.status) && (
                    <Button
                      onClick={() =>
                        void request(`/actions/${encodeURIComponent(item.action_id)}/revoke`, {
                          method: 'POST',
                        })
                          .then(() =>
                            cache.invalidateQueries({ queryKey: ['shared-review-executions', id] }),
                          )
                          .catch((reason) =>
                            setError(reason instanceof Error ? reason.message : '撤销失败'),
                          )
                      }
                    >
                      停止后续发送
                    </Button>
                  )}
              </article>
            ))}
          </AppListSection>
        }
        <ReviewPagination
          value={executionCursor}
          loading={executions.isFetching}
          hasMore={Boolean(executions.data?.next_cursor)}
        />
      </Card>
      <Modal
        title={`人工复核 · 依据版本 ${confirmVersion ?? ''}`}
        open={confirmVersion !== undefined}
        onCancel={() => setConfirmVersion(undefined)}
        onOk={() => void save()}
        confirmLoading={busy}
        okText="保存结论"
        cancelText="取消"
      >
        {error && <AppErrorAlert title={error} />}
        <Form form={form} layout="vertical">
          <Form.Item name="conclusion" label="复核结论" rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'shared', label: '共享依据成立' },
                { value: 'normal', label: '正常' },
                { value: 'insufficient', label: '证据不足' },
              ]}
            />
          </Form.Item>
          <Form.Item name="reason" label="复核理由" rules={[{ required: true }]}>
            <Input.TextArea rows={3} maxLength={4096} />
          </Form.Item>
        </Form>
      </Modal>
    </section>
  )
}
