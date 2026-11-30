import { statusText } from '../shared/ui/status'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { App as AntApp, Button, Modal, Popconfirm, Space, Tag } from 'antd'
import { api } from '../shared/api/client'
import { request } from '../shared/api/client'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useSession } from '../shared/api/queries'
import type { EnforcementAction } from '../shared/api/types'
import { can } from '../shared/auth/permissions'
import { NativeObservations } from '../entities/evidence/NativeObservations'
import {
  AppErrorAlert,
  AppListHeader,
  AppLoadingState,
  AppTable,
  formatDateTime,
} from '../shared/ui'
import {
  RecordCursorPagination,
  useRecordCursorPagination,
} from '../shared/ui/RecordCursorPagination'
import { evidenceReviewReason } from '../shared/evidenceReview'
const evidenceReviewLabels: Record<string, string> = {
  rule_verified: '强证据规则通过',
  pending_review: '历史记录待核验',
  insufficient_evidence: '旧规则证据不足',
  unverified: '证据缺失，待核验',
}
export function ActionHistory() {
  const pagination = useRecordCursorPagination('actions')
  const params = new URLSearchParams({ seek: '1', limit: String(pagination.pageSize) })
  if (pagination.cursor) params.set('cursor', pagination.cursor)
  const actions = useQuery({
    queryKey: ['actions', 'seek', params.toString()],
    queryFn: () =>
      request<{ items: EnforcementAction[]; next_cursor: string }>(`/actions?${params}`),
  })
  const session = useSession()
  const { message } = AntApp.useApp()
  const [selectedAction, setSelectedAction] = useState<string>()
  const revokeMutation = useMutation({
    mutationFn: (actionId: string) => api.revokeAction(actionId),
    onSuccess: () => {
      void message.success('撤销请求已提交')
      void actions.refetch()
    },
    onError: (error: Error) => {
      void message.error(error.message || '撤销请求提交失败')
    },
  })
  if (actions.isLoading) return <AppLoadingState rows={6} />
  if (actions.isError || !actions.data) return <AppErrorAlert title="处置动作读取失败" />
  return (
    <>
      <AppListHeader title="处置动作记录" count={`${actions.data.items.length} 条`} />
      <AppTable
        dataSource={actions.data.items}
        rowKey="action_id"
        scroll={{ x: 960 }}
        locale={{ emptyText: '暂无处置动作' }}
        columns={[
          { title: '动作', dataIndex: 'action_type', render: (value: string) => statusText(value) },
          {
            title: '对象',
            dataIndex: 'subject_id',
            render: (value: string) => <span className="nowrap-cell">{value}</span>,
          },
          {
            title: '模式',
            dataIndex: 'mode',
            render: (value: string) => (
              <Tag>{value === 'record_only' ? '仅记录' : statusText(value)}</Tag>
            ),
          },
          {
            title: '状态',
            dataIndex: 'status',
            render: (value: string) => (
              <Tag
                color={
                  value === 'succeeded'
                    ? 'green'
                    : value === 'failed' || value === 'blocked'
                      ? 'red'
                      : 'blue'
                }
              >
                {statusText(value)}
              </Tag>
            ),
          },
          {
            title: '证据核验',
            key: 'evidence_review_status',
            render: (_, item) =>
              item.evidence_review_status ? (
                <Tag
                  color={
                    item.evidence_review_status === 'insufficient_evidence'
                      ? 'red'
                      : item.evidence_review_status === 'rule_verified'
                        ? 'green'
                        : 'orange'
                  }
                  title={evidenceReviewReason(item.evidence_review_reason)}
                >
                  {evidenceReviewLabels[item.evidence_review_status]}
                </Tag>
              ) : null,
          },
          {
            title: '时间',
            dataIndex: 'created_at',
            render: (value: string) => <span className="nowrap-cell">{formatDateTime(value)}</span>,
          },
          {
            title: '操作',
            render: (_, item) => (
              <Space wrap>
                {item.mode === 'record_only' && item.policy_parameters?.observation_id ? (
                  <Link
                    to={`/actions?tab=decisions&observation_id=${encodeURIComponent(item.policy_parameters.observation_id)}&decision_result=all`}
                  >
                    策略依据
                  </Link>
                ) : (
                  <Button onClick={() => setSelectedAction(item.action_id)}>执行记录</Button>
                )}
                {item.mode !== 'record_only' && (
                  <Popconfirm
                    title="确认提交撤销该处置动作的请求？"
                    okText="确认撤销"
                    cancelText="取消"
                    disabled={
                      !can(session.data, 'actions:revoke') ||
                      item.status !== 'succeeded' ||
                      revokeMutation.isPending
                    }
                    onConfirm={() => {
                      revokeMutation.mutate(item.action_id)
                    }}
                  >
                    <Button
                      disabled={!can(session.data, 'actions:revoke') || item.status !== 'succeeded'}
                      loading={
                        revokeMutation.isPending && revokeMutation.variables === item.action_id
                      }
                    >
                      撤销
                    </Button>
                  </Popconfirm>
                )}
              </Space>
            ),
          },
        ]}
      />
      <RecordCursorPagination
        page={pagination.page}
        pageSize={pagination.pageSize}
        count={actions.data.items.length}
        nextCursor={actions.data.next_cursor}
        fetching={actions.isFetching}
        onNext={() => pagination.next(actions.data.next_cursor)}
        onPrevious={pagination.previous}
        onPageSizeChange={pagination.changePageSize}
      />
      <Modal
        title="原生执行记录"
        open={Boolean(selectedAction)}
        footer={null}
        onCancel={() => setSelectedAction(undefined)}
        destroyOnHidden
      >
        {selectedAction && <NativeObservations key={selectedAction} actionId={selectedAction} />}
      </Modal>
    </>
  )
}
