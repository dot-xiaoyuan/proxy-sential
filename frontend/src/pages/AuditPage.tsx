import '../styles/pages/system.css'
import { detailPath } from '../shared/routing/returnTo'
import { useDebouncedUrlSearch } from '../shared/ui/useDebouncedUrlSearch'
import { useUrlState } from '../shared/ui/useUrlState'
import { Button, Tag, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { Link, useLocation } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'

import { request } from '../shared/api/client'
import type { AuditLog } from '../shared/api/types'
import {
  AppErrorAlert,
  AppListHeader,
  AppLoadingState,
  AppTable,
  AppTableBar,
  CsvExportButton,
  RecordCursorPagination,
  formatDateTime,
  useRecordCursorPagination,
} from '../shared/ui'
import {
  formatAuditAction,
  formatAuditActor,
  formatAuditOutcome,
  formatAuditTarget,
} from './auditLabels'

export function AuditPage() {
  const location = useLocation()
  const [query, setQuery] = useUrlState('q', '')
  const [searchInput, setSearchInput] = useDebouncedUrlSearch(query, setQuery, 300)
  const pagination = useRecordCursorPagination(`audit:${query}`)
  const params = new URLSearchParams({ seek: '1', limit: String(pagination.pageSize) })
  if (query) params.set('q', query)
  if (pagination.cursor) params.set('cursor', pagination.cursor)
  const logs = useQuery({
    queryKey: ['audit-logs', 'seek', params.toString()],
    queryFn: ({ signal }) =>
      request<{
        logs: AuditLog[]
        next_cursor?: string
        has_more?: boolean
        page?: { next_cursor: string | null }
      }>(`/audit-logs?${params}`, { signal }),
    placeholderData: keepPreviousData,
  })
  const nextCursor = logs.data?.next_cursor ?? logs.data?.page?.next_cursor ?? ''
  const columns: ColumnsType<AuditLog> = [
    {
      title: '时间',
      dataIndex: 'created_at',
      width: 180,
      render: (value: string) => formatDateTime(value),
    },
    {
      title: '操作者',
      dataIndex: 'actor',
      width: 150,
      render: (value: string) => {
        const display = formatAuditActor(value)
        return (
          <Typography.Text className="list-cell-nowrap" title={value}>
            {display}
          </Typography.Text>
        )
      },
    },
    {
      title: '操作类型',
      dataIndex: 'action',
      width: 180,
      render: (value: string) => {
        const meta = formatAuditAction(value)
        return (
          <Tag className="compact-tag" color={meta.color} title={value}>
            {meta.label}
          </Tag>
        )
      },
    },
    {
      title: '操作对象',
      dataIndex: 'target',
      render: (value: string, row) => {
        const display = formatAuditTarget(row.action, value, row.outcome)
        return (
          <Link
            className="list-cell-nowrap"
            title={value || display}
            to={detailPath(
              `/audit/${encodeURIComponent(row.audit_id)}`,
              location.pathname + location.search,
            )}
          >
            {display}
          </Link>
        )
      },
    },
    {
      title: '结果',
      dataIndex: 'outcome',
      width: 140,
      render: (value: string, row) => {
        const meta = formatAuditOutcome(value, row.action)
        return (
          <Tag className="compact-tag" color={meta.color} title={value}>
            {meta.label}
          </Tag>
        )
      },
    },
  ]
  return (
    <main className="page">
      {logs.isError && (
        <AppErrorAlert
          title="操作日志读取失败"
          message={logs.error.message}
          action={
            <Button size="small" onClick={() => void logs.refetch()}>
              重试
            </Button>
          }
        />
      )}
      <AppTableBar
        onClearFilters={() => {
          setSearchInput('')
          setQuery('')
        }}
        onSearchChange={setSearchInput}
        searching={logs.isFetching}
        searchPlaceholder="搜索操作者、操作类型、对象或结果"
        searchValue={searchInput}
      />
      <section className="surface">
        <AppListHeader
          title="操作日志"
          count={`${logs.data?.logs.length ?? 0} 条`}
          actions={<CsvExportButton kind="audit" label="导出审计 CSV" />}
        />
        {logs.isLoading && !logs.data ? (
          <AppLoadingState rows={8} />
        ) : (
          <>
            <AppTable
              columns={columns}
              dataSource={logs.data?.logs ?? []}
              rowKey="audit_id"
              scroll={{ x: 900 }}
            />
            <RecordCursorPagination
              page={pagination.page}
              pageSize={pagination.pageSize}
              count={logs.data?.logs.length ?? 0}
              nextCursor={nextCursor}
              fetching={logs.isFetching}
              visitedPages={pagination.visitedPages}
              onFirst={pagination.first}
              onPageChange={pagination.goToPage}
              onNext={() => pagination.next(nextCursor)}
              onPrevious={pagination.previous}
              onPageSizeChange={pagination.changePageSize}
            />
          </>
        )}
      </section>
    </main>
  )
}
