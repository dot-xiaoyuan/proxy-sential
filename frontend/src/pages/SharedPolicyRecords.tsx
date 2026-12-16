import { Notice as Alert } from '../shared/ui/Notice'
import { useCallback, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Button, Input, Select, Tag } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { request } from '../shared/api/client'
import {
  AppEmptyState,
  AppErrorAlert,
  AppListHeader,
  AppLoadingState,
  AppTable,
  AppTableBar,
  RecordCursorPagination,
  SubjectIdentityCell,
} from '../shared/ui'
import { formatDateTime } from '../shared/ui/format'
import { statusColor } from '../shared/ui/status'
import {
  SharedTraceDrawer,
  formatActionTypeLabel,
  formatDurationText,
} from '../features/shared-access/SharedTraceDrawer'
import { sharedPolicyLabel, sharedReason } from '../features/shared-access/sharedPolicyLabels'
import { isPersistentNATBasis, isRouterConfirmationBasis } from '../shared/sharedAccessBasis'

import type { SharedPolicyDecision } from '../shared/api/types'
export type { SharedPolicyDecision }
export { sharedPolicyLabel, sharedReason }

const formatTime = formatDateTime

function decisionBasis(item: SharedPolicyDecision): string {
  return (
    item.attribution?.confirmation_basis ||
    item.evidence?.persistent_nat_proof?.basis ||
    (item.evidence?.authenticated_router ? 'authenticated_router' : '')
  )
}

function sharedSummaryTitle(item: SharedPolicyDecision) {
  if (item.result === 'whitelist_suppressed') return '白名单豁免'
  const basis = decisionBasis(item)
  if (isRouterConfirmationBasis(basis)) return '确认接入路由器共享'
  if (basis === 'persistent_cross_ttl_nat') return '确认持续多设备共享'
  const devices = item.evidence?.device_lower_bound ?? 0
  if (devices > 1) return `${devices} 台设备共享接入`
  if (item.result === 'insufficient') return '未满足共享触发条件'
  if (item.result === 'expired') return '历史共享记录'
  return '多终端共享上网'
}

function outcomeStatusInfo(item: SharedPolicyDecision): {
  label: string
  color: string
  note: string
} {
  if (item.result === 'whitelist_suppressed') {
    return { label: '白名单豁免', color: 'default', note: '已自动豁免' }
  }
  if (item.result === 'matched') {
    if (item.evidence_review_status === 'insufficient_evidence') {
      return { label: '旧规则记录', color: 'orange', note: '证据不足，未执行' }
    }
    if (
      item.evidence_review_status === 'unverified' ||
      item.evidence_review_status === 'pending_review'
    ) {
      return { label: '历史待核查', color: 'orange', note: '仅保留记录' }
    }
    return {
      label: formatActionTypeLabel(item.planned_action),
      color: 'gold',
      note: '仅记录，未执行',
    }
  }
  if (item.result === 'insufficient') {
    return { label: '未触发处置', color: 'default', note: '未达策略条件' }
  }
  return { label: '已过期', color: statusColor(item.result) ?? 'default', note: '仅保留记录' }
}

export function SharedPolicyRecords() {
  const [params, setParams] = useSearchParams()
  const [moreOpen, setMoreOpen] = useState(false)
  const [inspectDecisionId, setInspectDecisionId] = useState<string | null>(null)
  const [pageSize, setPageSize] = useState(20)
  const [paging, setPaging] = useState({ scope: '', page: 1, cursors: [''], snapshot: '' })

  const requestedResult = params.get('decision_result') ?? 'matched'
  const result = ['matched', 'insufficient', 'expired', 'whitelist_suppressed', 'all'].includes(
    requestedResult,
  )
    ? requestedResult
    : 'matched'
  const account = params.get('decision_account') ?? ''
  const ip = params.get('decision_ip') ?? ''
  const from = params.get('decision_from') ?? ''
  const to = params.get('decision_to') ?? ''
  const observation = params.get('observation_id') ?? ''
  const [accountInput, setAccountInput] = useState(account)
  const [ipInput, setIpInput] = useState(ip)

  const update = useCallback(
    (key: string, value: string) => {
      setPaging({ scope: '', page: 1, cursors: [''], snapshot: '' })
      setParams((current) => {
        const next = new URLSearchParams(current)
        if (value) next.set(key, value)
        else next.delete(key)
        return next
      })
    },
    [setPaging, setParams],
  )

  useEffect(() => {
    setAccountInput((cur) => (cur.trim() === account ? cur : account))
  }, [account])
  useEffect(() => {
    setIpInput((cur) => (cur.trim() === ip ? cur : ip))
  }, [ip])
  useEffect(() => {
    const timer = globalThis.setTimeout(() => {
      const next = accountInput.trim()
      if (next !== account) update('decision_account', next)
    }, 300)
    return () => globalThis.clearTimeout(timer)
  }, [account, accountInput, update])
  useEffect(() => {
    const timer = globalThis.setTimeout(() => {
      const next = ipInput.trim()
      if (next !== ip) update('decision_ip', next)
    }, 300)
    return () => globalThis.clearTimeout(timer)
  }, [ip, ipInput, update])

  const queryParams = new URLSearchParams({
    trigger: 'shared_access',
    result,
    limit: String(pageSize),
  })
  if (result === 'all') queryParams.delete('result')
  if (account) queryParams.set('account_id', account)
  if (ip) queryParams.set('ip', ip)
  if (observation) queryParams.set('observation_id', observation)

  const fromTime = from ? new Date(from).getTime() : undefined
  const toTime = to ? new Date(to).getTime() : undefined
  const invalidRange =
    (fromTime !== undefined && !Number.isFinite(fromTime)) ||
    (toTime !== undefined && !Number.isFinite(toTime)) ||
    (fromTime !== undefined && toTime !== undefined && fromTime >= toTime)
  if (fromTime !== undefined && Number.isFinite(fromTime))
    queryParams.set('from', new Date(fromTime).toISOString())
  if (toTime !== undefined && Number.isFinite(toTime))
    queryParams.set('to', new Date(toTime).toISOString())

  const scopeKey = queryParams.toString()
  const currentPaging =
    paging.scope === scopeKey ? paging : { scope: scopeKey, page: 1, cursors: [''], snapshot: '' }
  const page = currentPaging.page
  if (currentPaging.snapshot) queryParams.set('snapshot', currentPaging.snapshot)
  const cursor = currentPaging.cursors[page - 1]
  if (cursor) queryParams.set('cursor', cursor)

  const query = useQuery({
    queryKey: ['shared-policy-records', queryParams.toString()],
    queryFn: ({ signal }) =>
      request<{
        items: SharedPolicyDecision[]
        next_cursor: string
        snapshot?: string
      }>(`/policy-decisions?${queryParams}`, { signal }),
    enabled: !invalidRange,
    placeholderData: keepPreviousData,
  })

  const items = query.data?.items ?? []
  const changePageSize = (size: number) => {
    setPageSize(size)
    setPaging({ scope: '', page: 1, cursors: [''], snapshot: '' })
  }
  const nextPage = () => {
    if (query.data?.next_cursor)
      setPaging({
        scope: scopeKey,
        page: page + 1,
        cursors: [...currentPaging.cursors.slice(0, page), query.data.next_cursor],
        snapshot: query.data.snapshot ?? currentPaging.snapshot,
      })
  }
  const previousPage = () => {
    if (page > 1) setPaging({ ...currentPaging, page: page - 1 })
  }
  const firstPage = () => {
    if (page > 1) setPaging({ ...currentPaging, page: 1 })
  }

  const moreCount = [ip, from, to].filter(Boolean).length
  const columns: ColumnsType<SharedPolicyDecision> = [
    {
      title: '上网账号 / IP',
      key: 'subject',
      width: 190,
      render: (_, item) => {
        const scope = [item.campus_id, item.access_domain].filter(Boolean).join(' / ')
        return (
          <SubjectIdentityCell
            accountId={item.account_id}
            ip={item.ip}
            extra={scope ? <span className="shared-access-muted">{scope}</span> : undefined}
          />
        )
      },
    },
    {
      title: '共享概况',
      key: 'behavior',
      width: 210,
      render: (_, item) => {
        const basis = decisionBasis(item)
        return (
          <div className="shared-record-behavior">
            <strong>{sharedSummaryTitle(item)}</strong>
            {item.evidence?.authenticated_router && <Tag color="red">路由器直连认证</Tag>}
            {!item.evidence?.authenticated_router && basis === 'persistent_router_oui_nat' && (
              <Tag color="red">路由厂商持久共享</Tag>
            )}
            {!item.evidence?.authenticated_router &&
              isPersistentNATBasis(basis) &&
              basis !== 'persistent_router_oui_nat' && <Tag color="red">跨日双 TTL 共享</Tag>}
            {(item.evidence?.device_lower_bound ?? 0) > 1 && (
              <Tag color="blue">{item.evidence?.device_lower_bound} 台终端共用</Tag>
            )}
          </div>
        )
      },
    },
    {
      title: '活跃时长',
      key: 'duration',
      width: 130,
      render: (_, item) => {
        const dur = formatDurationText(item.evidence?.from, item.evidence?.to || item.evaluated_at)
        if (!dur || dur === '0 秒') return <span className="shared-access-muted">单次命中</span>
        return <span className="shared-duration-strong">持续 {dur}</span>
      },
    },
    {
      title: '命中策略',
      key: 'policy',
      width: 155,
      render: (_, item) => (
        <span className="shared-record-policy">{sharedPolicyLabel(item.policy_id)}</span>
      ),
    },
    {
      title: '处置动作与状态',
      key: 'result',
      width: 155,
      render: (_, item) => {
        const info = outcomeStatusInfo(item)
        return (
          <div className="shared-record-outcome">
            <Tag color={info.color}>{info.label}</Tag>
            <span className="shared-access-muted">{info.note}</span>
          </div>
        )
      },
    },
    {
      title: '触发时间',
      key: 'time',
      width: 145,
      render: (_, item) => formatTime(item.evaluated_at),
    },
    {
      title: '操作',
      key: 'detail',
      width: 110,
      fixed: 'right',
      render: (_, item) => (
        <Button type="link" onClick={() => setInspectDecisionId(item.decision_id)}>
          查看时间线
        </Button>
      ),
    },
  ]

  const inspectIndex = inspectDecisionId
    ? items.findIndex((item) => item.decision_id === inspectDecisionId)
    : -1
  const inspectDecision = inspectIndex >= 0 ? items[inspectIndex] : null

  return (
    <>
      <AppTableBar
        searchPlaceholder="搜索账号"
        searchValue={accountInput}
        onSearchChange={setAccountInput}
        filters={
          <>
            <Select
              aria-label="记录结果"
              value={result}
              onChange={(value) => update('decision_result', value)}
              options={[
                { value: 'matched', label: '已命中策略' },
                { value: 'whitelist_suppressed', label: '白名单豁免' },
                { value: 'insufficient', label: '未满足条件' },
                { value: 'expired', label: '已过期' },
                { value: 'all', label: '全部记录' },
              ]}
            />
            <Button size="small" type="text" onClick={() => setMoreOpen((value) => !value)}>
              {moreOpen ? '收起筛选' : '更多筛选'}
              {moreCount ? `（${moreCount}）` : ''}
            </Button>
          </>
        }
        panel={
          moreOpen ? (
            <div className="app-filter-panel">
              <Input
                aria-label="记录 IP"
                placeholder="筛选 IP"
                allowClear
                value={ipInput}
                onChange={(e) => setIpInput(e.target.value)}
              />
              <Input
                aria-label="记录开始时间"
                type="datetime-local"
                value={from}
                onChange={(e) => update('decision_from', e.target.value)}
              />
              <Input
                aria-label="记录结束时间"
                type="datetime-local"
                value={to}
                onChange={(e) => update('decision_to', e.target.value)}
              />
            </div>
          ) : undefined
        }
      />
      <section className="shared-record-panel">
        <AppListHeader
          title="共享策略打击记录"
          count={`本页 ${items.length} 条`}
          actions={<Tag color="blue">观察期：仅记录，未执行</Tag>}
        />
        {observation && (
          <p className="shared-record-id">
            当前关联事件：{observation}{' '}
            <Button type="link" onClick={() => update('observation_id', '')}>
              清除关联筛选
            </Button>
          </p>
        )}
        {invalidRange ? (
          <Alert type="warning" title="请填写有效时间，且结束时间晚于开始时间" />
        ) : query.isError ? (
          <AppErrorAlert title="策略打击记录读取失败" />
        ) : query.isLoading ? (
          <AppLoadingState rows={3} />
        ) : !items.length ? (
          <div className="shared-record-empty">
            <AppEmptyState
              description={
                result === 'matched' ? '当前筛选下暂无策略命中记录' : '当前筛选下暂无记录'
              }
            />
          </div>
        ) : (
            <AppTable
              rowKey="decision_id"
              columns={columns}
              dataSource={items}
              scroll={{ x: 1090 }}
            />
        )}
        <SharedTraceDrawer
          open={Boolean(inspectDecision)}
          onClose={() => setInspectDecisionId(null)}
          decision={inspectDecision}
          hasPrev={inspectIndex > 0}
          hasNext={inspectIndex >= 0 && inspectIndex < items.length - 1}
          onPrev={() => {
            if (inspectIndex > 0) setInspectDecisionId(items[inspectIndex - 1].decision_id)
          }}
          onNext={() => {
            if (inspectIndex >= 0 && inspectIndex < items.length - 1) {
              setInspectDecisionId(items[inspectIndex + 1].decision_id)
            }
          }}
        />
        <RecordCursorPagination
          page={page}
          pageSize={pageSize}
          count={items.length}
          nextCursor={query.data?.next_cursor ?? ''}
          fetching={query.isFetching}
          visitedPages={currentPaging.cursors.length}
          onFirst={firstPage}
          onPageChange={(targetPage) =>
            setPaging({ ...currentPaging, page: Math.max(1, targetPage) })
          }
          onNext={nextPage}
          onPrevious={previousPage}
          onPageSizeChange={changePageSize}
        />
      </section>
    </>
  )
}
