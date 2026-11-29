import { Notice as Alert } from '../shared/ui/Notice'
import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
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

import type { SharedPolicyDecision } from '../shared/api/types'
export type { SharedPolicyDecision }

const reasons: Record<string, string> = {
  authenticated_router_access: '认证出口的设备承担路由器角色',
  whitelist_suppressed: '命中有效白名单',
  feature_value_limit: '特征数量达到采集上限',
  kernel_drops: '内核采集丢包',
  parse_truncated: '报文解析截断',
  output_truncated: '采集输出裁剪',
  gateway_ownership_unavailable: '网关 MAC 没有覆盖完整事件窗口的有效地址租约',
  gateway_ownership_conflicting: '同一 IP 对应多个网关，地址归属存在冲突',
  legacy_association_without_coverage: '接入关联摘要缺少有效的逐段采集覆盖证明',
  association_same_time_conflict: '相同观测时间的接入快照内容冲突',
  association_payload_invalid: '接入关联报文结构不完整',
  confirmed_shared_observation: '共享证据已确认，事件窗口内账号归责可靠',
  shared_identity_mapping_unavailable: '观察窗口没有唯一且全程有效的身份范围映射',
  shared_identity_unknown_or_conflicting: '事件窗口内账号缺失或存在冲突',
  shared_identity_changed_within_window: '事件窗口内 IP 已更换使用账号',
  shared_session_generation_missing: '认证会话缺少可核对的代次标识',
  shared_session_generation_changed_within_window: '观察窗口内认证会话发生换代',
  shared_observation_conflict: '采集覆盖或证据存在冲突',
  router_forwarding_not_verified: '接入关系可见，但缺少路由 / NAT 转发证据，不记共享命中',
  confirmed_shared_observation_required: '当前证据未达到确认共享标准',
  incomplete_shared_observation_window: '观察窗口覆盖不完整',
  stale_or_invalid_shared_window: '共享证据已过期或时间窗口无效',
  shared_evidence_expired: '证据已过期，保留历史记录，不代表恢复正常',
  identity_source_unregistered: '身份源未注册',
  identity_source_interrupted: '身份源中断',
  identity_window_uncovered: '事件窗口前缺少完整身份快照，等待快照之后的新观察窗口',
  identity_snapshot_index_pending: '身份快照索引尚未就绪，等待新快照',
  identity_processing_pending: '身份变化仍在处理，稍后复核',
  legacy_summary_without_timing: '旧摘要缺少逐特征时间，只作为线索',
  shared_anchor_not_verified: '强证据复核未通过',
}

export function sharedReason(value: string) {
  if (value.startsWith('capture_interval_incomplete:'))
    return `采集时间段覆盖不足：${value.split(':')[1]}`
  if (value.startsWith('capture_unlocated_loss:'))
    return `采集丢包或裁剪影响本窗口：${value.split(':')[1]}`
  if (value.startsWith('capture_source_unregistered:'))
    return `采集来源未注册：${value.split(':')[1]}`
  return reasons[value] || value
}

const formatTime = formatDateTime
const sharedPolicyNames: Record<string, string> = {
  'builtin:shared-access-observe': '共享上网检测策略',
  'builtin:shared-access': '共享上网防代理策略',
}

export function sharedPolicyLabel(policyId?: string, _revision?: number) {
  if (!policyId) return '共享上网防代理策略'
  return (
    sharedPolicyNames[policyId] ??
    (policyId.startsWith('builtin:shared-access') ? '共享上网防代理策略' : policyId)
  )
}

function sharedSummaryTitle(item: SharedPolicyDecision) {
  if (item.result === 'whitelist_suppressed') return '白名单豁免'
  if (item.evidence?.authenticated_router) return '确认接入路由器共享'
  const devices = item.evidence?.device_lower_bound ?? 0
  if (devices > 1) return `${devices} 台设备共用同一出口`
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
    return { label: '白名单豁免', color: 'default', note: '已自动跳过打击' }
  }
  if (item.result === 'matched') {
    if (item.evidence_review_status === 'insufficient_evidence') {
      return { label: '旧规则记录', color: 'orange', note: '原证据不足，未执行' }
    }
    if (
      item.evidence_review_status === 'unverified' ||
      item.evidence_review_status === 'pending_review'
    ) {
      return { label: '历史待核验', color: 'orange', note: '仅保留记录' }
    }
    return {
      label: formatActionTypeLabel(item.planned_action),
      color: 'gold',
      note: '仅记录，未执行',
    }
  }
  if (item.result === 'insufficient') {
    return { label: '未触发打击', color: 'default', note: '未达策略条件' }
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

  const update = (key: string, value: string) => {
    setPaging({ scope: '', page: 1, cursors: [''], snapshot: '' })
    setParams((current) => {
      const next = new URLSearchParams(current)
      if (value) next.set(key, value)
      else next.delete(key)
      return next
    })
  }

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
    queryFn: () =>
      request<{
        items: SharedPolicyDecision[]
        next_cursor: string
        snapshot?: string
      }>(`/policy-decisions?${queryParams}`),
    enabled: !invalidRange,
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
      title: '账号 / IP',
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
      width: 195,
      render: (_, item) => (
        <div className="shared-record-behavior">
          <strong>{sharedSummaryTitle(item)}</strong>
          {item.evidence?.authenticated_router && <Tag color="red">确认路由</Tag>}
        </div>
      ),
    },
    {
      title: '共享持续时长',
      key: 'duration',
      width: 130,
      render: (_, item) => {
        const dur = formatDurationText(item.evidence?.from, item.evidence?.to || item.evaluated_at)
        return dur ? <span className="shared-duration-strong">持续 {dur}</span> : null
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
      title: '打击动作与状态',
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
        searchValue={account}
        onSearchChange={(value) => update('decision_account', value)}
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
                value={ip}
                onChange={(e) => update('decision_ip', e.target.value)}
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
            scroll={{ x: 960 }}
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
          onFirst={firstPage}
          onNext={nextPage}
          onPrevious={previousPage}
          onPageSizeChange={changePageSize}
        />
      </section>
    </>
  )
}
