import { useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Empty, Modal, Segmented, Select, Space, Tag, Tooltip, Typography } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { Link, useSearchParams } from 'react-router-dom'
import { request } from '../shared/api/client'
import type { components } from '../shared/api/generated'
import { AppErrorAlert, AppListHeader, AppTable, AppTableBar } from '../shared/ui'
import { RecordCursorPagination } from '../shared/ui/RecordCursorPagination'
import { DeviceAddress } from '../entities/device/DeviceAddress'
import { AssetBrandCell } from '../entities/device/AssetRecognitionCells'
import { DiscoveryDeviceIcon } from '../entities/device/DiscoveryDeviceIcon'
import { observedTimeLabel, observedTimeTitle } from '../shared/ui/observedTime'
import { routerSourceLabels } from './routerLabels'
import { DiscoveryEvidenceSummary } from './DiscoveryEvidenceSummary'

type Device = components['schemas']['DiscoveryDevice']
type DevicePage = components['schemas']['DiscoveryDevicePage']
type ChassisCandidate = components['schemas']['DiscoveryChassisCandidate']

function rowKey(item: Device) {
  return JSON.stringify([
    item.id,
    item.sensor_id,
    item.site,
    item.domain,
    item.vlan,
    item.mac,
    item.observations.map((row) => row.id).sort(),
  ])
}

function currentAddresses(item: Device) {
  return item.current_addresses ?? (item.current && item.primary_ip ? [item.primary_ip] : [])
}

function discoveryLink(item: Device) {
  return `/devices?${new URLSearchParams({ tab: 'discovery', discovery_search: item.mac || item.primary_ip || item.name || '' })}`
}

function networkTypeLabel(item: Device) {
  switch (item.network_device_type || item.last_network_device_type) {
    case 'gateway':
      return '网关类型线索'
    case 'access_point':
      return '接入点类型线索'
    default:
      return '路由器类型线索'
  }
}

function networkTypeStatusLabel(item: Device) {
  const label = networkTypeLabel(item)
  if (item.network_type_status === 'pending_expiry') return `${label}（已到期，待投影处理）`
  if (item.network_type_status === 'expired') return `历史${label}`
  return label
}

export function RouterAssetsPanel() {
  const [params, setParams] = useSearchParams()
  const queryClient = useQueryClient()
  const view = params.get('routers_view') === 'ap' ? 'ap' : 'router'
  const type = view === 'ap' ? 'access_point' : 'router'
  const label = view === 'ap' ? '接入点' : '路由器／网关'
  const search = params.get('routers_search') || ''
  const state = params.get('routers_state') === 'expired' ? 'expired' : ''
  const window = params.get('routers_window') || '24h'
  const [draft, setDraft] = useState(search)
  const [pageSize, setPageSize] = useState(20)
  const [selected, setSelected] = useState<Device>()
  useEffect(() => setDraft(search), [search])
  const scope = new URLSearchParams({ mode: 'passive', type, window })
  if (search) scope.set('search', search)
  if (state) scope.set('state', state)
  const scopeKey = scope.toString()
  const filterKey = `${scopeKey}|${pageSize}`
  const [paging, setPaging] = useState({ key: filterKey, page: 1, cursors: [''] })
  useEffect(
    () =>
      setPaging((current) =>
        current.key === filterKey ? current : { key: filterKey, page: 1, cursors: [''] },
      ),
    [filterKey],
  )
  const currentPaging =
    paging.key === filterKey ? paging : { key: filterKey, page: 1, cursors: [''] }
  const page = currentPaging.page
  const query = new URLSearchParams(scope)
  query.set('limit', String(pageSize))
  const cursor = currentPaging.cursors[page - 1]
  if (cursor) query.set('cursor', cursor)
  const devices = useQuery({
    queryKey: ['router-assets', query.toString()],
    queryFn: ({ signal }) => request<DevicePage>(`/discovery/devices?${query}`, { signal }),
  })
  const chassisCandidates = useQuery({
    queryKey: ['router-chassis-candidates', window],
    queryFn: ({ signal }) =>
      request<{ items: ChassisCandidate[] }>(`/discovery/chassis-candidates?window=${window}`, {
        signal,
      }),
  })
  const candidateByNeighbor = new Map(
    (chassisCandidates.data?.items ?? []).map((candidate) => [
      (candidate.neighbor_mac ?? '').toLowerCase(),
      candidate,
    ]),
  )
  const change = (key: string, value: string) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        if (value) next.set(`routers_${key}`, value)
        else next.delete(`routers_${key}`)
        next.delete('routers_page')
        return next
      },
      { replace: true },
    )
  const reset = () => {
    setDraft('')
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        for (const key of ['search', 'state', 'window', 'page']) next.delete(`routers_${key}`)
        return next
      },
      { replace: true },
    )
  }
  const refresh = () => {
    const first = new URLSearchParams(query)
    first.delete('cursor')
    setPaging({ key: filterKey, page: 1, cursors: [''] })
    void queryClient.invalidateQueries({ queryKey: ['router-assets'], refetchType: 'none' })
    void queryClient.refetchQueries({ queryKey: ['router-assets', first.toString()], exact: true })
  }
  const items = devices.data?.items ?? []
  const freshness = devices.data?.freshness
  const processedAt = freshness?.processed_at
    ? observedTimeTitle(freshness.processed_at)
    : undefined
  const processingLag = freshness?.processing_lag_seconds ?? 0
  const freshnessMessage =
    freshness?.status === 'delayed'
      ? processingLag > 300
        ? `设备投影处理延迟约 ${Math.ceil(processingLag / 60)} 分钟${processedAt ? `，最近完成于 ${processedAt}` : ''}；不具备来源追平证明，当前列表可能不是最新结果。`
        : `设备投影${processedAt ? `最近完成于 ${processedAt}` : '完成时间已过期'}，可能存在处理延迟；不具备来源追平证明，当前列表可能不是最新结果。`
      : freshness?.status === 'initializing'
        ? '设备投影正在初始化，当前列表尚未覆盖全部来源。'
        : freshness?.status === 'failed'
          ? '设备投影处理失败，当前列表可能不是最新结果。'
          : freshness?.status === 'unknown' || freshness?.source_progress_status === 'unverified'
            ? `来源进度尚未核验，不具备来源追平证明${processedAt ? `；设备投影最近完成于 ${processedAt}` : ''}。`
            : ''
  const emptyDescription =
    freshness &&
    (freshness.status === 'delayed' ||
      freshness.status === 'initializing' ||
      freshness.source_progress_status === 'unverified')
      ? `当前范围内暂无匹配的${label}设备`
      : `当前暂无在线的${label}设备`
  const filtered = Boolean(search || state || window !== '24h')
  const columns = [
    {
      title: '设备',
      key: 'identity',
      width: 250,
      render: (_: unknown, item: Device) => {
        const candidate = candidateByNeighbor.get((item.mac ?? '').toLowerCase())
        return (
          <div className="router-device-cell">
            <DiscoveryDeviceIcon type={item.network_device_type === 'gateway' ? 'gateway' : type} />
            <DeviceAddress
              name={item.name}
              ip={currentAddresses(item)[0]}
              addresses={currentAddresses(item)}
              mac={item.mac}
              historicalIP={item.last_observed_ip}
            />
            {candidate && (
              <Tooltip title={(candidate.evidence ?? []).join('；')}>
                <Typography.Text type="secondary" className="router-chassis-candidate">
                  疑似同一设备：{candidate.partner_ip} · {Math.round(candidate.confidence * 100)}%
                </Typography.Text>
              </Tooltip>
            )}
          </div>
        )
      },
    },
    {
      title: '类型 / 厂商型号',
      key: 'type',
      width: 195,
      render: (_: unknown, item: Device) => (
        <div className="router-identity">
          <Tag>{networkTypeStatusLabel(item)}</Tag>
          <AssetBrandCell brand={item.manufacturer} model={item.model_name} />
        </div>
      ),
    },
    {
      title: '识别依据',
      key: 'evidence',
      width: 175,
      render: (_: unknown, item: Device) => (
        <div className="router-recognition-evidence">
          {(item.protocols ?? []).map((protocol) => (
            <Tag key={protocol} className="router-source">
              {routerSourceLabels[protocol] || protocol.toUpperCase()}
            </Tag>
          ))}
          {item.network_type_reason && (
            <span className="router-verdict-reason">{item.network_type_reason}</span>
          )}
        </div>
      ),
    },
    {
      title: '所在区域',
      key: 'scope',
      width: 110,
      render: (_: unknown, item: Device) => (
        <div className="router-identity">
          <span>{item.domain}</span>
          {item.vlan && <Typography.Text type="secondary">网段 {item.vlan}</Typography.Text>}
        </div>
      ),
    },
    {
      title: '最近活跃',
      key: 'network_type_last_seen',
      width: 105,
      render: (_: unknown, item: Device) => (
        <span title={observedTimeTitle(item.network_type_last_seen)}>
          {observedTimeLabel(item.network_type_last_seen)}
        </span>
      ),
    },
    {
      title: '操作',
      key: 'action',
      width: 85,
      render: (_: unknown, item: Device) => (
        <Button type="link" onClick={() => setSelected(item)}>
          查看详情
        </Button>
      ),
    },
  ]
  return (
    <section className="router-observations-panel">
      <div className="router-view-switch">
        <Segmented
          aria-label="网络设备类型"
          value={view}
          options={[
            { value: 'router', label: '路由器' },
            { value: 'ap', label: '无线接入点' },
          ]}
          onChange={(value) => change('view', String(value))}
        />
      </div>
      <AppTableBar
        searchPlaceholder="搜索设备名称、IP 或物理地址"
        searchValue={draft}
        onSearchChange={(value) => {
          setDraft(value)
          if (!value) change('search', '')
        }}
        onSearch={(value) => change('search', value.trim())}
        filters={
          <>
            <Select
              aria-label="在线状态"
              value={state}
              options={[
                { value: '', label: '当前在线' },
                { value: 'expired', label: '历史记录' },
              ]}
              onChange={(value) => change('state', value)}
            />
            <Select
              aria-label="统计时段"
              value={window}
              options={[
                { value: '24h', label: '近 24 小时' },
                { value: '168h', label: '近 7 天' },
                { value: '720h', label: '近 30 天' },
              ]}
              onChange={(value) => change('window', value)}
            />
            <Button onClick={() => change('search', draft.trim())}>查询</Button>
            {filtered && (
              <Button type="text" onClick={reset}>
                清空筛选
              </Button>
            )}
          </>
        }
      />
      {freshnessMessage && (
        <div className="router-freshness-note" role="status">
          {freshnessMessage}
        </div>
      )}
      {devices.data?.network_type_coverage === 'new_observations' && (
        <div className="router-freshness-note" role="status">
          类型线索读模型从新观测或到期处理逐步建立，旧事实尚未完成回填与核验；只有带有效设备类型的发现事实才会进入此列表，上方路由角色候选不会自动转为资产类型线索。
        </div>
      )}
      <section className="surface center-list-surface">
        <AppListHeader
          title={`${label}类型线索`}
          description="被动协议公告提供设备类型线索，整机类型需核验；违规与共享行为由独立角色评估判断。"
          actions={
            <Button
              aria-label="刷新设备"
              icon={<ReloadOutlined />}
              loading={devices.isFetching}
              onClick={refresh}
            >
              刷新
            </Button>
          }
        />
        {devices.isError ? (
          <AppErrorAlert
            title="读取网络设备失败"
            message={devices.error.message}
            action={<Button onClick={() => void devices.refetch()}>重新读取</Button>}
          />
        ) : (
          <>
            <AppTable
              className="passive-ledger-table"
              rowKey={rowKey}
              columns={columns}
              dataSource={items}
              loading={devices.isPending}
              tableLayout="fixed"
              scroll={{ x: 900 }}
              locale={{
                emptyText: (
                  <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={emptyDescription}>
                    {filtered && <Button onClick={reset}>清空筛选</Button>}
                  </Empty>
                ),
              }}
            />
            {(items.length > 0 || page > 1) && (
              <RecordCursorPagination
                page={page}
                pageSize={pageSize}
                count={items.length}
                nextCursor={devices.data?.next_cursor ?? ''}
                fetching={devices.isFetching}
                visitedPages={currentPaging.cursors.length}
                onFirst={() => setPaging({ ...currentPaging, page: 1 })}
                onPageChange={(targetPage) =>
                  setPaging({ ...currentPaging, page: Math.max(1, targetPage) })
                }
                onNext={() => {
                  const next = devices.data?.next_cursor
                  if (next)
                    setPaging({
                      key: filterKey,
                      page: page + 1,
                      cursors: [...currentPaging.cursors.slice(0, page), next],
                    })
                }}
                onPrevious={() => setPaging({ ...currentPaging, page: Math.max(1, page - 1) })}
                onPageSizeChange={(size) => {
                  setPageSize(size)
                  setPaging({ key: '', page: 1, cursors: [''] })
                }}
              />
            )}
          </>
        )}
      </section>
      <Modal
        title="设备资料"
        className="discovery-evidence-modal"
        open={Boolean(selected)}
        onCancel={() => setSelected(undefined)}
        footer={selected ? <Link to={discoveryLink(selected)}>在发现设备中查看</Link> : null}
      >
        {selected && (
          <>
            <DeviceAddress
              name={selected.name}
              ip={currentAddresses(selected)[0]}
              addresses={currentAddresses(selected)}
              mac={selected.mac}
              historicalIP={selected.last_observed_ip}
            />
            <dl className="discovery-detail-facts">
              {[
                ['设备类型线索', networkTypeStatusLabel(selected)],
                ['厂商', selected.manufacturer],
                ['型号', selected.model_name],
                ['网络域', selected.domain],
                ['VLAN', selected.vlan],
                ['线索首次观测', observedTimeTitle(selected.network_type_first_seen)],
                ['线索最近观测', observedTimeTitle(selected.network_type_last_seen)],
              ]
                .filter(([, value]) => Boolean(value))
                .map(([title, value]) => (
                  <div key={title}>
                    <dt>{title}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
            </dl>
            {selected.network_type_reason && (
              <Typography.Paragraph>{selected.network_type_reason}</Typography.Paragraph>
            )}
            <Space wrap>
              {(selected.protocols ?? []).map((protocol) => (
                <Tag key={protocol}>{routerSourceLabels[protocol] || protocol.toUpperCase()}</Tag>
              ))}
            </Space>
            <DiscoveryEvidenceSummary observations={selected.observations ?? []} />
            {(selected.sensor_id || (selected.network_type_evidence_ids?.length ?? 0) > 0) && (
              <details className="shared-trace-tech-details">
                <summary>技术明细（供开发/排障展开）</summary>
                <div className="shared-trace-tech-body">
                  {selected.sensor_id && <span>采集节点：{selected.sensor_id}</span>}
                  {(selected.network_type_evidence_ids?.length ?? 0) > 0 && (
                    <span>证据条目数：{selected.network_type_evidence_ids?.length} 条</span>
                  )}
                </div>
              </details>
            )}
          </>
        )}
      </Modal>
    </section>
  )
}
