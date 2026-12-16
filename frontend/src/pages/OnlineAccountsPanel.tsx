import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  DownOutlined,
  ReloadOutlined,
  RightOutlined,
  SearchOutlined,
} from '@ant-design/icons'
import { Alert, Button, Input, Pagination, Segmented, Select, Table, Tag, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { Link, useSearchParams } from 'react-router-dom'

import { AssetTypeCell, isMeaningfulAssetValue } from '../entities/device/AssetRecognitionCells'
import { deviceTypeLabel } from '../entities/device/DeviceInventoryCells'
import { useOnlineAccounts } from '../shared/api/queries'
import { isRouterConfirmationBasis } from '../shared/sharedAccessBasis'
import type {
  OnlineAccountDevice,
  OnlineAccountItem,
  OnlineAccountQuery,
} from '../shared/api/types'
import {
  AppErrorAlert,
  AppLoadingState,
  AppTable,
  ConfidenceBadge,
  formatDateTime,
} from '../shared/ui'

type RiskScope = NonNullable<OnlineAccountQuery['risk_scope']>

const RISK_SCOPE_VALID = new Set<RiskScope>([
  'all',
  'confirmed',
  'suspected',
  'multi_device',
  'normal',
  'exempt',
])

const VIEW_MODE_OPTIONS = [
  { label: '认证在线账号', value: 'accounts' },
  { label: '全部终端检索', value: 'inventory' },
]

function renderAccountRiskTag(item: OnlineAccountItem) {
  switch (item.risk_status) {
    case 'confirmed':
      return <Tag color="red">{item.risk_reason || '确认共享'}</Tag>
    case 'router':
      return <Tag color="orange">{item.risk_reason || '挂接路由器'}</Tag>
    case 'suspected':
      return <Tag color="gold">{item.risk_reason || '疑似共享'}</Tag>
    case 'exempt':
      return <Tag color="blue">{item.risk_reason || '白名单豁免'}</Tag>
    default:
      return <Tag color="green">正常</Tag>
  }
}

function renderDeviceRiskTags(device: OnlineAccountDevice) {
  const tags = []
  const confirmedRouterBasis =
    device.shared_outcome === 'confirmed' && isRouterConfirmationBasis(device.shared_basis)
  if (device.shared_outcome === 'confirmed') {
    tags.push(
      <Tag color="red" key="confirmed">
        {confirmedRouterBasis ? '确认路由器共享' : '确认共享'}
      </Tag>,
    )
  } else if (device.shared_outcome === 'router_pending') {
    tags.push(
      <Tag color="orange" key="router_pending">
        待复核路由
      </Tag>,
    )
  } else if (device.shared_outcome === 'candidate') {
    tags.push(
      <Tag color="gold" key="candidate">
        疑似共享
      </Tag>,
    )
  } else if (device.shared_outcome === 'exempt') {
    tags.push(
      <Tag color="blue" key="exempt">
        白名单豁免
      </Tag>,
    )
  }
  if (device.is_router || confirmedRouterBasis) {
    const label = [device.router_brand, device.router_model].filter(Boolean).join(' ')
    tags.push(
      <Tag color="volcano" key="router">
        {label ? `路由器 · ${label}` : '识别为路由器'}
      </Tag>,
    )
  }
  if (tags.length === 0) {
    return <Typography.Text type="secondary">正常</Typography.Text>
  }
  return <div className="online-account-device-tags">{tags}</div>
}

export function OnlineAccountsPanel() {
  const [params, setParams] = useSearchParams()
  const rawRiskScope = (params.get('risk_scope') || 'all') as RiskScope
  const riskScope: RiskScope = RISK_SCOPE_VALID.has(rawRiskScope) ? rawRiskScope : 'all'
  const queryText = params.get('q') || ''
  const deviceType = params.get('device_type') || undefined
  const brand = params.get('brand') || undefined
  const page = Math.max(1, Number(params.get('page') || '1') || 1)
  const pageSize = Math.min(50, Math.max(10, Number(params.get('limit') || '20') || 20))

  const [searchInput, setSearchInput] = useState(queryText)
  const [expandedKeys, setExpandedKeys] = useState<string[]>([])

  const updateParams = useCallback(
    (values: Record<string, string | undefined>, resetPage = true) => {
      setParams(
        (current) => {
          const next = new URLSearchParams(current)
          for (const [key, value] of Object.entries(values)) {
            if (value) next.set(key, value)
            else next.delete(key)
          }
          if (resetPage) next.set('page', '1')
          return next
        },
        { replace: true },
      )
    },
    [setParams],
  )

  useEffect(() => {
    setSearchInput(queryText)
  }, [queryText])

  useEffect(() => {
    const timer = globalThis.setTimeout(() => {
      const trimmed = searchInput.trim()
      if (trimmed !== queryText) {
        updateParams({ q: trimmed || undefined })
      }
    }, 300)
    return () => globalThis.clearTimeout(timer)
  }, [searchInput, queryText, updateParams])

  const queryParams: OnlineAccountQuery = useMemo(
    () => ({
      risk_scope: riskScope,
      q: queryText || undefined,
      device_type: deviceType,
      brand,
      page,
      limit: pageSize,
    }),
    [riskScope, queryText, deviceType, brand, page, pageSize],
  )

  const onlineQuery = useOnlineAccounts(queryParams, true)
  const data = onlineQuery.data
  const counts = data?.counts
  const items = data?.items ?? []
  const hasFilters = Boolean(queryText || deviceType || brand || riskScope !== 'all')

  const toggleExpand = useCallback((accountId: string) => {
    setExpandedKeys((prev) =>
      prev.includes(accountId) ? prev.filter((id) => id !== accountId) : [...prev, accountId],
    )
  }, [])

  const switchToInventory = useCallback(() => {
    setParams(
      (current) => {
        const next = new URLSearchParams()
        next.set('tab', 'terminal')
        next.set('terminal_view', 'inventory')
        const existingQ = current.get('q')
        if (existingQ) next.set('q', existingQ)
        return next
      },
      { replace: true },
    )
  }, [setParams])

  const clearAll = () => {
    setSearchInput('')
    updateParams({
      risk_scope: undefined,
      q: undefined,
      device_type: undefined,
      brand: undefined,
    })
  }

  const brandOptions = useMemo(
    () =>
      (data?.facets?.brands ?? []).map((b) => ({
        value: b.toLowerCase(),
        label: b,
      })),
    [data?.facets?.brands],
  )

  const deviceTypeOptions = useMemo(
    () =>
      (data?.facets?.device_types ?? []).map((t) => ({
        value: t,
        label: t === 'unknown' ? '待识别' : deviceTypeLabel(t),
      })),
    [data?.facets?.device_types],
  )

  const returnTo = '/devices?' + params.toString()

  const subColumns: ColumnsType<OnlineAccountDevice> = useMemo(
    () => [
      {
        title: '终端地址 / MAC',
        key: 'addr',
        width: 220,
        render: (_, dev) => (
          <div className="asset-id-cell">
            <div className="online-account-ip-row">
              <span className="mono">{dev.ipv4 || dev.ipv6 || dev.ips[0] || '—'}</span>
              {dev.ipv4 && dev.ipv6 && (
                <Tag color="default">双栈</Tag>
              )}
            </div>
            {dev.ipv4 && dev.ipv6 && (
              <span className="online-account-meta-line mono" title={dev.ipv6}>
                {dev.ipv6}
              </span>
            )}
            {dev.mac && <span className="online-account-meta-line mono">{dev.mac}</span>}
          </div>
        ),
      },
      {
        title: '设备类型',
        key: 'type',
        width: 115,
        render: (_, dev) =>
          dev.device_type && dev.device_type !== 'unknown' ? (
            <AssetTypeCell type={dev.device_type} />
          ) : (
            <Typography.Text type="secondary">待识别</Typography.Text>
          ),
      },
      {
        title: '品牌 / 型号 / 系统',
        key: 'profile',
        width: 200,
        render: (_, dev) => {
          const hw = [dev.brand, dev.model].filter((v) => isMeaningfulAssetValue(v)).join(' ')
          const meta = [dev.os_family, dev.device_name]
            .filter((v) => isMeaningfulAssetValue(v))
            .join(' · ')
          if (!hw && !meta) {
            return <Typography.Text type="secondary">暂未识别</Typography.Text>
          }
          return (
            <div className="online-account-id-cell">
              <span>{hw || meta}</span>
              {hw && meta && <span className="online-account-meta-line">{meta}</span>}
            </div>
          )
        },
      },
      {
        title: '识别度',
        key: 'confidence',
        width: 110,
        render: (_, dev) =>
          typeof dev.confidence_score === 'number' && dev.confidence_score > 0 ? (
            <ConfidenceBadge value={dev.confidence_score} compact />
          ) : (
            <Typography.Text type="secondary">—</Typography.Text>
          ),
      },
      {
        title: '接入位置',
        key: 'access',
        width: 150,
        render: (_, dev) => {
          const parts = [dev.vlan ? `VLAN ${dev.vlan}` : '', dev.nas_ip].filter(Boolean)
          return parts.length > 0 ? (
            <span className="mono">{parts.join(' · ')}</span>
          ) : (
            <Typography.Text type="secondary">—</Typography.Text>
          )
        },
      },
      {
        title: '共享 / 路由标记',
        key: 'risk',
        width: 165,
        render: (_, dev) => renderDeviceRiskTags(dev),
      },
      {
        title: '操作',
        key: 'action',
        width: 90,
        render: (_, dev) =>
          dev.endpoint_id ? (
            <Link
              to={`/devices/${encodeURIComponent(dev.endpoint_id)}?return_to=${encodeURIComponent(returnTo)}`}
            >
              终端档案
            </Link>
          ) : (
            <Typography.Text type="secondary">—</Typography.Text>
          ),
      },
    ],
    [returnTo],
  )

  const columns: ColumnsType<OnlineAccountItem> = useMemo(
    () => [
      {
        title: '认证账号',
        key: 'account',
        width: 190,
        render: (_, row) => (
          <div className="online-account-id-cell">
            <div className="online-account-id-primary">
              <Link
                className="online-account-id-link mono"
                to={`/accounts/${encodeURIComponent(row.account_id)}?return_to=${encodeURIComponent(returnTo)}`}
              >
                {row.account_id}
              </Link>
              {row.campus_id && <Tag>{row.campus_id}</Tag>}
            </div>
            {row.session_count > row.device_count && (
              <span className="online-account-meta-line">
                {row.session_count} 条双栈会话
              </span>
            )}
          </div>
        ),
      },
      {
        title: '在线终端与类型',
        key: 'devices',
        width: 240,
        render: (_, row) => (
          <div className="online-account-devices-cell">
            <span className="online-account-count-badge tabular-num">{row.device_count} 台</span>
            {(row.device_type_summary ?? []).slice(0, 3).map((tp) => (
              <span className="online-account-type-chip" key={tp.device_type}>
                {deviceTypeLabel(tp.device_type)}
                {tp.count > 1 ? ` ×${tp.count}` : ''}
              </span>
            ))}
            {(!row.device_type_summary || row.device_type_summary.length === 0) && (
              <span className="online-account-type-chip">待识别</span>
            )}
          </div>
        ),
      },
      {
        title: '在线 IP / 接入',
        key: 'network',
        width: 210,
        render: (_, row) => {
          const shownIPs = row.ips.slice(0, 2)
          const extraCount = row.ips.length - shownIPs.length
          const accessMeta = [
            row.vlans && row.vlans.length > 0 ? `VLAN ${row.vlans.slice(0, 2).join(',')}` : '',
            row.nas_ips && row.nas_ips.length > 0 ? row.nas_ips[0] : '',
          ]
            .filter(Boolean)
            .join(' · ')
          return (
            <div className="online-account-ip-cell">
              <div className="online-account-ip-row">
                {shownIPs.map((ip) => (
                  <span className="mono" key={ip}>
                    {ip}
                  </span>
                ))}
                {extraCount > 0 && <Tag>+{extraCount}</Tag>}
              </div>
              {accessMeta && <span className="online-account-meta-line mono">{accessMeta}</span>}
            </div>
          )
        },
      },
      {
        title: '共享监控状态',
        key: 'risk',
        width: 150,
        render: (_, row) => (
          <div className="online-account-id-cell">
            <div>{renderAccountRiskTag(row)}</div>
            {row.last_finding_at && (
              <span className="online-account-meta-line">
                {formatDateTime(row.last_finding_at)}
              </span>
            )}
          </div>
        ),
      },
      {
        title: '最近上线',
        key: 'started',
        width: 155,
        render: (_, row) => (
          <span className="tabular-num">{formatDateTime(row.latest_started_at) || '—'}</span>
        ),
      },
      {
        title: '操作',
        key: 'actions',
        width: 145,
        render: (_, row) => {
          const expanded = expandedKeys.includes(row.account_id)
          return (
            <div className="online-account-actions">
              <Button
                type="link"
                size="small"
                icon={expanded ? <DownOutlined /> : <RightOutlined />}
                onClick={() => toggleExpand(row.account_id)}
              >
                {expanded ? '收起' : `终端(${row.device_count})`}
              </Button>
              <Link
                to={`/accounts/${encodeURIComponent(row.account_id)}?return_to=${encodeURIComponent(returnTo)}`}
              >
                档案
              </Link>
            </div>
          )
        },
      },
    ],
    [expandedKeys, returnTo, toggleExpand],
  )

  const pills: Array<{
    key: RiskScope
    label: string
    count?: number
    tone?: 'danger' | 'warning'
  }> = [
    { key: 'all', label: '全部在线账号', count: counts?.total_accounts },
    { key: 'confirmed', label: '确认共享', count: counts?.confirmed, tone: 'danger' },
    { key: 'suspected', label: '疑似共享 / 路由', count: counts?.suspected, tone: 'warning' },
    { key: 'multi_device', label: '多端登录', count: counts?.multi_device },
    { key: 'normal', label: '正常单端', count: counts?.normal },
  ]
  if ((counts?.exempt ?? 0) > 0) {
    pills.push({ key: 'exempt', label: '白名单豁免', count: counts?.exempt })
  }

  return (
    <section className="device-inventory-page terminal-inventory-page">
      <section className="surface device-inventory-surface asset-clean-surface">
        {/* 1. 顶部防代理风险与在线分组快捷胶囊 */}
        <div className="asset-quick-pills" role="group" aria-label="按在线共享状态筛选">
          {pills.map((pill) => {
            const active = riskScope === pill.key
            const toneClass =
              pill.tone === 'danger'
                ? ' online-account-pill-danger'
                : pill.tone === 'warning'
                  ? ' online-account-pill-warning'
                  : ''
            return (
              <button
                key={pill.key}
                type="button"
                aria-pressed={active}
                className={`asset-quick-pill${toneClass}${active ? ' is-active' : ''}`}
                onClick={() => updateParams({ risk_scope: pill.key === 'all' ? undefined : pill.key })}
              >
                <span>{pill.label}</span>
                {typeof pill.count === 'number' && (
                  <strong className="tabular-num">{pill.count.toLocaleString('zh-CN')}</strong>
                )}
              </button>
            )
          })}
        </div>

        {/* 2. 单行搜索筛选与视图切换 */}
        <div className="asset-clean-toolbar">
          <Input
            allowClear
            className="asset-clean-search"
            aria-label="搜索在线账号或终端"
            placeholder="搜索账号、IP、MAC、品牌或 VLAN"
            prefix={<SearchOutlined aria-hidden="true" />}
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            onPressEnter={() => updateParams({ q: searchInput.trim() || undefined })}
          />

          <Select
            allowClear
            className="asset-clean-select"
            aria-label="按终端类型筛选"
            placeholder="全部终端类型"
            value={deviceType}
            options={deviceTypeOptions}
            onChange={(value) => updateParams({ device_type: value })}
          />

          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            className="asset-clean-select-brand"
            aria-label="按品牌筛选"
            placeholder="全部品牌"
            value={brand}
            options={brandOptions}
            onChange={(value) => updateParams({ brand: value })}
          />

          {hasFilters && (
            <Button type="link" size="small" onClick={clearAll}>
              重置筛选
            </Button>
          )}

          <div className="asset-clean-actions">
            <Segmented
              aria-label="终端视角切换"
              value="accounts"
              options={VIEW_MODE_OPTIONS}
              onChange={(val) => {
                if (val === 'inventory') {
                  switchToInventory()
                }
              }}
            />
            <Button
              icon={<ReloadOutlined aria-hidden="true" />}
              aria-label="刷新在线账号"
              loading={onlineQuery.isFetching}
              onClick={() => void Promise.resolve(onlineQuery.refresh()).catch(() => undefined)}
            >
              刷新
            </Button>
          </div>
        </div>

        {data && !data.identity_connected && (counts?.total_accounts ?? 0) === 0 && (
          <Alert
            className="online-account-empty-guide"
            type="info"
            showIcon
            title="暂未接入认证在线数据"
            description="接入深澜等认证同步源后将自动按在线账号展示；当前可切换「全部终端检索」查看旁路发现设备。"
            action={
              <Button size="small" onClick={switchToInventory}>
                切换全部终端检索
              </Button>
            }
          />
        )}

        {onlineQuery.isLoading ? (
          <AppLoadingState rows={8} />
        ) : onlineQuery.isError && !data ? (
          <AppErrorAlert
            title="认证在线账号读取失败"
            message={onlineQuery.error.message}
            action={
              <Button onClick={() => void Promise.resolve(onlineQuery.refresh()).catch(() => undefined)}>
                重试
              </Button>
            }
          />
        ) : (
          <>
            <AppTable
              className="terminal-inventory-table"
              rowKey="account_id"
              columns={columns}
              dataSource={items}
              tableLayout="fixed"
              scroll={{ x: 1020 }}
              expandable={{
                expandedRowKeys: expandedKeys,
                onExpandedRowsChange: (keys) => setExpandedKeys(keys.map(String)),
                showExpandColumn: false,
                expandedRowRender: (row) => (
                  <div className="online-account-subtable-wrap">
                    <Table<OnlineAccountDevice>
                      className="online-account-subtable"
                      rowKey="device_key"
                      size="small"
                      pagination={false}
                      columns={subColumns}
                      dataSource={row.devices}
                      scroll={{ x: 920 }}
                    />
                  </div>
                ),
              }}
              locale={{
                emptyText: hasFilters ? '没有符合筛选条件的认证在线账号' : '当前暂无认证在线账号',
              }}
            />

            <div className="asset-result-footer">
              <div className="asset-result-total">
                {counts && (
                  <Typography.Text type="secondary">
                    当前认证在线{' '}
                    <strong className="tabular-num">
                      {counts.total_accounts.toLocaleString('zh-CN')}
                    </strong>{' '}
                    个账号 ·{' '}
                    <strong className="tabular-num">
                      {counts.total_devices.toLocaleString('zh-CN')}
                    </strong>{' '}
                    台终端
                  </Typography.Text>
                )}
              </div>
              <div className="online-account-footer-pagination">
                <Pagination
                  size="small"
                  showSizeChanger
                  current={page}
                  pageSize={pageSize}
                  total={data?.page?.total ?? 0}
                  pageSizeOptions={[10, 20, 50]}
                  showTotal={(totalCount) => `共 ${totalCount.toLocaleString('zh-CN')} 个账号`}
                  onChange={(nextPage, nextLimit) =>
                    updateParams(
                      {
                        page: String(nextPage),
                        limit: String(nextLimit),
                      },
                      false,
                    )
                  }
                />
              </div>
            </div>
          </>
        )}
      </section>
    </section>
  )
}
