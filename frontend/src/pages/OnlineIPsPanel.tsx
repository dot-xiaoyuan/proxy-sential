import { useCallback, useEffect, useMemo, useState } from 'react'
import { ReloadOutlined, SearchOutlined } from '@ant-design/icons'
import { Alert, Button, Input, Pagination, Segmented, Select, Tag, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { Link, useSearchParams } from 'react-router-dom'

import { AssetTypeCell, isMeaningfulAssetValue } from '../entities/device/AssetRecognitionCells'
import { deviceTypeLabel } from '../entities/device/DeviceInventoryCells'
import { useOnlineIPs } from '../shared/api/queries'
import type { OnlineIPItem, OnlineIPQuery } from '../shared/api/types'
import {
  AppErrorAlert,
  AppLoadingState,
  AppTable,
  ConfidenceBadge,
  formatDateTime,
} from '../shared/ui'

type RiskScope = NonNullable<OnlineIPQuery['risk_scope']>
type IPFamilyFilter = NonNullable<OnlineIPQuery['ip_family']>

const RISK_SCOPE_VALID = new Set<RiskScope>(['all', 'confirmed', 'suspected', 'normal', 'exempt'])
const IP_FAMILY_VALID = new Set<IPFamilyFilter>(['all', 'ipv4', 'ipv6'])

const IP_FAMILY_OPTIONS = [
  { value: 'ipv4', label: 'IPv4' },
  { value: 'ipv6', label: 'IPv6' },
]

const VIEW_MODE_OPTIONS = [
  { label: '认证在线 IP', value: 'ips' },
  { label: '全部终端检索', value: 'inventory' },
]

function renderIPRiskTag(item: OnlineIPItem) {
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

export function OnlineIPsPanel() {
  const [params, setParams] = useSearchParams()
  const rawRiskScope = (params.get('risk_scope') || 'all') as RiskScope
  const riskScope: RiskScope = RISK_SCOPE_VALID.has(rawRiskScope) ? rawRiskScope : 'all'
  const rawFamily = (params.get('ip_family') || 'all') as IPFamilyFilter
  const ipFamily: IPFamilyFilter = IP_FAMILY_VALID.has(rawFamily) ? rawFamily : 'all'
  const queryText = params.get('q') || ''
  const deviceType = params.get('device_type') || undefined
  const brand = params.get('brand') || undefined
  const page = Math.max(1, Number(params.get('page') || '1') || 1)
  const pageSize = Math.min(50, Math.max(10, Number(params.get('limit') || '20') || 20))

  const [searchInput, setSearchInput] = useState(queryText)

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

  const queryParams: OnlineIPQuery = useMemo(
    () => ({
      risk_scope: riskScope,
      ip_family: ipFamily,
      q: queryText || undefined,
      device_type: deviceType,
      brand,
      page,
      limit: pageSize,
    }),
    [riskScope, ipFamily, queryText, deviceType, brand, page, pageSize],
  )

  const onlineQuery = useOnlineIPs(queryParams, true)
  const data = onlineQuery.data
  const counts = data?.counts
  const items = data?.items ?? []
  const hasFilters = Boolean(
    queryText || deviceType || brand || riskScope !== 'all' || ipFamily !== 'all',
  )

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
      ip_family: undefined,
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

  const columns: ColumnsType<OnlineIPItem> = useMemo(
    () => [
      {
        title: '认证 IP / MAC',
        key: 'ip',
        width: 230,
        render: (_, row) => (
          <div className="asset-id-cell">
            <div className="online-account-ip-row">
              <Link
                className="online-account-id-link mono"
                to={`/ips/${encodeURIComponent(row.ip)}?return_to=${encodeURIComponent(returnTo)}`}
              >
                {row.ip}
              </Link>
              <Typography.Text className="device-copy-control" copyable={{ text: row.ip }} />
              <Tag>{row.ip_family === 'ipv6' ? 'IPv6' : 'IPv4'}</Tag>
            </div>
            {row.mac && <span className="online-account-meta-line mono">{row.mac}</span>}
          </div>
        ),
      },
      {
        title: '认证账号 / 接入',
        key: 'account',
        width: 195,
        render: (_, row) => {
          const accessMeta = [row.vlan ? `VLAN ${row.vlan}` : '', row.nas_ip]
            .filter(Boolean)
            .join(' · ')
          return (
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
              {accessMeta && <span className="online-account-meta-line mono">{accessMeta}</span>}
            </div>
          )
        },
      },
      {
        title: '识别终端',
        key: 'device',
        width: 245,
        render: (_, row) => {
          const hw = [row.brand, row.model].filter((v) => isMeaningfulAssetValue(v)).join(' ')
          const meta = [row.os_family, row.device_name]
            .filter((v) => isMeaningfulAssetValue(v))
            .join(' · ')
          const hasType = Boolean(row.device_type && row.device_type !== 'unknown')
          return (
            <div className="online-account-id-cell">
              <div className="online-account-devices-cell">
                {hasType ? (
                  <AssetTypeCell type={row.device_type} />
                ) : (
                  <Typography.Text type="secondary">待识别</Typography.Text>
                )}
                {hw && <span>{hw}</span>}
              </div>
              {meta && <span className="online-account-meta-line">{meta}</span>}
            </div>
          )
        },
      },
      {
        title: '识别度',
        key: 'confidence',
        width: 105,
        render: (_, row) =>
          typeof row.confidence_score === 'number' && row.confidence_score > 0 ? (
            <ConfidenceBadge value={row.confidence_score} compact />
          ) : (
            <Typography.Text type="secondary">—</Typography.Text>
          ),
      },
      {
        title: '共享监控状态',
        key: 'risk',
        width: 170,
        render: (_, row) => {
          const routerInfo = row.is_router
            ? [row.router_brand, row.router_model]
                .filter((v) => isMeaningfulAssetValue(v))
                .join(' ')
            : ''
          return (
            <div className="online-account-id-cell">
              <div>{renderIPRiskTag(row)}</div>
              {routerInfo && <span className="online-account-meta-line">{routerInfo}</span>}
              {!routerInfo && row.last_finding_at && (
                <span className="online-account-meta-line">
                  {formatDateTime(row.last_finding_at)}
                </span>
              )}
            </div>
          )
        },
      },
      {
        title: '认证上线时间',
        key: 'started',
        width: 150,
        render: (_, row) => (
          <span className="tabular-num">{formatDateTime(row.started_at) || '—'}</span>
        ),
      },
      {
        title: '操作',
        key: 'actions',
        width: 140,
        render: (_, row) => (
          <div className="online-account-actions">
            {row.endpoint_id && (
              <Link
                to={`/devices/${encodeURIComponent(row.endpoint_id)}?return_to=${encodeURIComponent(returnTo)}`}
              >
                终端档案
              </Link>
            )}
            <Link
              to={`/ips/${encodeURIComponent(row.ip)}?return_to=${encodeURIComponent(returnTo)}`}
            >
              IP 详情
            </Link>
          </div>
        ),
      },
    ],
    [returnTo],
  )

  const pills: Array<{
    key: RiskScope
    label: string
    count?: number
    tone?: 'danger' | 'warning'
  }> = [
    { key: 'all', label: '全部在线 IP', count: counts?.total_ips },
    { key: 'confirmed', label: '确认共享', count: counts?.confirmed, tone: 'danger' },
    { key: 'suspected', label: '疑似共享 / 路由', count: counts?.suspected, tone: 'warning' },
    { key: 'normal', label: '正常', count: counts?.normal },
  ]
  if ((counts?.exempt ?? 0) > 0) {
    pills.push({ key: 'exempt', label: '白名单豁免', count: counts?.exempt })
  }

  return (
    <section className="device-inventory-page terminal-inventory-page">
      <section className="surface device-inventory-surface asset-clean-surface">
        {/* 1. 顶部共享监控状态快捷胶囊 */}
        <div className="asset-quick-pills" role="group" aria-label="按在线 IP 共享状态筛选">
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
                onClick={() =>
                  updateParams({ risk_scope: pill.key === 'all' ? undefined : pill.key })
                }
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
            aria-label="搜索认证在线 IP 或账号"
            placeholder="搜索 IP、账号、MAC、品牌或 VLAN"
            prefix={<SearchOutlined aria-hidden="true" />}
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            onPressEnter={() => updateParams({ q: searchInput.trim() || undefined })}
          />

          <Select
            allowClear
            className="asset-clean-select"
            aria-label="按协议族筛选"
            placeholder="全部协议族"
            value={ipFamily === 'all' ? undefined : ipFamily}
            options={IP_FAMILY_OPTIONS}
            onChange={(value) => updateParams({ ip_family: value })}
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
              value="ips"
              options={VIEW_MODE_OPTIONS}
              onChange={(val) => {
                if (val === 'inventory') {
                  switchToInventory()
                }
              }}
            />
            <Button
              icon={<ReloadOutlined aria-hidden="true" />}
              aria-label="刷新认证在线 IP"
              loading={onlineQuery.isFetching}
              onClick={() => void Promise.resolve(onlineQuery.refresh()).catch(() => undefined)}
            >
              刷新
            </Button>
          </div>
        </div>

        {data && !data.identity_connected && (counts?.total_ips ?? 0) === 0 && (
          <Alert
            className="online-account-empty-guide"
            type="info"
            showIcon
            title="暂未接入认证在线数据"
            description="接入深澜等认证同步源后将自动按认证在线 IP 展示；当前可切换「全部终端检索」查看旁路发现设备。"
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
            title="认证在线 IP 读取失败"
            message={onlineQuery.error.message}
            action={
              <Button
                onClick={() => void Promise.resolve(onlineQuery.refresh()).catch(() => undefined)}
              >
                重试
              </Button>
            }
          />
        ) : (
          <>
            <AppTable
              className="terminal-inventory-table"
              rowKey={(row) => `${row.ip}::${row.account_id}`}
              columns={columns}
              dataSource={items}
              tableLayout="fixed"
              scroll={{ x: 1180 }}
              locale={{
                emptyText: hasFilters ? '没有符合筛选条件的认证在线 IP' : '当前暂无认证在线 IP',
              }}
            />

            <div className="asset-result-footer">
              <div className="asset-result-total">
                {counts && (
                  <Typography.Text type="secondary">
                    当前认证在线{' '}
                    <strong className="tabular-num">
                      {counts.total_ips.toLocaleString('zh-CN')}
                    </strong>{' '}
                    个 IP（IPv4 {counts.ipv4_ips.toLocaleString('zh-CN')} · IPv6{' '}
                    {counts.ipv6_ips.toLocaleString('zh-CN')}）·{' '}
                    <strong className="tabular-num">
                      {counts.total_accounts.toLocaleString('zh-CN')}
                    </strong>{' '}
                    个账号 ·{' '}
                    <strong className="tabular-num">
                      {counts.total_devices.toLocaleString('zh-CN')}
                    </strong>{' '}
                    台设备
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
                  showTotal={(totalCount) => `共 ${totalCount.toLocaleString('zh-CN')} 个 IP`}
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
