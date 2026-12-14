import '../styles/pages/devices.css'
import { Notice as Alert } from '../shared/ui/Notice'
import { useEffect, useMemo, useState, useCallback, useRef } from 'react'
import { Button, Input, Segmented, Select, Tag, Tooltip, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { ReloadOutlined, SearchOutlined } from '@ant-design/icons'
import { Link, useSearchParams } from 'react-router-dom'

import { resolveDeviceBrand } from '../entities/device/brandMatcher'
import { deviceRecognitionConfidence } from '../entities/device/deviceConfidence'
import {
  AssetBrandCell,
  AssetConfidenceCell,
  AssetTypeCell,
  DeviceTypeQuickPills,
  RandomMacBadge,
} from '../entities/device/AssetRecognitionCells'
import { deviceDetailsURL } from '../entities/device/DeviceInventoryCells'
import { isIPAddress } from '../shared/ipAddress'
import { can } from '../shared/auth/permissions'
import { IpTrafficObservations } from '../widgets/IpTrafficObservations'
import {
  useDeviceInventoryMetadata,
  useDeviceRecognitionSummary,
  useDevices,
  useSession,
} from '../shared/api/queries'
import type { DeviceInventoryListItem, DeviceQuery } from '../shared/api/types'
import {
  AppErrorAlert,
  AppLoadingState,
  AppServerPagination,
  AppTable,
  formatDateTime,
  type ReportWindow,
  useCursorPagePosition,
  useServerPagination,
} from '../shared/ui'
import { observedTimeLabel } from '../shared/ui/observedTime'

const WINDOW_OPTIONS = [
  { label: '近 15 分钟', value: '15m' },
  { label: '近 1 小时', value: '1h' },
  { label: '近 24 小时', value: '24h' },
  { label: '近 7 天', value: '7d' },
  { label: '全部', value: 'all' },
]

const TOTAL_SCOPE_LABELS: Record<string, string> = {
  all: '累计台账 ',
  '10m': '近 10 分钟活跃 ',
  '15m': '近 15 分钟活跃 ',
  '1h': '近 1 小时活跃 ',
  '24h': '近 24 小时活跃 ',
  '7d': '近 7 天活跃 ',
}

const AUTH_ONLINE_OPTIONS = [{ value: 'online', label: '当前认证在线' }]

const CONFIDENCE_OPTIONS = [
  { value: 'high', label: '高可信 (≥85%)' },
  { value: 'medium', label: '较可信 (65%~84%)' },
  { value: 'low', label: '特征推测 (<65%)' },
  { value: 'unidentified', label: '空值' },
]

function onlineStatusClass(lastSeen?: string, view?: string): 'is-online' | 'is-recent' | 'is-offline' {
  if (!lastSeen) return 'is-offline'
  const ageMs = Date.now() - Date.parse(lastSeen)
  if (!Number.isFinite(ageMs)) return 'is-offline'
  if (ageMs <= 15 * 60 * 1000) return 'is-online'
  if (view === 'recent' || ageMs <= 24 * 3600 * 1000) return 'is-recent'
  return 'is-offline'
}

export function DevicesPage({ embedded = false }: { embedded?: boolean }) {
  const [params, setParams] = useSearchParams()
  const session = useSession()
  const canReadTraffic = can(session.data, 'events:read')
  const canReadIdentity = can(session.data, 'identity:read')
  const pagination = useServerPagination()

  const view = params.get('view') === 'history' ? 'history' : 'recent'
  const quickWindow = (
    ['10m', '15m', '1h', '24h', '7d', '30d'].includes(params.get('window') || '')
      ? params.get('window')
      : '15m'
  ) as ReportWindow
  const query = params.get('q') || ''
  const searchType = (params.get('search_type') || 'all') as NonNullable<DeviceQuery['search_type']>
  const [searchInput, setSearchInput] = useState(query)
  const deviceType = params.get('device_type') || ''
  const confidenceLevel = (params.get('confidence_level') || '') as
    | NonNullable<DeviceQuery['confidence_level']>
    | ''
  const authOnline = params.get('auth_online') === 'true'
  const brand = params.get('brand') || undefined
  const osFamily = params.get('os_family') || undefined
  const ecosystem = params.get('ecosystem') || undefined

  const change = useCallback(
    (values: Record<string, string | undefined>) =>
      setParams(
        (current) => {
          const next = new URLSearchParams(current)
          for (const [key, value] of Object.entries(values)) {
            if (value) next.set(key, value)
            else next.delete(key)
          }
          next.set('page', '1')
          next.delete('cursor')
          return next
        },
        { replace: true },
      ),
    [setParams],
  )

  useEffect(() => {
    setSearchInput(query)
  }, [query])

  useEffect(() => {
    if (searchType === 'account') return
    const timer = globalThis.setTimeout(() => {
      const trimmed = searchInput.trim()
      if (trimmed !== query) {
        if (trimmed && isIPAddress(trimmed)) {
          // 精确 IP 检索自动清除残留的类型/置信度筛选，避免“空值类型”等未识别设备被过滤
          change({
            q: trimmed,
            device_type: undefined,
            confidence_level: undefined,
          })
        } else {
          change({ q: trimmed || undefined })
        }
      }
    }, 350)
    return () => globalThis.clearTimeout(timer)
  }, [searchInput, query, searchType, change])

  useEffect(() => {
    if (!params.has('view') || (view === 'recent' && !params.has('window')))
      setParams(
        (current) => {
          const next = new URLSearchParams(current)
          if (!next.has('view')) next.set('view', 'recent')
          if (next.get('view') === 'recent' && !next.has('window')) next.set('window', '15m')
          return next
        },
        { replace: true },
      )
  }, [params, view, setParams])

  const windowControlValue =
    view === 'history'
      ? 'all'
      : ['10m', '15m', '1h', '24h', '7d'].includes(quickWindow)
        ? quickWindow
        : '15m'
  const summaryWindow = view === 'history' ? 'all' : windowControlValue
  const recognitionSummary = useDeviceRecognitionSummary(canReadIdentity, summaryWindow)

  const sensorId = params.get('sensor_id') || undefined
  const hasFilters = Boolean(
    query || deviceType || brand || confidenceLevel || authOnline || osFamily || ecosystem || sensorId,
  )

  const baseListQuery: DeviceQuery = useMemo(
    () => ({
      search_type: searchType,
      view,
      window: view === 'recent' ? quickWindow : undefined,
      q: query,
      device_type: deviceType || undefined,
      confidence_level: confidenceLevel || undefined,
      auth_online: authOnline || undefined,
      brand,
      os_family: osFamily,
      ecosystem,
      sensor_id: sensorId,
      limit: pagination.pageSize,
    }),
    [
      searchType,
      view,
      quickWindow,
      query,
      deviceType,
      confidenceLevel,
      authOnline,
      brand,
      osFamily,
      ecosystem,
      sensorId,
      pagination.pageSize,
    ],
  )

  const scopeKey = useMemo(
    () =>
      new URLSearchParams(
        Object.entries(baseListQuery)
          .filter(([, value]) => value !== undefined && value !== '')
          .map(([key, value]) => [key, String(value)]),
      ).toString(),
    [baseListQuery],
  )

  // 缓存同一筛选范围内已知的下一页游标，顺序翻页直接复用，跳过 /position 串行瀑布。
  const [cursorCache, setCursorCache] = useState<{
    scope: string
    byPage: Record<number, string>
  }>({ scope: '', byPage: {} })
  const knownCursor =
    pagination.page > 1 && cursorCache.scope === scopeKey
      ? cursorCache.byPage[pagination.page]
      : undefined

  const position = useCursorPagePosition({
    path: '/device-inventory/position',
    query: scopeKey,
    page: pagination.page,
    pageSize: pagination.pageSize,
    enabled: !knownCursor,
  })
  const effectiveCursor = pagination.page > 1 ? (knownCursor ?? position.cursor) : undefined
  const cursorReady = pagination.page === 1 || Boolean(knownCursor) || position.ready
  const listQuery: DeviceQuery = { ...baseListQuery, cursor: effectiveCursor }

  const devices = useDevices(listQuery, cursorReady)

  useEffect(() => {
    const nextCursor = devices.data?.page?.next_cursor
    if (!nextCursor || devices.isPlaceholderData || devices.isFetching) return
    setCursorCache((prev) => {
      const base = prev.scope === scopeKey ? prev.byPage : {}
      if (base[pagination.page + 1] === nextCursor) return prev
      return { scope: scopeKey, byPage: { ...base, [pagination.page + 1]: nextCursor } }
    })
  }, [
    devices.data?.page?.next_cursor,
    devices.isFetching,
    devices.isPlaceholderData,
    pagination.page,
    scopeKey,
  ])

  const summaryTotal =
    !hasFilters && typeof recognitionSummary.data?.total_endpoints === 'number'
      ? recognitionSummary.data.total_endpoints
      : undefined
  // 无筛选且识别汇总已返回总数时直接复用；其余场景将 metadata 排在主列表之后错峰执行，避免 3 重查抢占连接池。
  const metadataEnabled =
    !devices.isPending &&
    (!hasFilters && canReadIdentity
      ? !recognitionSummary.isPending && summaryTotal === undefined
      : true)
  const metadata = useDeviceInventoryMetadata(listQuery, metadataEnabled)
  const total = hasFilters ? metadata.data?.total : (summaryTotal ?? metadata.data?.total)
  const updatePagination = useCallback(
    (nextPage: number, nextSize: number) => {
      if (nextSize !== pagination.pageSize) {
        setCursorCache({ scope: '', byPage: {} })
      } else if (
        nextPage === pagination.page + 1 &&
        !devices.isPlaceholderData &&
        devices.data?.page?.next_cursor
      ) {
        const nextCursor = devices.data.page.next_cursor
        setCursorCache((prev) => {
          const base = prev.scope === scopeKey ? prev.byPage : {}
          return { scope: scopeKey, byPage: { ...base, [nextPage]: nextCursor } }
        })
      }
      pagination.update(nextPage, nextSize)
    },
    [
      devices.data?.page?.next_cursor,
      devices.isPlaceholderData,
      pagination,
      scopeKey,
    ],
  )

  const entered = useRef(
    performance.getEntriesByName('device-inventory-enter').at(-1)?.startTime ?? performance.now(),
  )
  const measured = useRef(false)
  useEffect(() => {
    if (!devices.data || measured.current) return
    const frame = requestAnimationFrame(() => {
      performance.clearMeasures('device-inventory-visible')
      performance.measure('device-inventory-visible', {
        start: entered.current,
        end: performance.now(),
      })
      performance.clearMarks('device-inventory-enter')
      measured.current = true
    })
    return () => cancelAnimationFrame(frame)
  }, [devices.data])

  const brandOptions = useMemo(() => {
    const countMap = new Map<string, number>()
    for (const item of recognitionSummary.data?.top_brands ?? []) {
      if (item.brand) countMap.set(item.brand.toLowerCase(), item.count)
    }
    const rawBrands = new Set<string>(metadata.data?.facets?.brands ?? [])
    for (const item of recognitionSummary.data?.top_brands ?? []) {
      if (item.brand) rawBrands.add(item.brand)
    }
    return [...rawBrands]
      .map((value) => {
        const cnt = countMap.get(value.toLowerCase())
        const base = brandFilterLabel(value)
        return {
          value,
          cnt: cnt ?? 0,
          label: cnt ? `${base} (${cnt})` : base,
        }
      })
      .sort((a, b) => b.cnt - a.cnt || a.label.localeCompare(b.label))
      .map(({ value, label }) => ({ value, label }))
  }, [metadata.data?.facets?.brands, recognitionSummary.data?.top_brands])

  const returnTo = '/devices?' + params.toString()
  const detailURL = (row: DeviceInventoryListItem) =>
    deviceDetailsURL(row) + '?return_to=' + encodeURIComponent(returnTo)
  const items = devices.data?.items ?? []
  const matchSearch = items.some((row) => row.ip_match)

  const clearAll = () => {
    setSearchInput('')
    change({
      q: undefined,
      device_type: undefined,
      brand: undefined,
      confidence_level: undefined,
      auth_online: undefined,
      os_family: undefined,
      ecosystem: undefined,
    })
  }

  const refreshAll = () => {
    setCursorCache({ scope: '', byPage: {} })
    void position.invalidate()
    void recognitionSummary.refetch()
    void Promise.resolve(devices.refresh()).catch(() => undefined)
    if (metadataEnabled) {
      void Promise.resolve(metadata.refresh()).catch(() => undefined)
    }
  }

  const searchPlaceholder =
    searchType === 'account'
      ? '输入完整上网账号'
      : '搜索 IP、MAC、品牌、型号、主机名或账号'

  const deviceColumns: ColumnsType<DeviceInventoryListItem> = [
    {
      title: '设备标识',
      key: 'identity',
      width: 220,
      render: (_, row) => {
        const ipv4 =
          row.current_ipv4 || (row.current_ip && !row.current_ip.includes(':') ? row.current_ip : '')
        const ipv6 =
          row.current_ipv6 || (row.current_ip && row.current_ip.includes(':') ? row.current_ip : '')
        const primaryAddr = ipv4 || row.current_ip || ''
        const showName = !devices.data?.device_names_disabled && row.device_name?.value
        const dotClass = onlineStatusClass(row.last_seen, view)
        return (
          <div className="asset-id-cell">
            <div className="asset-id-primary">
              <span
                className={`asset-online-dot ${dotClass}`}
                title={
                  dotClass === 'is-online'
                    ? '近 15 分钟活跃'
                    : dotClass === 'is-recent'
                      ? '近 24 小时活跃'
                      : '静默记录'
                }
              />
              <Link to={detailURL(row)} className="mono asset-id-ip-link">
                {primaryAddr || row.primary_mac}
              </Link>
              {primaryAddr && (
                <Typography.Text className="device-copy-control" copyable={{ text: primaryAddr }} />
              )}
            </div>
            {(row.primary_mac || showName) && (
              <div className="asset-id-meta">
                {row.primary_mac && <span className="mono">{row.primary_mac}</span>}
                <RandomMacBadge mac={row.primary_mac} />
                {showName && (
                  <span className="asset-id-hostname" title={row.device_name!.value}>
                    {row.device_name!.value}
                  </span>
                )}
              </div>
            )}
            {ipv6 && ipv4 && (
              <div className="asset-id-ipv6 mono" title={ipv6}>
                {ipv6}
              </div>
            )}
            {row.ip_match && (
              <span
                className="device-match-caption"
                title={`${row.ip_match.ip} · ${row.ip_match.matched_at}`}
              >
                {row.ip_match.is_recent_ip ? '最近 IP 命中' : '历史 IP 命中'}
              </span>
            )}
          </div>
        )
      },
    },
    {
      title: '设备类型',
      key: 'device_type',
      width: 110,
      render: (_, row) => (
        <AssetTypeCell type={row.device_type} confidence={row.device_type_confidence} />
      ),
    },
    {
      title: '设备品牌',
      key: 'brand',
      width: 175,
      render: (_, row) => (
        <AssetBrandCell
          brand={row.brand}
          vendor={row.vendor}
          model={row.model}
          osFamily={row.os_family}
          brandReference={row.brand_reference?.brand}
          conflict={Boolean(row.recognition_conflict || row.brand_inference?.status === 'conflict')}
        />
      ),
    },
    {
      title: '上网账号 / 接入',
      key: 'access',
      width: 155,
      render: (_, row) => (
        <div className="asset-account-cell">
          <OwnershipAccess device={row} />
          {row.current_access_conflict && <Tag color="orange">接入位置冲突</Tag>}
          {row.current_access_id && (
            <span className="asset-access-loc" title={row.current_access_id}>
              {accessLocationLabel(row.current_access_id)}
            </span>
          )}
        </div>
      ),
    },
    {
      title: (
        <Tooltip title="终端类型与品牌指纹识别可信度，不同于共享上网行为评分">
          <span>设备识别度</span>
        </Tooltip>
      ),
      key: 'confidence',
      width: 135,
      render: (_, row) => (
        <AssetConfidenceCell
          confidence={deviceRecognitionConfidence(row)}
          deviceType={row.device_type}
          brand={row.brand}
        />
      ),
    },
    {
      title: '最近活跃',
      key: 'observed',
      width: 96,
      render: (_, row) => <ObservedTime value={row.last_seen} />,
    },
    {
      title: '操作',
      key: 'action',
      width: 84,
      fixed: 'right',
      align: 'right',
      render: (_, row) => <Link to={detailURL(row)}>查看档案</Link>,
    },
  ]

  return (
    <section
      className={
        embedded
          ? 'device-inventory-page terminal-inventory-page'
          : 'page device-inventory-page terminal-inventory-page'
      }
    >
      <section className="surface device-inventory-surface asset-clean-surface">
        {/* 1. 204 对齐：顶部设备类型快捷胶囊 */}
        <DeviceTypeQuickPills
          value={deviceType}
          summary={recognitionSummary.data}
          total={recognitionSummary.data?.total_endpoints}
          onChange={(nextType) => change({ device_type: nextType || undefined })}
        />

        {/* 2. 204 对齐：单行极简搜索与直出筛选栏 */}
        <div className="asset-clean-toolbar">
          <Input
            allowClear
            className="asset-clean-search"
            aria-label="搜索终端"
            placeholder={searchPlaceholder}
            prefix={<SearchOutlined aria-hidden="true" />}
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            onPressEnter={() => change({ q: searchInput.trim() || undefined })}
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
            onChange={(value) => change({ brand: value })}
          />

          <Select
            allowClear
            className="asset-clean-select"
            aria-label="按设备识别度筛选"
            placeholder="全部识别度"
            value={confidenceLevel || undefined}
            options={CONFIDENCE_OPTIONS}
            onChange={(value) => change({ confidence_level: value })}
          />

          <Select
            allowClear
            className="asset-clean-select"
            aria-label="按认证状态筛选"
            placeholder="认证状态"
            value={authOnline ? 'online' : undefined}
            options={AUTH_ONLINE_OPTIONS}
            onChange={(value) => {
              if (value === 'online') {
                change({ auth_online: 'true', view: 'history', window: undefined })
              } else {
                change({ auth_online: undefined })
              }
            }}
          />

          {hasFilters && (
            <Button type="link" size="small" onClick={clearAll}>
              重置筛选
            </Button>
          )}

          <div className="asset-clean-actions">
            {embedded && (
              <Segmented
                aria-label="终端视角切换"
                value="inventory"
                options={[
                  { label: '认证在线账号', value: 'accounts' },
                  { label: '全部终端检索', value: 'inventory' },
                ]}
                onChange={(val) => {
                  if (val === 'accounts') {
                    setParams(
                      (current) => {
                        const next = new URLSearchParams()
                        next.set('tab', 'terminal')
                        const existingQ = current.get('q')
                        if (existingQ) next.set('q', existingQ)
                        return next
                      },
                      { replace: true },
                    )
                  }
                }}
              />
            )}
            <Segmented
              aria-label="时间范围"
              value={windowControlValue}
              options={WINDOW_OPTIONS}
              onChange={(val) => {
                const key = String(val)
                if (key === 'all') {
                  change({ view: 'history', window: undefined })
                } else {
                  change({ view: 'recent', window: key })
                }
              }}
            />
            <Button
              icon={<ReloadOutlined aria-hidden="true" />}
              aria-label="刷新数据"
              loading={devices.isFetching}
              onClick={refreshAll}
            >
              刷新
            </Button>
          </div>
        </div>

        {devices.isError && devices.data && (
          <AppErrorAlert title="刷新失败，保留上次列表" message={devices.error.message} />
        )}
        {devices.data?.read_model_state && !devices.data.read_model_state.complete && (
          <Alert
            type="info"
            showIcon
            title="历史数据正在同步"
            description="当前展示已生成的终端列表，历史记录同步完成后统计将自动更新。"
          />
        )}
        {devices.data?.read_model_state?.error && (
          <Alert
            type="warning"
            showIcon
            title="终端列表同步异常"
            description="暂显示上次正常数据，最新变化稍后自动恢复。"
          />
        )}
        {matchSearch && (
          <Typography.Paragraph className="device-list-note" type="secondary">
            精确 IP 匹配 · {view === 'recent' ? '当前所选时段' : '历史记录'}
          </Typography.Paragraph>
        )}
        {isIPAddress(query) &&
          pagination.page === 1 &&
          !devices.isFetching &&
          !devices.isError &&
          items.length === 0 && (
            <Alert
              type="info"
              showIcon
              title="当前检索条件下没有终端身份结果"
              description={
                canReadTraffic
                  ? '下方按 IP 展示流量观测；握手 MAC 是终端候选线索，需结合身份与接入证据核实归属。'
                  : '当前身份与地址索引中没有该 IP 的关联记录。'
              }
            />
          )}

        {/* 3. 核心数据表格 */}
        {devices.isLoading ? (
          <AppLoadingState rows={8} />
        ) : devices.isError && !devices.data ? (
          <AppErrorAlert title="终端列表读取失败" message={devices.error.message} />
        ) : (
          <>
            <AppTable
              className="terminal-inventory-table"
              rowKey="endpoint_id"
              columns={deviceColumns}
              dataSource={items}
              tableLayout="fixed"
              scroll={{ x: 960 }}
              locale={{
                emptyText: hasFilters ? '没有符合筛选条件的终端设备' : '没有匹配的终端',
              }}
            />
            {position.isError && (
              <AppErrorAlert
                title="页码定位失败"
                message={`${position.error.message}（请求第 ${pagination.page} 页）`}
                action={<Button onClick={() => void position.refetch()}>重试定位</Button>}
              />
            )}
            <div className="asset-result-footer">
              <div className="asset-result-total">
                {total !== undefined ? (
                  <Typography.Text type="secondary">
                    {authOnline
                      ? view === 'recent'
                        ? `当前认证在线 · ${TOTAL_SCOPE_LABELS[windowControlValue] ?? ''}`
                        : '当前认证在线 '
                      : (TOTAL_SCOPE_LABELS[windowControlValue] ?? '累计台账 ')}
                    <strong className="tabular-num">{total.toLocaleString('zh-CN')}</strong> 台终端
                  </Typography.Text>
                ) : metadata.isError ? (
                  <Typography.Text type="secondary">
                    数量读取失败{' '}
                    <Button
                      type="link"
                      size="small"
                      onClick={() => void Promise.resolve(metadata.refresh()).catch(() => undefined)}
                    >
                      重试统计
                    </Button>
                  </Typography.Text>
                ) : null}
              </div>
              <AppServerPagination
                disabled={devices.isFetching || devices.isPlaceholderData || position.isLocating}
                page={pagination.page}
                pageSize={pagination.pageSize}
                total={total}
                hasMore={Boolean(devices.data?.page?.next_cursor)}
                totalText={
                  total === undefined
                    ? metadata.isError
                      ? '数量读取失败'
                      : '正在读取总数'
                    : `共 ${total} 条`
                }
                onChange={updatePagination}
              />
            </div>
          </>
        )}
      </section>

      {isIPAddress(query) &&
        pagination.page === 1 &&
        !devices.isFetching &&
        !devices.isError &&
        items.length === 0 &&
        canReadTraffic && <IpTrafficObservations key={query.trim()} ip={query.trim()} />}
    </section>
  )
}

function OwnershipAccess({ device }: { device: DeviceInventoryListItem }) {
  if (!device.current_account_conflict && !device.current_account) return null
  return (
    <div className="device-context-cell">
      {device.current_account_conflict && (
        <div>
          <Tag color="orange">关联账号冲突</Tag>
          <Typography.Text className="brand-evidence-wrap">
            {(device.current_account_candidates ?? []).join(' / ')}
          </Typography.Text>
        </div>
      )}
      {device.current_account && (
        <span className="asset-account-name mono">{device.current_account}</span>
      )}
    </div>
  )
}

function accessLocationLabel(value: string) {
  const fields = Object.fromEntries(
    [...value.matchAll(/(?:^|;)(slot|subslot|port|vlanid)=([^;]+)/g)].map(([, key, item]) => [
      key,
      item,
    ]),
  )
  if (fields.slot && fields.subslot && fields.port && fields.vlanid)
    return `端口 ${fields.slot}/${fields.subslot}/${fields.port} · VLAN ${fields.vlanid}`
  return value
}

function ObservedTime({ value }: { value?: string }) {
  return (
    <Typography.Text
      className="device-observed-time"
      title={value ? formatDateTime(value) : undefined}
    >
      {observedTimeLabel(value)}
    </Typography.Text>
  )
}

function brandFilterLabel(value: string) {
  if (value === 'unknown') return '空值'
  const brand = resolveDeviceBrand({ brand: value })
  return brand.name === value ? value : `${brand.name}（${value}）`
}
