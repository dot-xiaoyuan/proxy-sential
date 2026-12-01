import '../styles/pages/devices.css'
import { Notice as Alert } from '../shared/ui/Notice'
import { useEffect, useState, useCallback, useRef } from 'react'
import { Button, Input, Segmented, Select, Tag, Tooltip, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { InfoCircleOutlined, ReloadOutlined, SearchOutlined } from '@ant-design/icons'
import { Link, useSearchParams } from 'react-router-dom'

import { resolveDeviceBrand } from '../entities/device/brandMatcher'
import {
  AssetBrandCell,
  AssetConfidenceCell,
  AssetTypeCell,
  DeviceTypeQuickPills,
  RandomMacBadge,
  isMeaningfulAssetValue,
} from '../entities/device/AssetRecognitionCells'
import {
  DeviceLedgerOS,
  DeviceLedgerRecognition,
  deviceDetailsURL,
} from '../entities/device/DeviceInventoryCells'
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
  AppDetailDrawer,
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
  { label: '近 10 分钟', value: '10m' },
  { label: '近 24 小时', value: '24h' },
  { label: '近 7 天', value: '7d' },
  { label: '全部', value: 'all' },
]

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

function rowConfidenceValue(row: DeviceInventoryListItem): number | undefined {
  if (isMeaningfulAssetValue(row.device_type) && typeof row.device_type_confidence === 'number') {
    return row.device_type_confidence
  }
  if (isMeaningfulAssetValue(row.brand) && typeof row.brand_confidence === 'number') {
    return row.brand_confidence
  }
  if (typeof row.brand_inference?.confidence === 'number') {
    return row.brand_inference.confidence
  }
  if (isMeaningfulAssetValue(row.os_family) && typeof row.os_family_confidence === 'number') {
    return row.os_family_confidence
  }
  return undefined
}

export function DevicesPage({ embedded = false }: { embedded?: boolean }) {
  const [params, setParams] = useSearchParams()
  const session = useSession()
  const canReadTraffic = can(session.data, 'events:read')
  const canReadIdentity = can(session.data, 'identity:read')
  const pagination = useServerPagination()

  const view = params.get('view') === 'history' ? 'history' : 'recent'
  const quickWindow = (
    ['10m', '1h', '24h', '7d', '30d'].includes(params.get('window') || '')
      ? params.get('window')
      : '24h'
  ) as ReportWindow
  const query = params.get('q') || ''
  const searchType = (params.get('search_type') || 'all') as NonNullable<DeviceQuery['search_type']>
  const [searchInput, setSearchInput] = useState(query)
  const deviceType = params.get('device_type') || ''
  const confidenceLevel = (params.get('confidence_level') || '') as
    | NonNullable<DeviceQuery['confidence_level']>
    | ''
  const brand = params.get('brand') || undefined
  const osFamily = params.get('os_family') || undefined
  const ecosystem = params.get('ecosystem') || undefined
  const [inspectEndpointId, setInspectEndpointId] = useState<string | null>(null)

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

  // 综合搜索支持防抖自动查；按精确账号搜索时保持回车或点击查询触发，避免未输完频繁查询。
  useEffect(() => {
    if (searchType === 'account') return
    const timer = globalThis.setTimeout(() => {
      const trimmed = searchInput.trim()
      if (trimmed !== query) change({ q: trimmed || undefined })
    }, 300)
    return () => globalThis.clearTimeout(timer)
  }, [searchInput, query, searchType, change])

  useEffect(() => {
    if (!params.has('view') || (view === 'recent' && !params.has('window')))
      setParams(
        (current) => {
          const next = new URLSearchParams(current)
          if (!next.has('view')) next.set('view', 'recent')
          if (next.get('view') === 'recent' && !next.has('window')) next.set('window', '24h')
          return next
        },
        { replace: true },
      )
  }, [params, view, setParams])

  const recognitionSummary = useDeviceRecognitionSummary(canReadIdentity)

  const listQuery: DeviceQuery = {
    search_type: searchType,
    view,
    window: view === 'recent' ? quickWindow : undefined,
    q: query,
    device_type: deviceType || undefined,
    confidence_level: confidenceLevel || undefined,
    brand,
    os_family: osFamily,
    ecosystem,
    sensor_id: params.get('sensor_id') || undefined,
    limit: pagination.pageSize,
  }

  const position = useCursorPagePosition({
    path: '/device-inventory/position',
    query: new URLSearchParams(
      Object.entries(listQuery)
        .filter(([, value]) => value !== undefined && value !== '')
        .map(([key, value]) => [key, String(value)]),
    ),
    page: pagination.page,
    pageSize: pagination.pageSize,
  })
  listQuery.cursor = position.cursor

  const devices = useDevices(listQuery, position.ready)
  const metadata = useDeviceInventoryMetadata(listQuery, true)
  const total = metadata.data?.total
  const updatePagination = pagination.update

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

  const returnTo = '/devices?' + params.toString()
  const detailURL = (row: DeviceInventoryListItem) =>
    deviceDetailsURL(row) + '?return_to=' + encodeURIComponent(returnTo)
  const items = position.ready ? (devices.data?.items ?? []) : []
  const inspectIndex = inspectEndpointId
    ? items.findIndex((row) => row.endpoint_id === inspectEndpointId)
    : -1
  const inspectDevice = inspectIndex >= 0 ? items[inspectIndex] : null
  const matchSearch = items.some((row) => row.ip_match)

  const hasFilters = Boolean(query || deviceType || brand || confidenceLevel || osFamily || ecosystem)

  const clearAll = () => {
    setSearchInput('')
    change({
      q: undefined,
      device_type: undefined,
      brand: undefined,
      confidence_level: undefined,
      os_family: undefined,
      ecosystem: undefined,
    })
  }

  const searchPlaceholder =
    searchType === 'account'
      ? '输入完整上网账号'
      : searchType === 'ip'
        ? '输入完整 IP 地址'
        : searchType === 'mac'
          ? '输入完整物理地址（MAC）'
          : searchType === 'name'
            ? '搜索终端名称'
            : '搜索 IP、MAC、品牌、型号或账号'

  const windowControlValue =
    view === 'history'
      ? 'all'
      : ['10m', '24h', '7d'].includes(quickWindow)
        ? quickWindow
        : '24h'

  const deviceColumns: ColumnsType<DeviceInventoryListItem> = [
    {
      title: '设备标识',
      key: 'identity',
      width: 215,
      render: (_, row) => {
        const ipv4 = row.current_ipv4 || (row.current_ip && !row.current_ip.includes(':') ? row.current_ip : '')
        const ipv6 = row.current_ipv6 || (row.current_ip && row.current_ip.includes(':') ? row.current_ip : '')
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
                    ? '实时在线（15 分钟内活跃）'
                    : dotClass === 'is-recent'
                      ? '近期活跃'
                      : '离线静默'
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
      width: 105,
      render: (_, row) => (
        <AssetTypeCell type={row.device_type} confidence={row.device_type_confidence} />
      ),
    },
    {
      title: '设备品牌',
      key: 'brand',
      width: 162,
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
      width: 146,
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
      title: '识别置信度',
      key: 'confidence',
      width: 135,
      render: (_, row) => (
        <AssetConfidenceCell
          confidence={rowConfidenceValue(row)}
          deviceType={row.device_type}
          brand={row.brand}
        />
      ),
    },
    {
      title: '最近活跃',
      key: 'observed',
      width: 102,
      render: (_, row) => <ObservedTime value={row.last_seen} />,
    },
    {
      title: '操作',
      key: 'action',
      width: 95,
      fixed: 'right',
      render: (_, row) => (
        <div className="terminal-inventory-actions">
          <Button type="link" size="small" onClick={() => setInspectEndpointId(row.endpoint_id)}>
            预览
          </Button>
          <Link to={detailURL(row)}>查看档案</Link>
        </div>
      ),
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
      {!embedded && (
        <header className="device-page-header">
          <Typography.Title level={3}>终端列表</Typography.Title>
          <div className="device-header-actions">
            <Link to="/devices?tab=network">路由器</Link>
          </div>
        </header>
      )}

      <section className="surface device-inventory-surface">
        <div className="device-inventory-toolbar">
          <div className="device-inventory-summary-bar">
            <div className="device-inventory-summary-main">
              {!embedded && (
                <h4 className="app-list-title">
                  {view === 'recent' ? '当前在线终端' : '历史终端列表'}
                </h4>
              )}
              {total !== undefined && (
                <Tooltip
                  title={
                    metadata.data?.as_of
                      ? `统计时间：${formatDateTime(metadata.data.as_of)}`
                      : undefined
                  }
                >
                  <strong className="device-inventory-total tabular-num">
                    {view === 'recent'
                      ? `当前在线 ${total.toLocaleString('zh-CN')} 台`
                      : `共 ${total.toLocaleString('zh-CN')} 台终端`}
                  </strong>
                </Tooltip>
              )}
              <div className="device-list-freshness">
                {devices.dataUpdatedAt > 0 && (
                  <Typography.Text type="secondary">
                    刷新时间{' '}
                    {new Date(devices.dataUpdatedAt).toLocaleTimeString('zh-CN', { hour12: false })}
                  </Typography.Text>
                )}
                {devices.data?.as_of && (
                  <Typography.Text type="secondary">
                    数据更新 {observedTimeLabel(devices.data.as_of)}
                  </Typography.Text>
                )}
                {devices.data?.read_model_updating && (
                  <Typography.Text className="device-read-model-state">数据更新中</Typography.Text>
                )}
                {metadata.isError && (
                  <Typography.Text className="device-read-model-state">
                    统计读取失败{' '}
                    <Button
                      type="link"
                      size="small"
                      onClick={() => void Promise.resolve(metadata.refresh()).catch(() => undefined)}
                    >
                      重试统计
                    </Button>
                  </Typography.Text>
                )}
              </div>
            </div>
            <div className="device-inventory-summary-actions">
              <Tooltip title="展示接入校园网的终端资产画像、识别置信度与认证账号归属，点击查看档案或右侧快速预览。">
                <InfoCircleOutlined className="device-info-icon" aria-label="列表说明" />
              </Tooltip>
              <Button
                icon={<ReloadOutlined aria-hidden="true" />}
                aria-label="刷新数据"
                loading={devices.isFetching}
                onClick={() => {
                  void devices.refetch()
                  void Promise.resolve(metadata.refresh()).catch(() => undefined)
                }}
              >
                刷新
              </Button>
            </div>
          </div>

          {/* 1. 顶部设备类型快捷胶囊（204 同款，一键筛选） */}
          <DeviceTypeQuickPills
            value={deviceType}
            summary={recognitionSummary.data}
            total={recognitionSummary.data?.total_endpoints}
            onChange={(nextType) => change({ device_type: nextType || undefined })}
          />

          {/* 2. 单行极简搜索与筛选工具栏（已清理废弃的校区/院系筛选项） */}
          <div className="asset-clean-toolbar">
            <div className="asset-clean-search-group">
              <Select
                aria-label="搜索类型"
                className="asset-clean-search-type"
                value={searchType}
                options={[
                  { value: 'all', label: '综合' },
                  { value: 'account', label: '账号' },
                  { value: 'ip', label: 'IP' },
                  { value: 'mac', label: 'MAC' },
                  { value: 'name', label: '名称' },
                ]}
                onChange={(value) => change({ search_type: value, q: searchInput.trim() || undefined })}
              />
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
              <Button onClick={() => change({ q: searchInput.trim() || undefined })}>查询</Button>
            </div>

            <Select
              allowClear
              showSearch
              optionFilterProp="label"
              className="asset-clean-select-brand"
              aria-label="按品牌筛选"
              placeholder="全部品牌"
              value={brand}
              options={(metadata.data?.facets?.brands ?? []).map((value) => ({
                value,
                label: brandFilterLabel(value),
              }))}
              onChange={(value) => change({ brand: value })}
            />

            <Select
              allowClear
              className="asset-clean-select"
              aria-label="按置信度筛选"
              placeholder="全部置信度"
              value={confidenceLevel || undefined}
              options={CONFIDENCE_OPTIONS}
              onChange={(value) => change({ confidence_level: value })}
            />

            {hasFilters && (
              <Button type="link" size="small" onClick={clearAll}>
                重置筛选
              </Button>
            )}

            <div className="asset-clean-actions">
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
            </div>
          </div>

          {searchType === 'account' && (
            <Typography.Text className="device-list-note" type="secondary">
              按上网账号精确检索，查看历史登录记录请进入终端档案。
            </Typography.Text>
          )}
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
            <AppServerPagination
              disabled={devices.isFetching || devices.isPlaceholderData || position.isLocating}
              page={pagination.page}
              pageSize={pagination.pageSize}
              total={total}
              totalText={
                total === undefined
                  ? metadata.isError
                    ? '数量读取失败'
                    : '正在读取总数'
                  : `共 ${total} 条`
              }
              onChange={updatePagination}
            />
          </>
        )}
      </section>

      <AppDetailDrawer
        open={Boolean(inspectDevice)}
        onClose={() => setInspectEndpointId(null)}
        title={
          inspectDevice
            ? inspectDevice.current_ip ||
              inspectDevice.current_ipv6 ||
              inspectDevice.primary_mac ||
              inspectDevice.endpoint_id
            : ''
        }
        subtitle={
          inspectDevice?.last_seen
            ? `最近观测：${formatDateTime(inspectDevice.last_seen)}`
            : undefined
        }
        detailHref={inspectDevice ? detailURL(inspectDevice) : undefined}
        hasPrev={inspectIndex > 0}
        hasNext={inspectIndex >= 0 && inspectIndex < items.length - 1}
        onPrev={() => {
          if (inspectIndex > 0) setInspectEndpointId(items[inspectIndex - 1].endpoint_id)
        }}
        onNext={() => {
          if (inspectIndex >= 0 && inspectIndex < items.length - 1) {
            setInspectEndpointId(items[inspectIndex + 1].endpoint_id)
          }
        }}
      >
        {inspectDevice && (
          <>
            <section className="app-detail-section">
              <h3 className="app-detail-section-title">终端基本信息</h3>
              <dl className="app-detail-kv-grid">
                <div className="app-detail-kv">
                  <dt>终端标识</dt>
                  <dd className="mono">{inspectDevice.endpoint_id}</dd>
                </div>
                {inspectDevice.primary_mac && (
                  <div className="app-detail-kv">
                    <dt>MAC 地址</dt>
                    <dd className="mono">{inspectDevice.primary_mac}</dd>
                  </div>
                )}
                {inspectDevice.current_ip && (
                  <div className="app-detail-kv">
                    <dt>当前 IP</dt>
                    <dd className="mono">{inspectDevice.current_ip}</dd>
                  </div>
                )}
                {inspectDevice.current_ipv6 && (
                  <div className="app-detail-kv">
                    <dt>当前 IPv6</dt>
                    <dd className="mono">{inspectDevice.current_ipv6}</dd>
                  </div>
                )}
                {inspectDevice.current_access_id && (
                  <div className="app-detail-kv">
                    <dt>接入位置</dt>
                    <dd>{accessLocationLabel(inspectDevice.current_access_id)}</dd>
                  </div>
                )}
              </dl>
            </section>
            <section className="app-detail-section">
              <h3 className="app-detail-section-title">设备分类与归属</h3>
              <div className="terminal-inventory-profile">
                <DeviceLedgerRecognition device={inspectDevice} showBrandLogo />
                <DeviceLedgerOS device={inspectDevice} />
              </div>
              <OwnershipAccess device={inspectDevice} />
            </section>
          </>
        )}
      </AppDetailDrawer>

      {isIPAddress(query) &&
        pagination.page === 1 &&
        !devices.isFetching &&
        !devices.isError &&
        items.length === 0 &&
        canReadTraffic && <IpTrafficObservations key={query.trim()} ip={query.trim()} />}

      <details className="surface filter-disclosure device-diagnostics">
        <summary>识别质量与接入诊断</summary>
        <div className="filter-disclosure-content recognition-summary-surface">
          {recognitionSummary.isLoading && <AppLoadingState rows={3} />}
          {recognitionSummary.isError && (
            <AppErrorAlert title="识别诊断读取失败" message={recognitionSummary.error.message} />
          )}
          {recognitionSummary.data && (
            <>
              <div className="recognition-coverage-strip">
                <RecognitionCoverage
                  label="厂商"
                  value={recognitionSummary.data.coverage.vendor}
                  total={recognitionSummary.data.total_endpoints}
                />
                <RecognitionCoverage
                  label="高置信度品牌"
                  value={recognitionSummary.data.coverage.brand}
                  total={recognitionSummary.data.total_endpoints}
                />
                <RecognitionCoverage
                  label="推测品牌"
                  value={recognitionSummary.data.coverage.brand_inferred}
                  total={recognitionSummary.data.total_endpoints}
                />
                <RecognitionCoverage
                  label="型号"
                  value={recognitionSummary.data.coverage.model}
                  total={recognitionSummary.data.total_endpoints}
                />
                <RecognitionCoverage
                  label="类型"
                  value={recognitionSummary.data.coverage.device_type}
                  total={recognitionSummary.data.total_endpoints}
                />
                <RecognitionCoverage
                  label="操作系统"
                  value={recognitionSummary.data.coverage.os_family}
                  total={recognitionSummary.data.total_endpoints}
                />
                <RecognitionCoverage
                  label="生态线索"
                  value={recognitionSummary.data.coverage.ecosystem}
                  total={recognitionSummary.data.total_endpoints}
                />
              </div>
              <div className="recognition-summary-meta">
                近 7 天 · 品牌线索冲突 {recognitionSummary.data.brand_inference_conflicts ?? 0} ·
                生态匹配 {recognitionSummary.data.ecosystem_matched} · 已归属{' '}
                {recognitionSummary.data.ecosystem_attributed} · 未归属{' '}
                {recognitionSummary.data.ecosystem_unattributed} · 规则{' '}
                {recognitionSummary.data.domain_rule_version || ''}
              </div>
              {recognitionSummary.data.event_count > 0 && (
                <>
                  <div className="device-attribution-summary">
                    <Typography.Text type="secondary">链路层归属（近 24 小时）</Typography.Text>
                    <Typography.Text strong>
                      {recognitionSummary.data.mac_attributed_event_count ?? 0} /{' '}
                      {recognitionSummary.data.event_count} 事件带 MAC ·{' '}
                      {Math.round((recognitionSummary.data.mac_attribution_rate ?? 0) * 100)}%
                    </Typography.Text>
                  </div>
                  {(recognitionSummary.data.observability?.length ?? 0) > 0 && (
                    <ul className="device-observability-list" aria-label="按来源可见性">
                      {[...(recognitionSummary.data.observability ?? [])]
                        .sort((left, right) => right.event_count - left.event_count)
                        .slice(0, 12)
                        .map((item) => (
                          <li key={item.source_event_type}>
                            <Typography.Text className="device-observability-source">
                              {item.source_event_type}
                            </Typography.Text>
                            <Typography.Text type="secondary">
                              {item.event_count} 事件
                            </Typography.Text>
                            <Typography.Text strong={item.mac_attributed_count > 0}>
                              {item.mac_attributed_count} 带 MAC
                            </Typography.Text>
                          </li>
                        ))}
                    </ul>
                  )}
                  {(recognitionSummary.data.mac_attributed_event_count ?? 0) === 0 && (
                    <Alert
                      showIcon
                      type="warning"
                      title="镜像事件尚未带链路层地址"
                      description="旁路镜像需要加载链路层采集才能给连接日志附加 MAC。"
                    />
                  )}
                </>
              )}
              {recognitionSummary.data.event_count > 0 &&
                recognitionSummary.data.event_attribution_rate < 0.2 && (
                  <Alert
                    showIcon
                    type="warning"
                    title={`最近 24 小时终端归属率 ${Math.round(recognitionSummary.data.event_attribution_rate * 100)}%，生态命中暂无法完整写入终端画像`}
                    description={<Link to="/ingest">检查身份接入与标准事件 endpoint_id</Link>}
                  />
                )}
            </>
          )}
        </div>
      </details>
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

function RecognitionCoverage({
  label,
  value,
  total,
}: {
  label: string
  value?: { known: number; rate: number }
  total: number
}) {
  return (
    <div className="recognition-coverage-item">
      <Typography.Text type="secondary">{label}</Typography.Text>
      <Typography.Text strong>
        {value?.known ?? 0}/{total} · {Math.round((value?.rate ?? 0) * 100)}%
      </Typography.Text>
    </div>
  )
}

function brandFilterLabel(value: string) {
  if (value === 'unknown') return '空值'
  const brand = resolveDeviceBrand({ brand: value })
  return brand.name === value ? value : `${brand.name}（${value}）`
}
