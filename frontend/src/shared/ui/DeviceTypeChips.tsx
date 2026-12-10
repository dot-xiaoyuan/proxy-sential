import type { ReactNode } from 'react'
import { Popover, Space, Tag, Typography } from 'antd'
import {
  ApartmentOutlined,
  ClusterOutlined,
  DesktopOutlined,
  HddOutlined,
  LaptopOutlined,
  MobileOutlined,
  PrinterOutlined,
  TabletOutlined,
  VideoCameraOutlined,
  WifiOutlined,
} from '@ant-design/icons'
import { resolveDeviceBrand } from '../../entities/device/brandMatcher'
import {
  formatDeviceTypeLabel,
  normalizeDeviceTypeKey,
  summarizeDeviceTypes,
  type SummarizableDevice,
} from '../../entities/device/deviceTypeLabels'
import { formatDateTime } from './format'

export function renderDeviceTypeIcon(raw?: string): ReactNode {
  switch (normalizeDeviceTypeKey(raw)) {
    case 'phone':
      return <MobileOutlined />
    case 'laptop':
      return <LaptopOutlined />
    case 'pc':
      return <DesktopOutlined />
    case 'tablet':
      return <TabletOutlined />
    case 'router':
    case 'gateway':
      return <WifiOutlined />
    case 'ap':
      return <ApartmentOutlined />
    case 'printer':
      return <PrinterOutlined />
    case 'camera':
      return <VideoCameraOutlined />
    case 'server':
    case 'vm':
      return <HddOutlined />
    default:
      return <ClusterOutlined />
  }
}

export type DeviceChipItem = SummarizableDevice & {
  identity_id?: string
  first_seen?: string
  last_seen?: string
  observations?: number
}

export type FeatureSampleMap = Record<
  string,
  Record<string, { count: number; buckets: number[] }> | null | undefined
>

type DeviceTypeChipsProps = {
  devices?: DeviceChipItem[]
  counts?: Record<string, number>
  featureSamples?: FeatureSampleMap
  totalCount?: number
  hasRouterAuth?: boolean
  routerDetail?: string
  maxItems?: number
  mode?: 'summary' | 'detail'
}

type DisplayDeviceEntry = {
  key: string
  title: string
  deviceType?: string
  deviceTypeLabel?: string
  osFamily?: string
  observations?: number
  sourceLabel?: string
}

export function formatChipDeviceTitle(device: SummarizableDevice): string {
  const name = [device.brand, device.model].filter(Boolean).join(' ')
  if (name) return name
  const typeLabel = formatDeviceTypeLabel(device.device_type)
  return [device.os_family, typeLabel].filter(Boolean).join(' ')
}

function formatLocalizedBrandModel(brand?: string, model?: string): string {
  const rawBrand = (brand ?? '').trim()
  const rawModel = (model ?? '').trim()
  const resolved = rawBrand ? resolveDeviceBrand({ brand: rawBrand }) : undefined
  const displayBrand = resolved?.name || rawBrand
  if (!displayBrand) return rawModel
  if (!rawModel) return displayBrand
  const modelLower = rawModel.toLowerCase()
  if (
    modelLower.startsWith(displayBrand.toLowerCase()) ||
    modelLower.startsWith(rawBrand.toLowerCase())
  ) {
    return rawModel
  }
  return `${displayBrand} ${rawModel}`
}

function normalizeOsKey(raw?: string): string {
  const value = (raw ?? '').trim().toLowerCase()
  if (!value || value === 'unknown' || value === 'other_unknown') return ''
  if (value === 'ios' || value.includes('iphone')) return 'ios'
  if (value === 'ipados' || value.includes('ipad')) return 'ipados'
  if (value === 'android') return 'android'
  if (value === 'windows' || value.startsWith('win')) return 'windows'
  if (
    value === 'macos' ||
    value === 'mac os' ||
    value === 'mac os x' ||
    value === 'darwin'
  ) {
    return 'macos'
  }
  if (value === 'harmonyos' || value.includes('harmony')) return 'harmonyos'
  if (value === 'linux') return 'linux'
  return value
}

function mapOsToTerminalMeta(rawOs: string): {
  osKey: string
  title: string
  osDisplay: string
  deviceType: string
} {
  const osKey = normalizeOsKey(rawOs)
  switch (osKey) {
    case 'ios':
      return { osKey, title: 'iOS 终端', osDisplay: 'iOS', deviceType: 'phone' }
    case 'ipados':
      return { osKey, title: 'iPadOS 平板', osDisplay: 'iPadOS', deviceType: 'tablet' }
    case 'android':
      return { osKey, title: 'Android 终端', osDisplay: 'Android', deviceType: 'phone' }
    case 'windows':
      return { osKey, title: 'Windows 电脑', osDisplay: 'Windows', deviceType: 'pc' }
    case 'macos':
      return { osKey, title: 'macOS 电脑', osDisplay: 'macOS', deviceType: 'laptop' }
    case 'harmonyos':
      return { osKey, title: 'HarmonyOS 终端', osDisplay: 'HarmonyOS', deviceType: 'phone' }
    case 'linux':
      return { osKey, title: 'Linux 终端', osDisplay: 'Linux', deviceType: 'pc' }
    default: {
      const trimmed = rawOs.trim()
      return { osKey, title: `${trimmed} 终端`, osDisplay: trimmed, deviceType: '' }
    }
  }
}

function inferDeviceTypeFromModel(model: string): string {
  const lower = model.toLowerCase()
  if (lower.includes('iphone')) return 'phone'
  if (lower.includes('ipad')) return 'tablet'
  if (lower.includes('macbook') || lower.includes('magicbook') || lower.includes('thinkpad')) {
    return 'laptop'
  }
  return ''
}

function extractConcreteDevices({
  devices,
  featureSamples,
  routerDetail,
}: {
  devices?: DeviceChipItem[]
  featureSamples?: FeatureSampleMap
  routerDetail?: string
}): DisplayDeviceEntry[] {
  const entries: DisplayDeviceEntry[] = []
  const seenModels = new Set<string>()
  const seenTitles = new Set<string>()
  const seenOs = new Set<string>()
  let hasRouterEntry = false

  for (const [index, device] of (devices ?? []).entries()) {
    const typeKey = normalizeDeviceTypeKey(device.device_type)
    const typeLabel = formatDeviceTypeLabel(device.device_type)
    const osKey = normalizeOsKey(device.os_family)
    if (osKey) seenOs.add(osKey)
    if (typeKey === 'router' || typeKey === 'gateway') hasRouterEntry = true

    const brandModel = formatLocalizedBrandModel(device.brand, device.model)
    const fallbackTitle = brandModel || [device.os_family, typeLabel].filter(Boolean).join(' ')
    const title = fallbackTitle || typeLabel || '网络终端'

    if (device.model?.trim()) seenModels.add(device.model.trim().toLowerCase())
    seenTitles.add(title.toLowerCase())

    entries.push({
      key: device.identity_id || `known-${title}-${index}`,
      title,
      deviceType: typeKey,
      deviceTypeLabel: typeLabel,
      osFamily: device.os_family?.trim() || undefined,
      observations: device.observations,
    })
  }

  const deviceModelSamples = featureSamples?.device_model
  if (deviceModelSamples && typeof deviceModelSamples === 'object') {
    const sortedModels = Object.entries(deviceModelSamples).sort(
      (a, b) => (b[1]?.count ?? 0) - (a[1]?.count ?? 0),
    )
    for (const [rawModel, sample] of sortedModels) {
      const cleaned = rawModel.trim()
      const lower = cleaned.toLowerCase()
      if (!cleaned || lower === 'unknown' || lower === 'other_unknown') continue
      const alreadyMatched =
        seenModels.has(lower) ||
        seenTitles.has(lower) ||
        Array.from(seenTitles).some((title) => title.includes(lower))
      if (alreadyMatched) continue

      seenModels.add(lower)
      seenTitles.add(lower)
      const inferredType = inferDeviceTypeFromModel(cleaned)
      entries.push({
        key: `sample-model-${cleaned}`,
        title: cleaned,
        deviceType: inferredType,
        deviceTypeLabel: formatDeviceTypeLabel(inferredType) || undefined,
        observations: sample?.count,
        sourceLabel: '型号特征',
      })
    }
  }

  const uaOsSamples = featureSamples?.ua_os
  if (uaOsSamples && typeof uaOsSamples === 'object') {
    const sortedOs = Object.entries(uaOsSamples).sort(
      (a, b) => (b[1]?.count ?? 0) - (a[1]?.count ?? 0),
    )
    for (const [rawOs, sample] of sortedOs) {
      const key = normalizeOsKey(rawOs)
      if (!key || seenOs.has(key)) continue
      seenOs.add(key)
      const meta = mapOsToTerminalMeta(rawOs)
      if (seenTitles.has(meta.title.toLowerCase())) continue
      seenTitles.add(meta.title.toLowerCase())
      entries.push({
        key: `sample-os-${meta.osKey}`,
        title: meta.title,
        deviceType: meta.deviceType,
        deviceTypeLabel: formatDeviceTypeLabel(meta.deviceType) || undefined,
        osFamily: meta.osDisplay,
        observations: sample?.count,
        sourceLabel: '系统特征',
      })
    }
  }

  const cleanedRouter = (routerDetail ?? '').trim()
  if (cleanedRouter && !hasRouterEntry) {
    const lowerRouter = cleanedRouter.toLowerCase()
    const alreadyHasRouter = Array.from(seenTitles).some(
      (title) => title.includes(lowerRouter) || lowerRouter.includes(title),
    )
    if (!alreadyHasRouter) {
      entries.push({
        key: `router-${cleanedRouter}`,
        title: cleanedRouter,
        deviceType: 'router',
        deviceTypeLabel: '路由器',
        sourceLabel: '关联路由器',
      })
    }
  }

  return entries
}

function DeviceListPopoverContent({
  entries,
  totalCount,
}: {
  entries: DisplayDeviceEntry[]
  totalCount: number
}) {
  const effectiveTotal = Math.max(totalCount, entries.length)
  return (
    <div className="ps-device-popover-content">
      <div className="ps-device-popover-head">
        <strong>已识别设备清单</strong>
        <span className="ps-device-popover-count">共 {effectiveTotal} 台</span>
      </div>
      <div className="ps-device-popover-list">
        {entries.map((entry) => (
          <div key={entry.key} className="ps-device-popover-row">
            <div className="ps-device-popover-name">
              {renderDeviceTypeIcon(entry.deviceType)}
              <span>{entry.title}</span>
            </div>
            <Space wrap size={[4, 4]}>
              {entry.deviceTypeLabel && <Tag>{entry.deviceTypeLabel}</Tag>}
              {entry.osFamily && <Tag>{entry.osFamily}</Tag>}
              {typeof entry.observations === 'number' && entry.observations > 0 && (
                <Tag color="blue">{entry.observations} 次观测</Tag>
              )}
              {entry.sourceLabel && <Tag>{entry.sourceLabel}</Tag>}
            </Space>
          </div>
        ))}
      </div>
      {totalCount > entries.length && (
        <div className="ps-device-popover-note">
          当前窗口确认至少 {totalCount} 台设备共享接入，其余终端暂未提取到具体型号。
        </div>
      )}
    </div>
  )
}

// 统一展示已识别的具体终端设备芯片或逐台明细卡片，不显示模糊占位词。
export function DeviceTypeChips({
  devices,
  counts,
  featureSamples,
  totalCount = 0,
  hasRouterAuth = false,
  routerDetail,
  maxItems = 3,
  mode = 'summary',
}: DeviceTypeChipsProps) {
  const summary = summarizeDeviceTypes(devices, counts)

  if (mode === 'detail') {
    const list = devices ?? []
    if (list.length > 0) {
      return (
        <div className="shared-trace-device-list">
          {list.map((device, index) => {
            const typeLabel = formatDeviceTypeLabel(device.device_type)
            const title = formatChipDeviceTitle(device) || typeLabel || '网络终端'
            return (
              <div
                className="shared-trace-device-card"
                key={device.identity_id || `${title}-${index}`}
              >
                <div className="shared-trace-device-head">
                  <strong>{title}</strong>
                  <Space wrap size={[4, 4]}>
                    {typeLabel && (
                      <Tag icon={renderDeviceTypeIcon(device.device_type)} color="blue">
                        {typeLabel}
                      </Tag>
                    )}
                    {device.os_family && <Tag>{device.os_family}</Tag>}
                    {typeof device.observations === 'number' && device.observations > 0 && (
                      <Tag>{device.observations} 次观测</Tag>
                    )}
                  </Space>
                </div>
                {(device.first_seen || device.last_seen) && (
                  <div className="shared-trace-device-meta">
                    {device.first_seen && <span>首次发现：{formatDateTime(device.first_seen)}</span>}
                    {device.last_seen && <span>最近活跃：{formatDateTime(device.last_seen)}</span>}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )
    }

    if (hasRouterAuth) {
      return (
        <Typography.Text type="secondary">
          该终端通过路由器直接完成校园网认证接入
          {routerDetail ? `（${routerDetail}）` : ''}，当前流量中暂未提取到下游终端细分型号。
        </Typography.Text>
      )
    }
    return (
      <Typography.Text type="secondary">
        {totalCount > 1
          ? `已确认至少 ${totalCount} 台设备共享接入，当前暂无细分设备类型与型号明细。`
          : '当前暂无细分设备类型明细。'}
      </Typography.Text>
    )
  }

  const concreteDevices = extractConcreteDevices({ devices, featureSamples, routerDetail })
  if (concreteDevices.length > 0) {
    const visible = concreteDevices.slice(0, maxItems)
    const effectiveTotal = Math.max(totalCount, concreteDevices.length)
    const remaining = Math.max(0, effectiveTotal - visible.length)
    const chipsContent = (
      <div className="ps-device-type-summary ps-device-type-interactive">
        <Space wrap size={[4, 4]}>
          {visible.map((entry) => (
            <Tag
              key={entry.key}
              className="ps-device-type-chip"
              icon={renderDeviceTypeIcon(entry.deviceType)}
              color={entry.deviceType === 'router' ? 'geekblue' : 'blue'}
            >
              {entry.title}
            </Tag>
          ))}
          {remaining > 0 && <Tag className="ps-device-type-chip">+{remaining} 台</Tag>}
        </Space>
      </div>
    )
    return (
      <Popover
        trigger={['hover', 'click']}
        placement="topLeft"
        content={<DeviceListPopoverContent entries={concreteDevices} totalCount={totalCount} />}
      >
        {chipsContent}
      </Popover>
    )
  }

  if (summary.length > 0) {
    const visible = summary.slice(0, maxItems)
    const hiddenTypes = Math.max(0, summary.length - visible.length)
    const displayTotal = Math.max(
      totalCount,
      summary.reduce((sum, item) => sum + item.count, 0),
    )
    return (
      <div className="ps-device-type-summary">
        {displayTotal > 0 && <span className="ps-device-type-total">共 {displayTotal} 台设备</span>}
        <Space wrap size={[4, 4]}>
          {visible.map((entry) => (
            <Tag
              key={entry.key}
              className="ps-device-type-chip"
              icon={renderDeviceTypeIcon(entry.key)}
              color={entry.key === 'router' ? 'geekblue' : 'blue'}
            >
              {entry.label} ×{entry.count}
            </Tag>
          ))}
          {hiddenTypes > 0 && <Tag>+{hiddenTypes} 类</Tag>}
        </Space>
      </div>
    )
  }

  if (hasRouterAuth) {
    return (
      <div className="ps-device-type-summary">
        <Tag className="ps-device-type-chip" icon={renderDeviceTypeIcon('router')} color="geekblue">
          路由器直连认证
        </Tag>
        {routerDetail && <span className="ps-device-type-sub">{routerDetail}</span>}
      </div>
    )
  }

  if (totalCount > 1) {
    return (
      <div className="ps-device-type-summary">
        <span className="ps-device-type-total">{totalCount} 台多设备</span>
        <span className="ps-device-type-sub">待提取终端型号</span>
      </div>
    )
  }

  return null
}
