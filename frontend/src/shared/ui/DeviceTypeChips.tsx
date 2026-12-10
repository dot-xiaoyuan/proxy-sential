import type { ReactNode } from 'react'
import { Space, Tag, Typography } from 'antd'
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

type DeviceTypeChipsProps = {
  devices?: DeviceChipItem[]
  counts?: Record<string, number>
  totalCount?: number
  hasRouterAuth?: boolean
  routerDetail?: string
  maxItems?: number
  mode?: 'summary' | 'detail'
}

export function formatChipDeviceTitle(device: SummarizableDevice): string {
  const name = [device.brand, device.model].filter(Boolean).join(' ')
  if (name) return name
  const typeLabel = formatDeviceTypeLabel(device.device_type)
  return [device.os_family, typeLabel].filter(Boolean).join(' ')
}

// 统一展示已识别的终端设备类型汇总胶囊或逐台明细卡片，不显示模糊占位词。
export function DeviceTypeChips({
  devices,
  counts,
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
          该出口通过路由器直接完成校园网认证接入
          {routerDetail ? `（${routerDetail}）` : ''}，当前流量中暂未提取到下游终端细分型号。
        </Typography.Text>
      )
    }
    return (
      <Typography.Text type="secondary">
        {totalCount > 1
          ? `已确认至少 ${totalCount} 台设备共用同一出口，当前暂无细分设备类型与型号明细。`
          : '当前暂无细分设备类型明细。'}
      </Typography.Text>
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
