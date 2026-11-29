import type { ReactNode } from 'react'
import { Select, Space, Typography } from 'antd'

import { AppTimePicker, type QuickWindow, type ReportWindow } from './AppTimePicker'

interface AppPageHeaderProps<T extends ReportWindow> {
  title?: string
  subtitle?: string
  extra?: ReactNode
  sensorId?: string
  sensorOptions?: { label: string; value: string }[]
  onSensorChange?: (sensorId: string) => void
  quickWindow?: T
  onQuickWindowChange?: (window: T) => void
  quickWindows?: T[]
}

export function AppPageHeader<T extends ReportWindow = QuickWindow>({
  title,
  subtitle,
  extra,
  sensorId = 'current-sensor',
  sensorOptions,
  onSensorChange,
  quickWindow,
  onQuickWindowChange,
  quickWindows,
}: AppPageHeaderProps<T>) {
  const hasActions = Boolean(
    (onSensorChange && sensorOptions && sensorOptions.length > 0) || onQuickWindowChange || extra,
  )
  if (!title && !subtitle && !hasActions) return null
  return (
    <div className={`page-header page-header-spaced${title ? '' : ' page-header-actions-only'}`}>
      {title && (
        <div className="page-header-main">
          <Typography.Title className="page-title" level={3}>
            {title}
          </Typography.Title>
          {subtitle && (
            <Typography.Text className="page-subtitle" type="secondary">
              {subtitle}
            </Typography.Text>
          )}
        </div>
      )}

      <Space className="page-header-actions" size="small" wrap>
        {onSensorChange && sensorOptions && sensorOptions.length > 0 && (
          <Select
            className="sensor-select"
            onChange={onSensorChange}
            options={sensorOptions}
            value={sensorId}
          />
        )}

        {onQuickWindowChange && (
          <AppTimePicker
            onQuickWindowChange={onQuickWindowChange}
            quickWindow={(quickWindow ?? '1h') as T}
            windows={quickWindows}
          />
        )}

        {extra}
      </Space>
    </div>
  )
}
