import type { ReactNode } from 'react'
import {
  CheckCircleOutlined,
  CloseCircleOutlined,
  ExclamationCircleOutlined,
  InfoCircleOutlined,
} from '@ant-design/icons'

type NoticeProps = {
  title?: ReactNode
  description?: ReactNode
  type?: 'info' | 'success' | 'warning' | 'error'
  className?: string
  action?: ReactNode
  showIcon?: boolean
  closable?: boolean
  onClose?: () => void
}

const noticeIcons = {
  info: <InfoCircleOutlined />,
  success: <CheckCircleOutlined />,
  warning: <ExclamationCircleOutlined />,
  error: <CloseCircleOutlined />,
} as const

/** A compact status note that sits in the reading flow instead of a banner. */
export function Notice({
  title,
  description,
  type = 'info',
  className = '',
  action,
  showIcon,
  closable,
  onClose,
}: NoticeProps) {
  return (
    <aside
      className={`app-notice app-notice-${type} ${className}`.trim()}
      role={type === 'error' ? 'alert' : 'status'}
    >
      {showIcon && (
        <span className="app-notice-icon" aria-hidden="true">
          {noticeIcons[type]}
        </span>
      )}
      <div className="app-notice-content">
        {title && <strong className="app-notice-title">{title}</strong>}
        {description && <div className="app-notice-description">{description}</div>}
      </div>
      {action && <div className="app-notice-action">{action}</div>}
      {closable && (
        <button type="button" className="app-notice-close" aria-label="关闭提示" onClick={onClose}>
          关闭
        </button>
      )}
    </aside>
  )
}
