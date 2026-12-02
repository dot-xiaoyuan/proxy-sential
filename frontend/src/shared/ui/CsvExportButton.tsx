import { useState } from 'react'
import { DownloadOutlined } from '@ant-design/icons'
import { App as AntApp, Button } from 'antd'

import { request } from '../api/client'

export type CsvExportKind = 'risks' | 'evidence' | 'cases' | 'actions' | 'audit'

interface ExportJobResponse {
  export_id: string
  status: string
  row_count?: number
  error?: string
}

const sleep = (ms: number) => new Promise((resolve) => globalThis.setTimeout(resolve, ms))

/**
 * 复用后端异步导出接口（POST /api/v1/exports → 轮询完成 → 触发浏览器下载），
 * 适用于案件、处置动作与审计日志等台账列表页。
 */
export function CsvExportButton({
  kind,
  label = '导出 CSV',
  disabled = false,
}: {
  kind: CsvExportKind
  label?: string
  disabled?: boolean
}) {
  const { message } = AntApp.useApp()
  const [exporting, setExporting] = useState(false)

  const handleExport = async () => {
    setExporting(true)
    try {
      const now = new Date()
      const from = new Date(now.getTime() - 24 * 3600 * 1000)
      const created = await request<ExportJobResponse>('/exports', {
        method: 'POST',
        body: JSON.stringify({
          kind,
          from: from.toISOString(),
          to: now.toISOString(),
        }),
      })
      const exportId = created.export_id
      if (!exportId) {
        throw new Error('导出任务编号缺失')
      }
      let current = created
      for (let attempt = 0; attempt < 30 && current.status !== 'completed'; attempt++) {
        if (current.status === 'failed' || current.status === 'cancelled') {
          throw new Error(current.error || '导出任务执行失败')
        }
        await sleep(500)
        current = await request<ExportJobResponse>(`/exports/${encodeURIComponent(exportId)}`)
      }
      if (current.status !== 'completed') {
        message.info('导出任务仍在后台生成，请稍后重试')
        return
      }
      const link = document.createElement('a')
      link.href = `/api/v1/exports/${encodeURIComponent(exportId)}/download`
      link.rel = 'noopener'
      document.body.appendChild(link)
      link.click()
      document.body.removeChild(link)
      message.success(`导出完成（共 ${current.row_count ?? 0} 条）`)
    } catch (error) {
      message.error(error instanceof Error ? error.message : '导出失败')
    } finally {
      setExporting(false)
    }
  }

  return (
    <Button
      icon={<DownloadOutlined />}
      loading={exporting}
      disabled={disabled || exporting}
      onClick={() => void handleExport()}
    >
      {label}
    </Button>
  )
}
