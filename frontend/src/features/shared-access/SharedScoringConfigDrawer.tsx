import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App as AntApp,
  Button,
  Drawer,
  InputNumber,
  Popconfirm,
  Slider,
  Space,
  Switch,
  Tag,
  Typography,
} from 'antd'
import { RotateLeftOutlined } from '@ant-design/icons'
import { request } from '../../shared/api/client'
import { useSession } from '../../shared/api/queries'
import { can } from '../../shared/auth/permissions'
import { AppErrorAlert, AppLoadingState, formatDateTime } from '../../shared/ui'
import { Notice as Alert } from '../../shared/ui/Notice'
import { useMediaQuery } from '../../shared/ui/useMediaQuery'

export type SharedScoringSignalConfig = {
  key: string
  label: string
  category: string
  enabled: boolean
  weight: number
  default_weight: number
  min_weight: number
  max_weight: number
  description: string
}

export type SharedScoringConfig = {
  version: number
  updated_at?: string
  updated_by?: string
  signals: SharedScoringSignalConfig[]
}

export type SharedScoringConfigUpdateRequest = {
  signals: {
    key: string
    enabled: boolean
    weight: number
  }[]
}

const SIGNAL_FALLBACK_LABELS: Record<string, string> = {
  ttl_path: 'TTL 跳数特征',
  tls_stack: 'TLS 指纹特征',
  tcp_stack: 'TCP 流量特征',
  ua_os: '操作系统 UA 特征',
  dhcp_stack: 'DHCP 特征',
  router_identity: '路由器设备识别',
  ieee1905_association: 'EasyMesh/1905 关联',
}

const CATEGORY_LABELS: Record<string, string> = {
  protocol: '协议特征',
  device: '设备依据',
}

type SharedScoringConfigDrawerProps = {
  open: boolean
  onClose: () => void
}

/**
 * 共享评分规则配置抽屉：支持按特征独立开关、调整权重（0–100）、恢复默认并即时保存生效。
 * 仅具备 policies:manage 权限的角色可保存或重置，只读角色仅可查看当前规则配置。
 */
export function SharedScoringConfigDrawer({ open, onClose }: SharedScoringConfigDrawerProps) {
  const { message } = AntApp.useApp()
  const cache = useQueryClient()
  const session = useSession()
  const isMobile = useMediaQuery('(max-width: 560px)')
  const canManage = can(session.data, 'policies:manage')

  const [overrides, setOverrides] = useState<Record<string, { enabled: boolean; weight: number }>>({})

  const configQuery = useQuery({
    queryKey: ['shared-access-scoring-config'],
    queryFn: ({ signal }) => request<SharedScoringConfig>('/shared-access/scoring-config', { signal }),
    enabled: open,
  })

  const signals = useMemo(() => {
    const base = configQuery.data?.signals ?? []
    return base.map((sig) => {
      const patch = overrides[sig.key]
      return patch ? { ...sig, enabled: patch.enabled, weight: patch.weight } : sig
    })
  }, [configQuery.data?.signals, overrides])

  const isDirty = useMemo(() => {
    const base = configQuery.data?.signals ?? []
    return base.some((sig) => {
      const patch = overrides[sig.key]
      return Boolean(patch && (patch.enabled !== sig.enabled || patch.weight !== sig.weight))
    })
  }, [configQuery.data?.signals, overrides])

  const enabledCount = useMemo(() => signals.filter((sig) => sig.enabled).length, [signals])

  const updateSignal = (key: string, patch: { enabled?: boolean; weight?: number }) => {
    const current = signals.find((sig) => sig.key === key)
    if (!current) return
    setOverrides((prev) => ({
      ...prev,
      [key]: {
        enabled: patch.enabled ?? current.enabled,
        weight: patch.weight ?? current.weight,
      },
    }))
  }

  const invalidateScoringConsumers = async () => {
    await Promise.all([
      cache.invalidateQueries({ queryKey: ['shared-access-scoring-config'] }),
      cache.invalidateQueries({ queryKey: ['shared-access-observations'] }),
      cache.invalidateQueries({ queryKey: ['shared-access-observations-summary'] }),
    ])
  }

  const saveMutation = useMutation({
    mutationFn: (payload: SharedScoringConfigUpdateRequest) =>
      request<SharedScoringConfig>('/shared-access/scoring-config', {
        method: 'PUT',
        body: JSON.stringify(payload),
      }),
    onSuccess: async (updated) => {
      cache.setQueryData(['shared-access-scoring-config'], updated)
      setOverrides({})
      await invalidateScoringConsumers()
      message.success('共享评分规则已保存并生效')
      onClose()
    },
    onError: (err: Error) => {
      message.error(err.message || '保存评分规则失败')
    },
  })

  const resetMutation = useMutation({
    mutationFn: () =>
      request<SharedScoringConfig>('/shared-access/scoring-config/reset', {
        method: 'POST',
        body: '{}',
      }),
    onSuccess: async (updated) => {
      cache.setQueryData(['shared-access-scoring-config'], updated)
      setOverrides({})
      await invalidateScoringConsumers()
      message.success('已恢复默认评分规则')
    },
    onError: (err: Error) => {
      message.error(err.message || '恢复默认评分规则失败')
    },
  })

  const pending = saveMutation.isPending || resetMutation.isPending

  const handleClose = () => {
    setOverrides({})
    onClose()
  }

  const handleSave = () => {
    saveMutation.mutate({
      signals: signals.map((sig) => ({
        key: sig.key,
        enabled: sig.enabled,
        weight: sig.weight,
      })),
    })
  }

  return (
    <Drawer
      open={open}
      onClose={handleClose}
      placement="right"
      size={isMobile ? '100%' : 640}
      destroyOnHidden
      title="共享评分规则配置"
      footer={
        <div className="shared-scoring-drawer-footer">
          <Popconfirm
            title="确认将全部评分项恢复为系统默认开关与分值？"
            okText="确认恢复"
            cancelText="取消"
            disabled={!canManage || pending || configQuery.isLoading}
            onConfirm={() => resetMutation.mutate()}
          >
            <Button
              icon={<RotateLeftOutlined aria-hidden="true" />}
              disabled={!canManage || pending || configQuery.isLoading}
              loading={resetMutation.isPending}
            >
              恢复默认
            </Button>
          </Popconfirm>
          <Space>
            <Button onClick={handleClose}>取消</Button>
            <Button
              type="primary"
              disabled={!canManage || !isDirty || pending || configQuery.isLoading}
              loading={saveMutation.isPending}
              onClick={handleSave}
            >
              保存生效
            </Button>
          </Space>
        </div>
      }
    >
      <div className="shared-scoring-drawer-body">
        {!canManage && (
          <Alert
            type="info"
            showIcon
            title="当前角色仅支持查看评分规则，需策略管理权限才能修改或恢复默认。"
          />
        )}

        {configQuery.isLoading ? (
          <AppLoadingState rows={6} />
        ) : configQuery.isError ? (
          <AppErrorAlert
            title="评分规则读取失败"
            message={configQuery.error instanceof Error ? configQuery.error.message : undefined}
            action={<Button onClick={() => void configQuery.refetch()}>重新读取</Button>}
          />
        ) : (
          <>
            <div className="shared-scoring-meta-bar">
              <span>
                已启用 <strong>{enabledCount}</strong> / {signals.length} 项评分来源
              </span>
              {configQuery.data && (
                <span className="shared-access-muted">
                  规则版本 v{configQuery.data.version}
                  {configQuery.data.updated_at
                    ? ` · 更新于 ${formatDateTime(configQuery.data.updated_at)}`
                    : ''}
                  {configQuery.data.updated_by ? `（${configQuery.data.updated_by}）` : ''}
                </span>
              )}
            </div>
            <Typography.Text type="secondary" className="shared-scoring-hint">
              可单独关闭容易受网络环境波动影响的特征（如 TTL 跳数、TLS 指纹），或调整各来源分值；关闭后的特征不参与计算，未命中设备级依据时总分仍受安全上限保护。
            </Typography.Text>

            <div className="shared-scoring-list">
              {signals.map((sig) => {
                const displayLabel = sig.label || SIGNAL_FALLBACK_LABELS[sig.key] || sig.key
                const minWeight = typeof sig.min_weight === 'number' ? sig.min_weight : 0
                const maxWeight = typeof sig.max_weight === 'number' ? sig.max_weight : 100
                const categoryLabel = CATEGORY_LABELS[sig.category] ?? '评分来源'
                return (
                  <article
                    key={sig.key}
                    className={`shared-scoring-item${sig.enabled ? '' : ' is-disabled'}`}
                  >
                    <div className="shared-scoring-item-head">
                      <div className="shared-scoring-item-title">
                        <strong>{displayLabel}</strong>
                        <Tag color={sig.category === 'device' ? 'geekblue' : 'blue'}>
                          {categoryLabel}
                        </Tag>
                        <span className="shared-access-muted">默认 {sig.default_weight} 分</span>
                      </div>
                      <Space size={8}>
                        <span className="shared-access-muted">
                          {sig.enabled ? '已启用' : '已关闭'}
                        </span>
                        <Switch
                          aria-label={`${displayLabel}开关`}
                          checked={sig.enabled}
                          disabled={!canManage || pending}
                          onChange={(checked) => updateSignal(sig.key, { enabled: checked })}
                        />
                      </Space>
                    </div>
                    {sig.description && (
                      <p className="shared-scoring-item-desc">{sig.description}</p>
                    )}
                    <div className="shared-scoring-weight-row">
                      <Slider
                        aria-label={`${displayLabel}分值滑块`}
                        min={minWeight}
                        max={maxWeight}
                        value={sig.weight}
                        disabled={!canManage || !sig.enabled || pending}
                        onChange={(val) =>
                          updateSignal(sig.key, {
                            weight: typeof val === 'number' ? val : sig.weight,
                          })
                        }
                      />
                      <InputNumber
                        aria-label={`${displayLabel}分值`}
                        min={minWeight}
                        max={maxWeight}
                        precision={0}
                        value={sig.weight}
                        disabled={!canManage || !sig.enabled || pending}
                        onChange={(val) => {
                          if (typeof val === 'number' && Number.isFinite(val)) {
                            const clamped = Math.max(minWeight, Math.min(maxWeight, Math.round(val)))
                            updateSignal(sig.key, { weight: clamped })
                          }
                        }}
                      />
                    </div>
                  </article>
                )
              })}
            </div>
          </>
        )}
      </div>
    </Drawer>
  )
}
