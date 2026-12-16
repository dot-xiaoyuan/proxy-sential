import { useState } from 'react'
import {
  CheckCircleOutlined,
  CloudSyncOutlined,
  CopyOutlined,
  KeyOutlined,
  WarningOutlined,
} from '@ant-design/icons'
import { App, Button, Descriptions, Input, QRCode, Space, Spin, Tag, Typography } from 'antd'

import { Notice as Alert } from '../shared/ui/Notice'
import { AppListHeader, copyTextToClipboard, formatDateTime } from '../shared/ui'
import { canManageLicense } from '../shared/auth/permissions'
import {
  useActivateLicense,
  useLicenseStatus,
  useSession,
  useSyncLicenseOnline,
} from '../shared/api/queries'
import type { LicenseStatus } from '../shared/api/types'
import '../styles/pages/license.css'

const stateMeta: Record<LicenseStatus['state'], { label: string; color: string }> = {
  valid: { label: '授权有效', color: 'green' },
  expiring_soon: { label: '即将到期', color: 'gold' },
  missing: { label: '尚未激活', color: 'red' },
  expired: { label: '授权已过期', color: 'red' },
  revoked: { label: '授权已撤销', color: 'red' },
  invalid: { label: '授权无效', color: 'red' },
  clock_tampered: { label: '系统时钟异常', color: 'red' },
}

const licenseTypeLabels: Record<string, string> = {
  prod: '正式授权',
  test: '测试授权',
  service: '服务授权',
}

const onlineStatusLabels: Record<string, string> = {
  ok: '在线正常',
  revoked: '云端已撤销',
  not_found: '云端无记录',
  unreachable: '离线（无法连接授权服务）',
  pending: '等待首次校验',
  disabled: '未启用在线校验',
}

const clockStatusLabels: Record<LicenseStatus['clock_status'], string> = {
  ok: '正常',
  rollback: '检测到系统时间回拨',
  tampered: '时间标记文件异常',
}

export function LicensePage() {
  const session = useSession()
  const statusQuery = useLicenseStatus(true)
  const activateMutation = useActivateLicense()
  const syncMutation = useSyncLicenseOnline()
  const [licenseCode, setLicenseCode] = useState('')
  const { message: messageApi } = App.useApp()

  const canManage = canManageLicense(session.data)
  const data = statusQuery.data

  async function handleCopyMachineID(value: string) {
    const copied = await copyTextToClipboard(value)
    if (copied) {
      messageApi.success('机器码已复制')
    } else {
      messageApi.warning('复制失败，请手动选中复制')
    }
  }

  async function handleActivate() {
    const trimmed = licenseCode.trim()
    if (!trimmed) {
      messageApi.warning('请输入授权码')
      return
    }
    try {
      await activateMutation.mutateAsync(trimmed)
      setLicenseCode('')
      messageApi.success('授权激活成功')
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '授权激活失败')
    }
  }

  async function handleSyncOnline() {
    try {
      const next = await syncMutation.mutateAsync()
      if (next.online_status === 'ok') {
        messageApi.success('在线授权校验已完成')
      } else if (next.online_status === 'unreachable') {
        messageApi.warning('当前无法连接 license.srun.com，已保留本地离线授权状态')
      } else {
        messageApi.info(next.reason || onlineStatusLabels[next.online_status] || '已完成在线校验')
      }
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '在线校验失败')
    }
  }

  if (statusQuery.isLoading) {
    return (
      <div className="app-bootstrap-loading">
        <Spin size="large" />
      </div>
    )
  }

  if (statusQuery.isError || !data) {
    return (
      <Alert
        showIcon
        type="error"
        title="加载授权状态失败"
        description={statusQuery.error instanceof Error ? statusQuery.error.message : '请刷新重试'}
        action={
          <Button size="small" onClick={() => void statusQuery.refetch()}>
            重试
          </Button>
        }
      />
    )
  }

  const meta = stateMeta[data.state] ?? { label: data.state || '状态异常', color: 'default' }
  const clockLabel = clockStatusLabels[data.clock_status] ?? data.clock_status ?? '正常'
  const extEntries = data.ext ? Object.entries(data.ext) : []

  return (
    <section className="page license-page">
      {data.blocked && (
        <Alert
          showIcon
          type="warning"
          title="系统尚未激活有效授权，策略自动执行与手动处置已暂停"
          description={
            data.reason ||
            (canManage
              ? '当前可正常查看态势监测、共享记录与资产台账并完成部署配置；激活授权后将立即启用策略自动执行、下线封禁与通知上报。'
              : '监测与记录功能正常开放，策略自动执行与处置功能需由系统管理员完成授权激活后启用。')
          }
        />
      )}

      {!data.blocked && data.warning && (
        <Alert
          showIcon
          type="warning"
          title={data.reason || `授权将在 ${data.days_remaining ?? 0} 天内到期`}
          description={
            canManage
              ? '请使用钉钉扫码申请续期授权码，并在下方更新授权。'
              : '请联系系统管理员申请续期并更新授权。'
          }
        />
      )}

      <div className="license-grid">
        <div className="license-main-stack">
          <section className="surface">
            <AppListHeader
              title="当前授权状态"
              actions={
                <Space size={6}>
                  <Tag color={meta.color} icon={data.valid ? <CheckCircleOutlined /> : <WarningOutlined />}>
                    {meta.label}
                  </Tag>
                  {data.enforced ? <Tag color="blue">门禁已启用</Tag> : <Tag>观测模式</Tag>}
                  {!canManage && <Tag>只读查看</Tag>}
                </Space>
              }
            />
            <Descriptions column={2} bordered size="small">
              <Descriptions.Item label="授权项目">{data.project}</Descriptions.Item>
              <Descriptions.Item label="授权类型">
                {data.license_type ? (licenseTypeLabels[data.license_type] ?? data.license_type) : '—'}
              </Descriptions.Item>
              <Descriptions.Item label="设备机器码" span={2}>
                <div className="license-machine-row">
                  <code className="license-machine-code">{data.machine_id}</code>
                  <Button
                    icon={<CopyOutlined />}
                    size="small"
                    onClick={() => void handleCopyMachineID(data.machine_id)}
                  >
                    复制
                  </Button>
                </div>
              </Descriptions.Item>
              <Descriptions.Item label="有效期">
                {data.permanent
                  ? '永久有效'
                  : data.expires_at
                    ? `${formatDateTime(data.expires_at)}${
                        data.days_remaining !== undefined && data.days_remaining !== null
                          ? `（剩余 ${data.days_remaining} 天）`
                          : ''
                      }`
                    : '—'}
              </Descriptions.Item>
              <Descriptions.Item label="校验算法">
                {data.algorithm ? data.algorithm.toUpperCase() : '—'}
              </Descriptions.Item>
              <Descriptions.Item label="激活时间">
                {formatDateTime(data.activated_at) || '—'}
              </Descriptions.Item>
              <Descriptions.Item label="操作人">{data.activated_by || '—'}</Descriptions.Item>
              <Descriptions.Item label="时钟守卫">
                <Tag color={data.clock_status === 'ok' ? 'green' : 'red'}>{clockLabel}</Tag>
              </Descriptions.Item>
              <Descriptions.Item label="在线校验">
                {onlineStatusLabels[data.online_status] ?? data.online_status}
              </Descriptions.Item>
              {data.last_online_sync_at && (
                <Descriptions.Item label="最近在线同步" span={2}>
                  {formatDateTime(data.last_online_sync_at)}
                  {data.last_online_error ? `（${data.last_online_error}）` : ''}
                </Descriptions.Item>
              )}
              {extEntries.length > 0 && (
                <Descriptions.Item label="扩展参数" span={2}>
                  <div className="license-ext-list">
                    {extEntries.map(([key, value]) => (
                      <Tag key={key}>
                        {key}: {typeof value === 'object' ? JSON.stringify(value) : String(value)}
                      </Tag>
                    ))}
                  </div>
                </Descriptions.Item>
              )}
            </Descriptions>
          </section>

          <section className="surface">
            <AppListHeader title="导入或更新授权码" />
            {!canManage ? (
              <Alert
                showIcon
                type="info"
                title="仅系统管理员可执行授权激活或在线同步"
                description="请将上方设备机器码或右侧二维码提供给系统管理员完成授权更新。"
              />
            ) : (
              <div className="license-activate-form">
                <Input.TextArea
                  aria-label="授权码"
                  autoSize={{ minRows: 4, maxRows: 8 }}
                  placeholder="粘贴深澜自助授权平台下发的 RSA 授权码（Base64 密文）"
                  value={licenseCode}
                  onChange={(event) => setLicenseCode(event.target.value)}
                />
                <div className="license-activate-actions">
                  <Space wrap>
                    <Button
                      type="primary"
                      icon={<KeyOutlined />}
                      loading={activateMutation.isPending}
                      onClick={() => void handleActivate()}
                    >
                      立即激活
                    </Button>
                    <Button
                      icon={<CloudSyncOutlined />}
                      loading={syncMutation.isPending}
                      onClick={() => void handleSyncOnline()}
                    >
                      在线同步授权
                    </Button>
                  </Space>
                  <Typography.Text type="secondary">
                    纯内网环境离线验签生效；公网环境可自动拉取并感知撤销
                  </Typography.Text>
                </div>
              </div>
            )}
          </section>
        </div>

        <section className="surface">
          <AppListHeader title="钉钉扫码申请授权" />
          <div className="license-qr-body">
            <div className="license-qr-frame">
              <QRCode type="svg" value={data.qr_url} size={200} bordered={false} />
            </div>
            <Typography.Text strong>使用钉钉直接扫码，自动带入项目与机器码</Typography.Text>
            <ol className="license-qr-steps">
              <li>打开钉钉扫描上方二维码，直接进入自助授权申请页。</li>
              <li>提交审批并获取下发的 RSA 授权码。</li>
              <li>
                {canManage
                  ? '将授权码粘贴到左侧输入框点击激活，或在公网环境点击在线同步。'
                  : '将获取的授权码交由系统管理员在授权管理页完成激活。'}
              </li>
            </ol>
          </div>
        </section>
      </div>
    </section>
  )
}
