import '../styles/pages/system.css'
import { lazy, Suspense } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Card, Tabs } from 'antd'
import { useSearchParams } from 'react-router-dom'
import { request } from '../shared/api/client'
import { useSession } from '../shared/api/queries'
import { can } from '../shared/auth/permissions'
import { AppFactBar, AppLoadingState } from '../shared/ui'
import type { components } from '../shared/api/generated'
import { ChannelsPanel, OutboxPanel, TemplatesPanel, TestPanel } from './notificationsPanels'

const BehaviorReportsPage = lazy(() =>
  import('./BehaviorReportsPage').then((m) => ({ default: m.BehaviorReportsPage })),
)

type TemplatePage = components['schemas']['NotificationTemplatePage']
type ChannelPage = components['schemas']['NotificationChannelPage']

// 通知与上报整合页：拍平为单层 Tabs，同时向后兼容历史 tab/sub_tab URL 参数。
export function NotificationsPage() {
  const session = useSession()
  const [params, setParams] = useSearchParams()
  const canReadNotifications = can(session.data, 'notifications:read')
  const canReadReports =
    can(session.data, 'behavior-reports:read') || can(session.data, 'behavior-reports:manage')

  const flatItems = [
    ...(canReadNotifications
      ? [
          { key: 'templates', label: '通知模板' },
          { key: 'channels', label: '发送通道' },
          { key: 'outbox', label: '投递记录' },
          { key: 'test', label: '测试发送' },
        ]
      : []),
    ...(canReadReports ? [{ key: 'reports', label: '上报通道配置' }] : []),
  ]

  const rawTab = params.get('tab') || ''
  const rawSubTab = params.get('sub_tab') || ''
  const candidate =
    rawTab === 'reports'
      ? 'reports'
      : ['templates', 'channels', 'outbox', 'test'].includes(rawTab)
        ? rawTab
        : ['templates', 'channels', 'outbox', 'test'].includes(rawSubTab)
          ? rawSubTab
          : (flatItems[0]?.key ?? 'templates')

  const activeTab = flatItems.some((item) => item.key === candidate)
    ? candidate
    : (flatItems[0]?.key ?? 'templates')

  const handleTabChange = (nextKey: string) => {
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        if (nextKey === 'reports') {
          next.set('tab', 'reports')
          next.delete('sub_tab')
        } else {
          next.set('tab', 'notifications')
          next.set('sub_tab', nextKey)
        }
        return next
      },
      { replace: true },
    )
  }

  return (
    <main className="page notifications-page">
      {flatItems.length > 1 && (
        <section className="surface">
          <Tabs activeKey={activeTab} onChange={handleTabChange} items={flatItems} />
        </section>
      )}
      {activeTab === 'reports' ? (
        <Suspense fallback={<AppLoadingState rows={6} />}>
          <BehaviorReportsPage embedded />
        </Suspense>
      ) : (
        <NotificationsSection activeTab={activeTab} />
      )}
    </main>
  )
}

function NotificationsSection({ activeTab }: { activeTab: string }) {
  const session = useSession()
  const writable = can(session.data, 'notifications:manage')
  const cache = useQueryClient()

  const templates = useQuery({
    queryKey: ['notifications', 'templates'],
    queryFn: ({ signal }) => request<TemplatePage>('/notifications/templates', { signal }),
    enabled: activeTab === 'templates' || activeTab === 'test',
  })
  const channels = useQuery({
    queryKey: ['notifications', 'channels'],
    queryFn: ({ signal }) => request<ChannelPage>('/notifications/channels', { signal }),
    enabled: activeTab === 'channels' || activeTab === 'test',
  })

  const invalidate = () => {
    void cache.invalidateQueries({ queryKey: ['notifications'] })
  }

  return (
    <>
      <AppFactBar
        label="通知投递规则"
        items={[
          '入队只表示通知已受理，送达状态以投递记录为准',
          '未配置通道时明确记为失败，不停留在等待状态',
        ]}
      />
      <Card>
        {activeTab === 'templates' && (
          <TemplatesPanel
            templates={templates}
            allowed={templates.data?.allowed_variables ?? []}
            writable={writable}
            invalidate={invalidate}
          />
        )}
        {activeTab === 'channels' && (
          <ChannelsPanel channels={channels} writable={writable} invalidate={invalidate} />
        )}
        {activeTab === 'outbox' && <OutboxPanel writable={writable} invalidate={invalidate} />}
        {activeTab === 'test' && (
          <TestPanel
            channels={channels.data?.items ?? []}
            templates={templates.data?.items ?? []}
            writable={writable}
          />
        )}
      </Card>
    </>
  )
}

