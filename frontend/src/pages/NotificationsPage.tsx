import '../styles/pages/system.css'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Card, Tabs } from 'antd'
import { request } from '../shared/api/client'
import { useSession } from '../shared/api/queries'
import { can } from '../shared/auth/permissions'
import { AppFactBar } from '../shared/ui'
import { useUrlState } from '../shared/ui/useUrlState'
import type { components } from '../shared/api/generated'
import { BehaviorReportsPage } from './BehaviorReportsPage'
import { ChannelsPanel, OutboxPanel, TemplatesPanel, TestPanel } from './notificationsPanels'

type TemplatePage = components['schemas']['NotificationTemplatePage']
type ChannelPage = components['schemas']['NotificationChannelPage']

// 通知与上报整合页：合并原“通知模板与通道”与“上报通道配置”。
export function NotificationsPage() {
  const session = useSession()
  const canReadNotifications = can(session.data, 'notifications:read')
  const canReadReports =
    can(session.data, 'behavior-reports:read') || can(session.data, 'behavior-reports:manage')
  const defaultSection = canReadNotifications ? 'notifications' : 'reports'
  const [section, setSection] = useUrlState('tab', defaultSection, ['notifications', 'reports'])
  const sectionItems = [
    ...(canReadNotifications ? [{ key: 'notifications', label: '通知模板与通道' }] : []),
    ...(canReadReports ? [{ key: 'reports', label: '上报通道配置' }] : []),
  ]
  const activeSection = sectionItems.some((item) => item.key === section)
    ? section
    : (sectionItems[0]?.key ?? 'notifications')

  return (
    <main className="page notifications-page">
      <section className="surface">
        <Tabs activeKey={activeSection} onChange={setSection} items={sectionItems} />
      </section>
      {activeSection === 'reports' ? <BehaviorReportsPage embedded /> : <NotificationsSection />}
    </main>
  )
}

function NotificationsSection() {
  const session = useSession()
  const writable = can(session.data, 'notifications:manage')
  const cache = useQueryClient()
  const [tab, setTab] = useUrlState('sub_tab', 'templates', [
    'templates',
    'channels',
    'outbox',
    'test',
  ])

  const templates = useQuery({
    queryKey: ['notifications', 'templates'],
    queryFn: () => request<TemplatePage>('/notifications/templates'),
  })
  const channels = useQuery({
    queryKey: ['notifications', 'channels'],
    queryFn: () => request<ChannelPage>('/notifications/channels'),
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
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            {
              key: 'templates',
              label: '通知模板',
              children: (
                <TemplatesPanel
                  templates={templates}
                  allowed={templates.data?.allowed_variables ?? []}
                  writable={writable}
                  invalidate={invalidate}
                />
              ),
            },
            {
              key: 'channels',
              label: '发送通道',
              children: (
                <ChannelsPanel channels={channels} writable={writable} invalidate={invalidate} />
              ),
            },
            {
              key: 'outbox',
              label: '投递记录',
              children: <OutboxPanel writable={writable} invalidate={invalidate} />,
            },
            {
              key: 'test',
              label: '测试发送',
              children: (
                <TestPanel
                  channels={channels.data?.items ?? []}
                  templates={templates.data?.items ?? []}
                  writable={writable}
                />
              ),
            },
          ]}
        />
      </Card>
    </>
  )
}

