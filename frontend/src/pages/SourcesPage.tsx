import '../styles/pages/system.css'
import { lazy, Suspense } from 'react'
import { Tabs } from 'antd'
import { useSearchParams } from 'react-router-dom'
import { useSession } from '../shared/api/queries'
import { can } from '../shared/auth/permissions'
import { AppLoadingState } from '../shared/ui'

const ActionsPage = lazy(() => import('./ActionsPage').then((m) => ({ default: m.ActionsPage })))
const IngestPage = lazy(() => import('./IngestPage').then((m) => ({ default: m.IngestPage })))
const DiscoveryPage = lazy(() =>
  import('./DiscoveryPage').then((m) => ({ default: m.DiscoveryPage })),
)

// 采集与接入整合页：扁平化单层 Tab，消除双层嵌套导航，同时兼容历史 tab/source_tab URL 参数。
export function SourcesPage() {
  const session = useSession()
  const [params, setParams] = useSearchParams()
  const canReadIngest = can(session.data, 'ingest:read')
  const canReadIdentity = can(session.data, 'identity:read')
  const canReadActions = can(session.data, 'actions:read')

  const flatItems = [
    ...(canReadIngest ? [{ key: 'diagnostics', label: '采集诊断' }] : []),
    ...(canReadIdentity
      ? [
          { key: 'sources', label: '基础设施接入' },
          { key: 'scan', label: '主动发现' },
          { key: 'tasks', label: '发现任务' },
        ]
      : []),
    ...(canReadActions ? [{ key: 'actions', label: '认证与处置接入' }] : []),
  ]

  const rawTab = params.get('tab') || ''
  const rawSourceTab = params.get('source_tab') || ''
  const resolvedCandidate =
    rawTab === 'actions'
      ? 'actions'
      : ['diagnostics', 'scan', 'tasks'].includes(rawTab)
        ? rawTab
        : ['diagnostics', 'sources', 'scan', 'tasks'].includes(rawSourceTab)
          ? rawSourceTab
          : rawTab === 'sources'
            ? canReadIngest
              ? 'diagnostics'
              : 'sources'
            : (flatItems[0]?.key ?? 'diagnostics')

  const activeTab = flatItems.some((item) => item.key === resolvedCandidate)
    ? resolvedCandidate
    : (flatItems[0]?.key ?? 'diagnostics')

  const handleTabChange = (nextKey: string) => {
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        if (nextKey === 'actions') {
          next.set('tab', 'actions')
          next.delete('source_tab')
        } else {
          next.set('tab', 'sources')
          next.set('source_tab', nextKey)
        }
        return next
      },
      { replace: true },
    )
  }

  return (
    <main className="page sources-page">
      {flatItems.length > 1 && (
        <section className="surface">
          <Tabs activeKey={activeTab} onChange={handleTabChange} items={flatItems} />
        </section>
      )}
      <Suspense fallback={<AppLoadingState rows={6} />}>
        {activeTab === 'actions' ? (
          <ActionsPage embedded />
        ) : activeTab === 'diagnostics' ? (
          <IngestPage embedded />
        ) : (
          <DiscoveryPage configuration embedded tabParamKey="source_tab" />
        )}
      </Suspense>
    </main>
  )
}
