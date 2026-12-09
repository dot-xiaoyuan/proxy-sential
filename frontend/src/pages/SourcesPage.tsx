import '../styles/pages/system.css'
import { lazy, Suspense } from 'react'
import { Result, Tabs } from 'antd'
import { useSearchParams } from 'react-router-dom'
import { useSession } from '../shared/api/queries'
import { can } from '../shared/auth/permissions'
import { AppLoadingState } from '../shared/ui'

const ActionsPage = lazy(() => import('./ActionsPage').then((m) => ({ default: m.ActionsPage })))
const IngestPage = lazy(() => import('./IngestPage').then((m) => ({ default: m.IngestPage })))

// 184 防代理采集与接入页：主视图聚焦「认证与处置接入」，「运行诊断（排障）」作为次要入口。
export function SourcesPage() {
  const session = useSession()
  const [params, setParams] = useSearchParams()
  const canReadIngest = can(session.data, 'ingest:read')
  const canReadActions = can(session.data, 'actions:read')

  const flatItems = [
    ...(canReadActions ? [{ key: 'actions', label: '认证接入' }] : []),
    ...(canReadIngest ? [{ key: 'diagnostics', label: '运行诊断（排障）' }] : []),
  ]

  const rawTab = params.get('tab') || ''
  const rawSourceTab = params.get('source_tab') || ''
  const resolvedCandidate =
    rawTab === 'diagnostics' || rawSourceTab === 'diagnostics'
      ? 'diagnostics'
      : (flatItems[0]?.key ?? '')

  const activeTab = flatItems.some((item) => item.key === resolvedCandidate)
    ? resolvedCandidate
    : (flatItems[0]?.key ?? '')

  const handleTabChange = (nextKey: string) => {
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        next.set('tab', nextKey)
        next.delete('source_tab')
        return next
      },
      { replace: true },
    )
  }

  if (flatItems.length === 0) {
    return (
      <main className="page sources-page">
        <Result status="403" title="暂无采集与接入访问权限" />
      </main>
    )
  }

  return (
    <main className="page sources-page" data-guide="sources-root">
      {flatItems.length > 1 && (
        <section className="surface">
          <Tabs activeKey={activeTab} onChange={handleTabChange} items={flatItems} />
        </section>
      )}
      <Suspense fallback={<AppLoadingState rows={6} />}>
        {activeTab === 'diagnostics' ? <IngestPage embedded /> : <ActionsPage embedded />}
      </Suspense>
    </main>
  )
}
