import '../styles/pages/reports.css'
import '../styles/pages/overview.css'
import { ReloadOutlined } from '@ant-design/icons'
import { useIsFetching, useQueryClient } from '@tanstack/react-query'
import { Button } from 'antd'

import {
  EndpointCoverageReport,
  RouterReport,
  SharedBehaviorReport,
  SharingTrendReport,
} from '../features/reports/DefenseReports'
import { SystemLoadPanel } from '../features/reports/SystemLoadPanel'
import { queryKeys, useSession } from '../shared/api/queries'
import { sharedQueryKeys } from '../shared/api/sharedQueryKeys'
import { can } from '../shared/auth/permissions'
import { Notice } from '../shared/ui/Notice'

// 仅刷新报表与系统负载自身依赖的查询键，避免误触发 session / license-status 重查。
const REPORT_QUERY_PREFIXES = new Set<string>([
  'reports',
  queryKeys.systemStatus[0],
  queryKeys.ingestStatus[0],
  'device-recognition-summary',
  sharedQueryKeys.routerSummary[0],
  sharedQueryKeys.sharedSummaryPrefix[0],
  sharedQueryKeys.sharedTrendPrefix[0],
  sharedQueryKeys.sharedCoverageStatus[0],
])

export function ReportsPage() {
  const { data: session } = useSession()
  const queryClient = useQueryClient()
  const fetching =
    useIsFetching({
      predicate: (query) =>
        typeof query.queryKey[0] === 'string' && REPORT_QUERY_PREFIXES.has(query.queryKey[0]),
    }) > 0
  const identity = can(session, 'identity:read')
  const policies = can(session, 'policies:read')
  const cases = can(session, 'cases:read')
  if (!identity && !policies && !cases) {
    return (
      <main className="page">
        <Notice showIcon type="warning" title="没有报表访问权限" />
      </main>
    )
  }

  const refreshReports = () => {
    void queryClient.invalidateQueries({
      refetchType: 'active',
      predicate: (query) =>
        typeof query.queryKey[0] === 'string' && REPORT_QUERY_PREFIXES.has(query.queryKey[0]),
    })
  }

  return (
    <main className="page reports-page">
      <div className="report-toolbar">
        <Button
          className="report-refresh"
          icon={<ReloadOutlined />}
          loading={fetching}
          onClick={refreshReports}
        >
          刷新报表与负载
        </Button>
      </div>

      <SystemLoadPanel />

      {(policies || cases) && (
        <div className="report-panels">
          {policies && <SharingTrendReport />}
          {cases && <SharedBehaviorReport />}
        </div>
      )}

      {identity && (
        <div className="report-panels report-panels-even">
          <RouterReport />
          <EndpointCoverageReport />
        </div>
      )}
    </main>
  )
}
