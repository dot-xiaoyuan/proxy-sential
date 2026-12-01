import '../styles/pages/shared-access.css'
import '../styles/pages/system.css'
import { Navigate, useSearchParams } from 'react-router-dom'
import { Segmented, Tag } from 'antd'
import { useUrlState } from '../shared/ui/useUrlState'
import { AppListHeader } from '../shared/ui'
import { ActionHistory } from './ActionHistory'
import { SharedPolicyRecords } from './SharedPolicyRecords'
import { BehaviorReportRecords } from './BehaviorReportsPage'
import { useSession } from '../shared/api/queries'
import { can } from '../shared/auth/permissions'

export function ActionRecordsPage() {
  const session = useSession()
  const [searchParams] = useSearchParams()
  const [tab, setTab] = useUrlState('tab', 'decisions', ['decisions', 'actions', 'reports'])
  const canReadCases = can(session.data, 'cases:read')

  // 当用户具备共享监测权限时，将旧 /actions 入口收敛到统一的「共享上网监测与处置」核心视图，避免并列重复列表。
  if (canReadCases) {
    const next = new URLSearchParams()
    const obsId = searchParams.get('observation_id')
    if (obsId) next.set('observation_id', obsId)
    if (searchParams.get('tab') === 'reports') next.set('reports_drawer', '1')
    const qs = next.toString()
    return <Navigate replace to={qs ? `/shared-access?${qs}` : '/shared-access'} />
  }

  const viewOptions = [
    {
      value: 'decisions',
      label: '策略命中',
      disabled: !can(session.data, 'policies:read'),
    },
    {
      value: 'actions',
      label: '执行动作',
      disabled: !can(session.data, 'actions:read'),
    },
    {
      value: 'reports',
      label: '行为上报',
      disabled:
        !can(session.data, 'behavior-reports:read') &&
        !can(session.data, 'behavior-reports:manage'),
    },
  ]

  return (
    <main className="page action-records-page">
      <section className="surface operations-tabs-surface">
        <AppListHeader
          title="策略处置台账"
          actions={
            <div className="action-records-controls">
              <Segmented
                aria-label="处置记录视图"
                value={tab}
                onChange={(val) => setTab(String(val))}
                options={viewOptions}
              />
              <Tag color="blue">观察模式 · 仅记录</Tag>
            </div>
          }
        />
        {tab === 'actions' ? (
          <ActionHistory />
        ) : tab === 'reports' ? (
          <BehaviorReportRecords recordOnly />
        ) : (
          <SharedPolicyRecords />
        )}
      </section>
    </main>
  )
}
