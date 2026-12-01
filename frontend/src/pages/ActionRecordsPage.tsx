import '../styles/pages/shared-access.css'
import '../styles/pages/system.css'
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
  const [tab, setTab] = useUrlState('tab', 'decisions', ['decisions', 'actions', 'reports'])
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
