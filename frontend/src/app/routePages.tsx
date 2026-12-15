import { lazy, Suspense, type ReactNode } from 'react'

import { ROUTE_PATHS } from '../shared/routing/paths'
import { AppPageSkeleton } from '../shared/ui/AppStateFeedback'

const loaders = {
  overview: () => import('../pages/OverviewPage'),
  reports: () => import('../pages/ReportsPage'),
  sharedAccess: () => import('../pages/SharedAccessPage'),
  actionRecords: () => import('../pages/ActionRecordsPage'),
  aiRelay: () => import('../pages/AIRelayPage'),
  behaviorAnomalies: () => import('../pages/BehaviorAnomaliesPage'),
  devices: () => import('../pages/DeviceCenterPage'),
  endpointDetails: () => import('../pages/EndpointDetailsPage'),
  ipDetails: () => import('../pages/IpDetailsPage'),
  routerDetails: () => import('../pages/RouterObservationDetailsPage'),
  cases: () => import('../pages/CasesPage'),
  caseDetails: () => import('../pages/CaseDetailsPage'),
  reviewDetails: () => import('../pages/ReviewDetailsPage'),
  recordDetails: () => import('../pages/RecordDetailsPages'),
  policies: () => import('../pages/PoliciesPage'),
  whitelist: () => import('../pages/WhitelistPage'),
  blacklist: () => import('../pages/BlacklistPage'),
  rules: () => import('../pages/RulesPage'),
  sources: () => import('../pages/SourcesPage'),
  notifications: () => import('../pages/NotificationsPage'),
  security: () => import('../pages/SecuritySettingsPage'),
  openApi: () => import('../pages/OpenApiPage'),
  license: () => import('../pages/LicensePage'),
  audit: () => import('../pages/AuditPage'),
} as const

const prefetched = new Set<string>()

const prefetchPathMap: Record<string, keyof typeof loaders> = {
  [ROUTE_PATHS.overview]: 'overview',
  [ROUTE_PATHS.reports]: 'reports',
  [ROUTE_PATHS.sharedAccess]: 'sharedAccess',
  [ROUTE_PATHS.actions]: 'actionRecords',
  [ROUTE_PATHS.aiRelay]: 'aiRelay',
  [ROUTE_PATHS.behaviorAnomalies]: 'behaviorAnomalies',
  [ROUTE_PATHS.devices]: 'devices',
  [ROUTE_PATHS.policies]: 'policies',
  [ROUTE_PATHS.whitelist]: 'whitelist',
  [ROUTE_PATHS.blacklist]: 'blacklist',
  [ROUTE_PATHS.rules]: 'rules',
  [ROUTE_PATHS.sources]: 'sources',
  [ROUTE_PATHS.notifications]: 'notifications',
  [ROUTE_PATHS.security]: 'security',
  [ROUTE_PATHS.openApi]: 'openApi',
  [ROUTE_PATHS.license]: 'license',
  [ROUTE_PATHS.audit]: 'audit',
}

// 根据路由前缀预加载对应页面模块，提升侧边栏切换响应速度。
export function prefetchRoute(to: string) {
  const path = to.split('?')[0]
  const key = prefetchPathMap[path]
  if (!key || prefetched.has(key)) return
  prefetched.add(key)
  void loaders[key]().catch(() => {
    prefetched.delete(key)
  })
}

const AuditPage = lazy(() => loaders.audit().then((m) => ({ default: m.AuditPage })))
const DevicesPage = lazy(() => loaders.devices().then((m) => ({ default: m.DeviceCenterPage })))
const EndpointDetailsPage = lazy(() =>
  loaders.endpointDetails().then((m) => ({ default: m.EndpointDetailsPage })),
)
const IpDetailsPage = lazy(() => loaders.ipDetails().then((m) => ({ default: m.IpDetailsPage })))
const OverviewPage = lazy(() => loaders.overview().then((m) => ({ default: m.OverviewPage })))
const ReportsPage = lazy(() => loaders.reports().then((m) => ({ default: m.ReportsPage })))
const ReviewDetailsPage = lazy(() =>
  loaders.reviewDetails().then((m) => ({ default: m.ReviewDetailsPage })),
)
const EventDetailsPage = lazy(() =>
  loaders.recordDetails().then((m) => ({ default: m.EventDetailsPage })),
)
const AuditDetailsPage = lazy(() =>
  loaders.recordDetails().then((m) => ({ default: m.AuditDetailsPage })),
)
const IngestDiagnosticDetailsPage = lazy(() =>
  loaders.recordDetails().then((m) => ({ default: m.IngestDiagnosticDetailsPage })),
)
const RulesPage = lazy(() => loaders.rules().then((m) => ({ default: m.RulesPage })))
const CasesPage = lazy(() => loaders.cases().then((m) => ({ default: m.CasesPage })))
const CaseDetailsPage = lazy(() =>
  loaders.caseDetails().then((m) => ({ default: m.CaseDetailsPage })),
)
const SecuritySettingsPage = lazy(() =>
  loaders.security().then((m) => ({ default: m.SecuritySettingsPage })),
)
const PoliciesPage = lazy(() => loaders.policies().then((m) => ({ default: m.PoliciesPage })))
const SharedAccessPage = lazy(() =>
  loaders.sharedAccess().then((m) => ({ default: m.SharedAccessPage })),
)
const SharedBehaviorDetailsPage = lazy(() =>
  import('../pages/SharedBehaviorDetailsPage').then((m) => ({
    default: m.SharedBehaviorDetailsPage,
  })),
)
const SharedReviewDetailsPage = lazy(() =>
  import('../pages/SharedReviewDetailsPage').then((m) => ({
    default: m.SharedReviewDetailsPage,
  })),
)
const RouterObservationDetailsPage = lazy(() =>
  loaders.routerDetails().then((m) => ({ default: m.RouterObservationDetailsPage })),
)
const ActionRecordsPage = lazy(() =>
  loaders.actionRecords().then((m) => ({ default: m.ActionRecordsPage })),
)
const SourcesPage = lazy(() => loaders.sources().then((m) => ({ default: m.SourcesPage })))
const WhitelistPage = lazy(() => loaders.whitelist().then((m) => ({ default: m.WhitelistPage })))
const NotificationsPage = lazy(() =>
  loaders.notifications().then((m) => ({ default: m.NotificationsPage })),
)
const BlacklistPage = lazy(() => loaders.blacklist().then((m) => ({ default: m.BlacklistPage })))
const AIRelayPage = lazy(() => loaders.aiRelay().then((m) => ({ default: m.AIRelayPage })))
const BehaviorAnomaliesPage = lazy(() =>
  loaders.behaviorAnomalies().then((m) => ({ default: m.BehaviorAnomaliesPage })),
)
const OpenApiPage = lazy(() => loaders.openApi().then((m) => ({ default: m.OpenApiPage })))
const LicensePage = lazy(() => loaders.license().then((m) => ({ default: m.LicensePage })))

function RouteSuspense({ children }: { children: ReactNode }) {
  return <Suspense fallback={<AppPageSkeleton />}>{children}</Suspense>
}

export function AuditRoute() {
  return (
    <RouteSuspense>
      <AuditPage />
    </RouteSuspense>
  )
}
export function DevicesRoute() {
  return (
    <RouteSuspense>
      <DevicesPage />
    </RouteSuspense>
  )
}
export function EndpointDetailsRoute() {
  return (
    <RouteSuspense>
      <EndpointDetailsPage />
    </RouteSuspense>
  )
}
export function IpDetailsRoute() {
  return (
    <RouteSuspense>
      <IpDetailsPage />
    </RouteSuspense>
  )
}
export function OverviewRoute() {
  return (
    <RouteSuspense>
      <OverviewPage />
    </RouteSuspense>
  )
}
export function ReportsRoute() {
  return (
    <RouteSuspense>
      <ReportsPage />
    </RouteSuspense>
  )
}
export function ReviewDetailsRoute() {
  return (
    <RouteSuspense>
      <ReviewDetailsPage />
    </RouteSuspense>
  )
}
export function EventDetailsRoute() {
  return (
    <RouteSuspense>
      <EventDetailsPage />
    </RouteSuspense>
  )
}
export function AuditDetailsRoute() {
  return (
    <RouteSuspense>
      <AuditDetailsPage />
    </RouteSuspense>
  )
}
export function IngestDiagnosticDetailsRoute() {
  return (
    <RouteSuspense>
      <IngestDiagnosticDetailsPage />
    </RouteSuspense>
  )
}
export function RulesRoute() {
  return (
    <RouteSuspense>
      <RulesPage />
    </RouteSuspense>
  )
}
export function CasesRoute() {
  return (
    <RouteSuspense>
      <CasesPage />
    </RouteSuspense>
  )
}
export function CaseDetailsRoute() {
  return (
    <RouteSuspense>
      <CaseDetailsPage />
    </RouteSuspense>
  )
}
export function SecuritySettingsRoute() {
  return (
    <RouteSuspense>
      <SecuritySettingsPage />
    </RouteSuspense>
  )
}
export function PoliciesRoute() {
  return (
    <RouteSuspense>
      <PoliciesPage />
    </RouteSuspense>
  )
}
export function SharedAccessRoute() {
  return (
    <RouteSuspense>
      <SharedAccessPage />
    </RouteSuspense>
  )
}
export function SharedBehaviorDetailsRoute() {
  return (
    <RouteSuspense>
      <SharedBehaviorDetailsPage />
    </RouteSuspense>
  )
}
export function SharedReviewDetailsRoute() {
  return (
    <RouteSuspense>
      <SharedReviewDetailsPage />
    </RouteSuspense>
  )
}
export function RouterObservationDetailsRoute() {
  return (
    <RouteSuspense>
      <RouterObservationDetailsPage />
    </RouteSuspense>
  )
}
export function ActionRecordsRoute() {
  return (
    <RouteSuspense>
      <ActionRecordsPage />
    </RouteSuspense>
  )
}
export function SourcesRoute() {
  return (
    <RouteSuspense>
      <SourcesPage />
    </RouteSuspense>
  )
}
export function WhitelistRoute() {
  return (
    <RouteSuspense>
      <WhitelistPage />
    </RouteSuspense>
  )
}
export function NotificationsRoute() {
  return (
    <RouteSuspense>
      <NotificationsPage />
    </RouteSuspense>
  )
}
export function BlacklistRoute() {
  return (
    <RouteSuspense>
      <BlacklistPage />
    </RouteSuspense>
  )
}
export function AIRelayRoute() {
  return (
    <RouteSuspense>
      <AIRelayPage />
    </RouteSuspense>
  )
}
export function BehaviorAnomaliesRoute() {
  return (
    <RouteSuspense>
      <BehaviorAnomaliesPage />
    </RouteSuspense>
  )
}
export function LicenseRoute() {
  return (
    <RouteSuspense>
      <LicensePage />
    </RouteSuspense>
  )
}
export function OpenApiRoute() {
  return (
    <RouteSuspense>
      <OpenApiPage />
    </RouteSuspense>
  )
}
