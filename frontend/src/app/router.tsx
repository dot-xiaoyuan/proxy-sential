import { Navigate, createBrowserRouter } from 'react-router-dom'

import { AppErrorBoundary, NotFoundPage, RouteErrorFallback } from './AppErrorBoundary'
import { LegacyRedirect, LegacySettingsEntry, LegacyDiscoveryRedirect } from './LegacyRedirect'
import { AppShell } from './AppShell'
import { defaultLandingRoute } from './navigation'
import { useSession } from '../shared/api/queries'
import {
  ActionRecordsRoute,
  WhitelistRoute,
  SourcesRoute,
  PoliciesRoute,
  SharedAccessRoute,
  SharedBehaviorDetailsRoute,
  SharedReviewDetailsRoute,
  AuditRoute,
  AuditDetailsRoute,
  DevicesRoute,
  RouterObservationDetailsRoute,
  EndpointDetailsRoute,
  AIRelayRoute,
  BehaviorAnomaliesRoute,
  EventDetailsRoute,
  IngestDiagnosticDetailsRoute,
  IpDetailsRoute,
  OverviewRoute,
  ReportsRoute,
  ReviewDetailsRoute,
  RulesRoute,
  CasesRoute,
  CaseDetailsRoute,
  SecuritySettingsRoute,
  NotificationsRoute,
  BlacklistRoute,
  OpenApiRoute,
  LicenseRoute,
} from './routePages'

function DefaultHomeRedirect() {
  const session = useSession()
  return <Navigate replace to={defaultLandingRoute(session.data)} />
}

function resolveRouterBasename(): string | undefined {
  const raw = import.meta.env.BASE_URL
  if (!raw || raw === '/') return undefined
  return raw.replace(/\/+$/, '')
}

export const router = createBrowserRouter(
  [
    {
      path: '/',
    element: (
      <AppErrorBoundary>
        <AppShell />
      </AppErrorBoundary>
    ),
    errorElement: <RouteErrorFallback />,
    children: [
      { index: true, element: <DefaultHomeRedirect /> },
      { path: 'overview', element: <OverviewRoute /> },
      { path: 'reports', element: <ReportsRoute /> },
      { path: 'activity', element: <Navigate replace to="/overview" /> },
      { path: 'devices', element: <DevicesRoute /> },
      { path: 'discovery', element: <LegacyDiscoveryRedirect /> },
      { path: 'discovery/routers/:assessmentId', element: <RouterObservationDetailsRoute /> },
      { path: 'devices/network/:assessmentId', element: <RouterObservationDetailsRoute /> },
      { path: 'devices/:endpointId', element: <EndpointDetailsRoute /> },
      { path: 'accounts', element: <Navigate replace to="/devices?tab=terminal" /> },
      { path: 'accounts/:accountId', element: <Navigate replace to="/devices?tab=terminal" /> },
      { path: 'events', element: <Navigate replace to="/overview" /> },
      { path: 'ai-relay', element: <AIRelayRoute /> },
      { path: 'behavior-anomalies', element: <BehaviorAnomaliesRoute /> },
      { path: 'events/:eventId', element: <EventDetailsRoute /> },
      { path: 'ingest', element: <LegacyRedirect to="/settings/sources" tab="diagnostics" /> },
      { path: 'ingest/diagnostics/:diagnosticId', element: <IngestDiagnosticDetailsRoute /> },
      { path: 'risks', element: <LegacyRedirect to="/cases" /> },
      { path: 'ips/:ip', element: <IpDetailsRoute /> },
      { path: 'review', element: <LegacyRedirect to="/cases" /> },
      { path: 'review/:caseId', element: <ReviewDetailsRoute /> },
      { path: 'cases', element: <CasesRoute /> },
      { path: 'violation-observations', element: <Navigate replace to="/actions?tab=actions" /> },
      {
        path: 'behavior-report-proposals',
        element: <Navigate replace to="/actions?tab=reports" />,
      },
      { path: 'cases/:caseId', element: <CaseDetailsRoute /> },
      { path: 'audit', element: <AuditRoute /> },
      { path: 'audit/:auditId', element: <AuditDetailsRoute /> },
      { path: 'shared-access', element: <SharedAccessRoute /> },
      {
        path: 'shared-access/observations/:observationId',
        element: <SharedBehaviorDetailsRoute />,
      },
      { path: 'shared-access/reviews/:id', element: <SharedReviewDetailsRoute /> },
      { path: 'policies', element: <PoliciesRoute /> },
      { path: 'settings/rules', element: <RulesRoute /> },
      {
        path: 'settings/organization',
        element: <Navigate replace to="/settings/security?tab=organization" />,
      },
      { path: 'actions', element: <ActionRecordsRoute /> },
      { path: 'policies/whitelist', element: <WhitelistRoute /> },
      { path: 'policies/blacklist', element: <BlacklistRoute /> },
      { path: 'policies/destination-targets', element: <Navigate replace to="/policies" /> },
      { path: 'policies/exceptions', element: <Navigate replace to="/policies" /> },
      { path: 'settings/sources', element: <SourcesRoute /> },
      {
        path: 'settings/sources/diagnostics/:diagnosticId',
        element: <IngestDiagnosticDetailsRoute />,
      },
      {
        path: 'settings/actions',
        element: (
          <LegacySettingsEntry kind="actions">
            <Navigate replace to="/settings/sources?tab=actions" />
          </LegacySettingsEntry>
        ),
      },
      {
        path: 'settings/security',
        element: (
          <LegacySettingsEntry kind="security">
            <SecuritySettingsRoute />
          </LegacySettingsEntry>
        ),
      },
      { path: 'settings/notifications', element: <NotificationsRoute /> },
      { path: 'settings/open-api', element: <OpenApiRoute /> },
      { path: 'settings/license', element: <LicenseRoute /> },
      {
        path: 'settings/behavior-reports',
        element: <Navigate replace to="/settings/notifications?tab=reports" />,
      },
      { path: '*', element: <NotFoundPage /> },
    ],
  },
  ],
  { basename: resolveRouterBasename() },
)
