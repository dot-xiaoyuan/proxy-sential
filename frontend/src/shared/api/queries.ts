import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { ApiError, api } from './client'
import { sharedQueryKeys } from './sharedQueryKeys'
import type {
  CaseHistoryKind,
  ActivityOverviewQuery,
  CreateLabelRequest,
  DeviceQuery,
  EventQuery,
  AIRelayUsageQuery,
  EvidenceQuery,
  IdentityQuery,
  ListQuery,
  OnlineAccountQuery,
  OnlineIPQuery,
  ProxyReviewQuery,
  RiskQuery,
  OrganizationKind,
} from './types'

function usePagedQuery<
  TQuery extends { cursor?: string },
  TData extends { page: { next_cursor: string | null } },
>(
  query: TQuery,
  keyFor: (value: TQuery) => readonly unknown[],
  load: (value: TQuery, signal?: AbortSignal) => Promise<TData>,
  enabled = true,
  refetchInterval: number | false = false,
) {
  return useQuery({
    queryKey: keyFor(query),
    queryFn: ({ signal }) => load(query, signal),
    enabled,
    refetchInterval,
    refetchIntervalInBackground: false,
    placeholderData: keepPreviousData,
    staleTime: 60_000,
    gcTime: 30 * 60_000,
  })
}

export const queryKeys = {
  session: ['session'] as const,
  overview: (query: ActivityOverviewQuery) => ['overview', query] as const,
  systemStatus: ['system-status'] as const,
  activityOverview: (query: ActivityOverviewQuery) => ['activity-overview', query] as const,
  activityReport: (query: ActivityOverviewQuery & { dimension: string; limit?: number }) =>
    ['activity-report', query] as const,
  proxyReviews: (query: ProxyReviewQuery) => ['proxy-reviews', query] as const,
  dpiOverview: (query: ActivityOverviewQuery) => ['dpi-overview', query] as const,
  dpiTrends: (query: ActivityOverviewQuery) => ['dpi-trends', query] as const,
  dpiProtocolFlows: (query: ActivityOverviewQuery) => ['dpi-protocol-flows', query] as const,
  dpiFingerprintConflicts: (query: ActivityOverviewQuery) =>
    ['dpi-fingerprint-conflicts', query] as const,
  dpiFlows: (query: EventQuery) => ['dpi-flows', query] as const,
  dpiFlowsCount: (query: EventQuery) => ['dpi-flows-count', query] as const,
  dpiIpFlows: (ip: string, query: EventQuery) => ['dpi-ip-flows', ip, query] as const,
  dpiFlow: (flowId: string) => ['dpi-flow', flowId] as const,
  devices: (query: DeviceQuery) => ['devices', query] as const,
  device: (deviceId: string, query: DeviceQuery) => ['device', deviceId, query] as const,
  deviceSignals: (query: DeviceQuery) => ['device-signals', query] as const,
  deviceFingerprintConflicts: (query: DeviceQuery) =>
    ['device-fingerprint-conflicts', query] as const,
  risks: (query: RiskQuery) => ['risks', query] as const,
  streamRiskCutover: () => ['risks', 'stream-cutover'] as const,
  ipRisk: (ip: string) => ['ip-risk', ip] as const,
  ipEvidence: (ip: string, query: EvidenceQuery) => ['ip-evidence', ip, query] as const,
  ipActivity: (ip: string) => ['ip-activity', ip] as const,
  ipDevices: (ip: string, query: DeviceQuery) => ['ip-devices', ip, query] as const,
  ipEvents: (ip: string, limit: number) => ['ip-events', ip, limit] as const,
  accountIdentity: (accountId: string, query: IdentityQuery) =>
    ['account-identity', accountId, query] as const,
  endpointIdentity: (endpointId: string, query: IdentityQuery) =>
    ['endpoint-identity', endpointId, query] as const,
  events: (query: EventQuery) => ['events', query] as const,
  eventsCount: (query: EventQuery) => ['events-count', query] as const,
  ingestStatus: ['ingest-status'] as const,
  ingestRuns: (query: ListQuery) => ['ingest-runs', query] as const,
  ingestDiagnostics: (query: ListQuery) => ['ingest-diagnostics', query] as const,
  ingestEventTypes: ['ingest-event-types'] as const,
  ingestErrors: (query: ListQuery) => ['ingest-errors', query] as const,
  auditLogs: (query: ListQuery) => ['audit-logs', query] as const,
  auditLog: (auditId: string) => ['audit-log', auditId] as const,
  proxyReview: (caseId: string, window: string) => ['proxy-review', caseId, window] as const,
  event: (eventId: string) => ['event', eventId] as const,
  ingestDiagnostic: (diagnosticId: string) => ['ingest-diagnostic', diagnosticId] as const,
  deviceFingerprintLibrary: ['device-fingerprint-library'] as const,
  deviceRecognitionSummary: (window = '15m') => ['device-recognition-summary', window] as const,
  routerSummary: sharedQueryKeys.routerSummary,
  sharedSummary: sharedQueryKeys.sharedSummary,
  sharedTrend: sharedQueryKeys.sharedTrend,
  sharedObservationDetail: sharedQueryKeys.sharedObservationDetail,
  cases: (query: object) => ['cases', query] as const,
  caseDetail: (caseId: string) => ['case', caseId] as const,
  organization: ['organization'] as const,
  actionConnectors: ['action-connectors'] as const,
  actions: (query: object) => ['actions', query] as const,
  users: ['users'] as const,
  campusExceptions: ['campus-exceptions'] as const,
}

export function useSession() {
  return useQuery({ queryKey: queryKeys.session, queryFn: ({ signal }) => api.session(signal) })
}

export function useOverview(query: ActivityOverviewQuery = {}) {
  return useQuery({
    queryKey: queryKeys.overview(query),
    queryFn: ({ signal }) => api.overview(query, signal),
    placeholderData: keepPreviousData,
  })
}

export function useSystemStatus() {
  return useQuery({
    queryKey: queryKeys.systemStatus,
    queryFn: ({ signal }) => api.systemStatus(signal),
  })
}

/** 查询当前控制面是否处于全局只读模式，用于禁用各配置页写操作按钮。 */
export function useGlobalReadOnly() {
  const status = useSystemStatus()
  return Boolean(status.data?.global_read_only)
}

export function useLogin() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: api.login,
    onSuccess: (session) => {
      client.setQueryData(queryKeys.session, session)
    },
  })
}
export function useLogout() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: api.logout,
    onSuccess: () => {
      client.clear()
    },
  })
}

export function useActivityOverview(query: ActivityOverviewQuery, enabled = true) {
  return useQuery({
    queryKey: queryKeys.activityOverview(query),
    queryFn: ({ signal }) => api.activityOverview(query, signal),
    enabled,
  })
}

export function useActivityReport(
  query: ActivityOverviewQuery & { dimension: string; limit?: number },
  enabled = true,
) {
  return useQuery({
    queryKey: queryKeys.activityReport(query),
    queryFn: ({ signal }) => api.activityReport(query, signal),
    enabled,
    staleTime: 60_000,
    gcTime: 30 * 60_000,
  })
}

export function useProxyReviews(query: ProxyReviewQuery) {
  return usePagedQuery(query, queryKeys.proxyReviews, api.proxyReviews)
}

export function useProxyReview(caseId: string, window: '24h' | '7d') {
  return useQuery({
    queryKey: queryKeys.proxyReview(caseId, window),
    queryFn: ({ signal }) => api.proxyReview(caseId, window, signal),
    enabled: !!caseId,
  })
}

export function useDpiOverview(query: ActivityOverviewQuery) {
  return useQuery({
    queryKey: queryKeys.dpiOverview(query),
    queryFn: ({ signal }) => api.dpiOverview(query, signal),
  })
}

export function useDpiTrends(query: ActivityOverviewQuery, enabled = true) {
  return useQuery({
    queryKey: queryKeys.dpiTrends(query),
    queryFn: ({ signal }) => api.dpiTrends(query, signal),
    enabled,
  })
}

export function useDpiProtocolFlows(query: ActivityOverviewQuery, enabled = true) {
  return useQuery({
    queryKey: queryKeys.dpiProtocolFlows(query),
    queryFn: ({ signal }) => api.dpiProtocolFlows(query, signal),
    enabled,
  })
}

export function useDpiFingerprintConflicts(query: ActivityOverviewQuery, enabled = true) {
  return useQuery({
    queryKey: queryKeys.dpiFingerprintConflicts(query),
    queryFn: ({ signal }) => api.dpiFingerprintConflicts(query, signal),
    enabled,
  })
}

export function useDpiFlows(query: EventQuery) {
  return usePagedQuery(query, queryKeys.dpiFlows, api.dpiFlows)
}

export function useDpiFlowsCount(query: EventQuery, enabled = false) {
  return useQuery({
    queryKey: queryKeys.dpiFlowsCount(query),
    queryFn: ({ signal }) => api.dpiFlowsCount(query, signal),
    enabled,
  })
}

export function useDpiIpFlows(ip: string, query: EventQuery, enabled = true) {
  return useQuery({
    queryKey: queryKeys.dpiIpFlows(ip, query),
    queryFn: ({ signal }) => api.dpiIpFlows(ip, query, signal),
    enabled: !!ip && enabled,
  })
}

export function useDpiFlow(flowId: string) {
  return useQuery({
    queryKey: queryKeys.dpiFlow(flowId),
    queryFn: ({ signal }) => api.dpiFlow(flowId, signal),
    enabled: !!flowId,
  })
}

export function useDevices(query: DeviceQuery, enabled = true) {
  const client = useQueryClient()
  const queryKey = queryKeys.devices(query)
  const result = useQuery({
    queryKey,
    queryFn: async ({ signal }) => {
      const start = performance.now()
      const data = await api.deviceInventory({ ...query, include_metadata: false }, signal)
      performance.clearMeasures('device-inventory-api')
      performance.measure('device-inventory-api', { start, end: performance.now() })
      return data
    },
    enabled,
    placeholderData: keepPreviousData,
    staleTime: 15_000,
    gcTime: 30 * 60_000,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  return {
    ...result,
    refresh: async () => {
      await client.cancelQueries({ queryKey })
      return client.fetchQuery({
        queryKey,
        queryFn: ({ signal }) =>
          api.deviceInventory({ ...query, include_metadata: false, refresh: true }, signal),
        staleTime: 0,
      })
    },
  }
}

export function useOnlineIPs(query: OnlineIPQuery, enabled = true) {
  const client = useQueryClient()
  const queryKey = ['online-ips', query] as const
  const result = useQuery({
    queryKey,
    queryFn: ({ signal }) => api.onlineIPs(query, signal),
    enabled,
    placeholderData: (previous) => previous,
    retry: false,
    staleTime: 20_000,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  return {
    ...result,
    refresh: async () => {
      await client.cancelQueries({ queryKey })
      return client.fetchQuery({
        queryKey,
        queryFn: ({ signal }) => api.onlineIPs({ ...query, refresh: true }, signal),
        staleTime: 0,
      })
    },
  }
}

export function useOnlineAccounts(query: OnlineAccountQuery, enabled = true) {
  const client = useQueryClient()
  const queryKey = ['online-accounts', query] as const
  const result = useQuery({
    queryKey,
    queryFn: ({ signal }) => api.onlineAccounts(query, signal),
    enabled,
    placeholderData: (previous) => previous,
    retry: false,
    staleTime: 20_000,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  return {
    ...result,
    refresh: async () => {
      await client.cancelQueries({ queryKey })
      return client.fetchQuery({
        queryKey,
        queryFn: ({ signal }) => api.onlineAccounts({ ...query, refresh: true }, signal),
        staleTime: 0,
      })
    },
  }
}

export function useDeviceInventoryMetadata(query: DeviceQuery, enabled = true) {
  const {
    cursor: _cursor,
    limit: _limit,
    include_metadata: _include,
    refresh: _refresh,
    ...scope
  } = query
  const client = useQueryClient()
  const queryKey = ['device-inventory-metadata', scope] as const
  const result = useQuery({
    queryKey,
    queryFn: ({ signal }) => api.deviceInventoryMetadata(scope, signal),
    enabled,
    retry: false,
    staleTime: 30_000,
    gcTime: 30 * 60_000,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  return {
    ...result,
    refresh: async () => {
      await client.cancelQueries({ queryKey })
      return client.fetchQuery({
        queryKey,
        queryFn: ({ signal }) => api.deviceInventoryMetadata({ ...scope, refresh: true }, signal),
        staleTime: 0,
      })
    },
  }
}

export function useLegacyDevices(query: DeviceQuery, enabled = true) {
  return useQuery({
    queryKey: ['legacy-devices', query],
    queryFn: ({ signal }) => api.devices(query, signal),
    enabled,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
  })
}

export function useDevice(deviceId: string, query: DeviceQuery) {
  return useQuery({
    queryKey: queryKeys.device(deviceId, query),
    queryFn: ({ signal }) => api.device(deviceId, query, signal),
    enabled: !!deviceId,
  })
}

export function useDeviceSignals(query: DeviceQuery, enabled = true) {
  return useQuery({
    queryKey: queryKeys.deviceSignals(query),
    queryFn: ({ signal }) => api.deviceSignals(query, signal),
    enabled,
  })
}

export function useDeviceFingerprintConflicts(query: DeviceQuery) {
  return useQuery({
    queryKey: queryKeys.deviceFingerprintConflicts(query),
    queryFn: ({ signal }) => api.deviceFingerprintConflicts(query, signal),
  })
}

export function useRisks(query: RiskQuery) {
  return usePagedQuery(query, queryKeys.risks, api.risks)
}

export function useStreamRiskCutover() {
  return useQuery({
    queryKey: queryKeys.streamRiskCutover(),
    queryFn: ({ signal }) => api.streamRiskCutover(signal),
    staleTime: 0,
    refetchInterval: 5_000,
    refetchIntervalInBackground: false,
  })
}

export function useIpRisk(ip: string, enabled = true) {
  return useQuery({
    queryKey: queryKeys.ipRisk(ip),
    queryFn: ({ signal }) => api.ipRisk(ip, signal),
    enabled: !!ip && enabled,
  })
}

export function useIpEvidence(ip: string, query: EvidenceQuery = { limit: 20 }, enabled = true) {
  return useQuery({
    queryKey: queryKeys.ipEvidence(ip, query),
    queryFn: ({ signal }) => api.ipEvidence(ip, query, signal),
    enabled: !!ip && enabled,
  })
}

export function useIpActivity(ip: string, enabled = true) {
  return useQuery({
    queryKey: queryKeys.ipActivity(ip),
    queryFn: ({ signal }) => api.ipActivity(ip, 50, signal),
    enabled: !!ip && enabled,
  })
}

export function useAccountIdentity(accountId: string, query: IdentityQuery = {}) {
  return useQuery({
    queryKey: queryKeys.accountIdentity(accountId, query),
    queryFn: ({ signal }) => api.accountIdentity(accountId, query, signal),
    enabled: !!accountId,
  })
}

export function useEndpointIdentity(endpointId: string, query: IdentityQuery = {}, enabled = true) {
  return useQuery({
    queryKey: queryKeys.endpointIdentity(endpointId, query),
    queryFn: ({ signal }) => api.endpointIdentity(endpointId, query, signal),
    enabled: !!endpointId && enabled,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
}

export function useInventoryDetail(endpointId: string) {
  return useQuery({
    queryKey: ['inventory-detail', endpointId],
    queryFn: ({ signal }) => api.inventoryDetail(endpointId, signal),
    enabled: !!endpointId,
    staleTime: 30_000,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
}

export function useEndpointObservations(
  endpointId: string,
  query: import('./types').EndpointObservationQuery,
  enabled = true,
) {
  return useQuery({
    queryKey: ['endpoint-observations', endpointId, query],
    queryFn: ({ signal }) => api.endpointObservations(endpointId, query, signal),
    enabled: enabled && !!endpointId,
    staleTime: 30_000,
    placeholderData: (previous, previousQuery) => {
      const old = previousQuery?.queryKey[2] as
        import('./types').EndpointObservationQuery | undefined
      return previousQuery?.queryKey[1] === endpointId &&
        old &&
        ['kind', 'value', 'source', 'start', 'end'].every(
          (key) => old[key as keyof typeof old] === query[key as keyof typeof query],
        )
        ? previous
        : undefined
    },
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
}

export function useIpDevices(ip: string, query: DeviceQuery = { window: '1h' }, enabled = true) {
  return useQuery({
    queryKey: queryKeys.ipDevices(ip, query),
    queryFn: ({ signal }) => api.ipDevices(ip, query, signal),
    enabled: !!ip && enabled,
  })
}

export function useIpEvents(ip: string, limit = 20, enabled = true) {
  return useQuery({
    queryKey: queryKeys.ipEvents(ip, limit),
    queryFn: ({ signal }) => api.ipEvents(ip, limit, signal),
    enabled: !!ip && enabled,
  })
}

export function useEvents(query: EventQuery, enabled = true) {
  return usePagedQuery(query, queryKeys.events, api.events, enabled)
}

export function useEventsCount(query: EventQuery, enabled = false) {
  return useQuery({
    queryKey: queryKeys.eventsCount(query),
    queryFn: ({ signal }) => api.eventsCount(query, signal),
    enabled,
  })
}

export function useEvent(eventId: string) {
  return useQuery({
    queryKey: queryKeys.event(eventId),
    queryFn: ({ signal }) => api.event(eventId, signal),
    enabled: !!eventId,
  })
}

export function useIngestStatus(enabled = true) {
  return useQuery({
    queryKey: queryKeys.ingestStatus,
    queryFn: ({ signal }) => api.ingestStatus(signal),
    enabled,
  })
}

export function useIngestRuns(query: ListQuery = { limit: 20 }) {
  return usePagedQuery(query, queryKeys.ingestRuns, api.ingestRuns)
}

export function useIngestDiagnostics(query: ListQuery = { limit: 20 }, enabled = true) {
  return usePagedQuery(query, queryKeys.ingestDiagnostics, api.ingestDiagnostics, enabled)
}

export function useIngestEventTypes(enabled = true) {
  return useQuery({
    queryKey: queryKeys.ingestEventTypes,
    queryFn: ({ signal }) => api.ingestEventTypes(signal),
    enabled,
  })
}

export function useIngestErrors(query: ListQuery = { limit: 20 }, enabled = true) {
  return usePagedQuery(query, queryKeys.ingestErrors, api.ingestErrors, enabled)
}

export function useCreateLabel() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (payload: CreateLabelRequest) => api.createLabel(payload),
    onSuccess: (_, variables) => {
      void client.invalidateQueries({ queryKey: ['audit-logs'] })
      void client.invalidateQueries({ queryKey: ['overview'] })
      void client.invalidateQueries({ queryKey: ['risks'] })
      void client.invalidateQueries({ queryKey: ['proxy-reviews'] })
      if (variables.target_type === 'ip') {
        void client.invalidateQueries({
          queryKey: queryKeys.ipRisk(variables.target_id),
        })
      }
    },
  })
}

export function useAuditLogs(query: ListQuery = { limit: 20 }) {
  return usePagedQuery(query, queryKeys.auditLogs, api.auditLogs)
}

export function useAuditLog(auditId: string) {
  return useQuery({
    queryKey: queryKeys.auditLog(auditId),
    queryFn: ({ signal }) => api.auditLog(auditId, signal),
    enabled: !!auditId,
  })
}

export function useIngestDiagnostic(diagnosticId: string) {
  return useQuery({
    queryKey: queryKeys.ingestDiagnostic(diagnosticId),
    queryFn: ({ signal }) => api.ingestDiagnostic(diagnosticId, signal),
    enabled: !!diagnosticId,
  })
}

export function useDeviceFingerprintLibrary(enabled = true) {
  return useQuery({
    queryKey: queryKeys.deviceFingerprintLibrary,
    queryFn: ({ signal }) => api.deviceFingerprintLibrary(signal),
    enabled,
  })
}

export function useDeviceRecognitionSummary(enabled = true, window = '15m') {
  return useQuery({
    queryKey: queryKeys.deviceRecognitionSummary(window),
    queryFn: ({ signal }) => api.deviceRecognitionSummary(window, signal),
    enabled,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    // 503 仅做至多 2 次指数退避重试，避免过载期高频打库放大压力。
    retry: (failureCount, error) =>
      error instanceof ApiError && error.status === 503 && failureCount < 2,
    retryDelay: (attempt) => Math.min(1_000 * 2 ** attempt, 4_000),
  })
}

export function useUpdateDeviceFingerprintLibrary() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: api.updateDeviceFingerprintLibrary,
    onSuccess: () => {
      void client.invalidateQueries({
        queryKey: queryKeys.deviceFingerprintLibrary,
      })
      void client.invalidateQueries({ queryKey: ['devices'] })
    },
  })
}

export function useValidateDeviceFingerprintBundle() {
  return useMutation({ mutationFn: api.validateDeviceFingerprintBundle })
}
export function useImportDeviceFingerprintBundle() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: api.importDeviceFingerprintBundle,
    onSuccess: () => {
      void client.invalidateQueries({
        queryKey: queryKeys.deviceFingerprintLibrary,
      })
      void client.invalidateQueries({ queryKey: ['devices'] })
    },
  })
}

export function useReloadRules() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: api.reloadRules,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['audit-logs'] })
    },
  })
}

export function useCases(
  query: ListQuery & {
    status?: string
    assignee_id?: string
    campus_id?: string
    department?: string
    person_type?: string
    ssid?: string
    vlan?: string
    ap?: string
    nas_ip?: string
    window?: string
    include_router_observations?: boolean
  } = {},
) {
  return usePagedQuery(query, queryKeys.cases, api.cases)
}
export function useCase(caseId: string) {
  return useQuery({
    queryKey: queryKeys.caseDetail(caseId),
    queryFn: ({ signal }) => api.caseDetail(caseId, signal),
    enabled: !!caseId,
  })
}
export function useCaseMutation() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: async (request: {
      caseId: string
      operation: 'assign' | 'status' | 'priority' | 'disposition' | 'comment'
      value: string
      reason?: string
    }) => {
      switch (request.operation) {
        case 'assign':
          return api.assignCase(request.caseId, request.value)
        case 'status':
          return api.updateCaseStatus(request.caseId, request.value)
        case 'priority':
          return api.updateCasePriority(request.caseId, request.value)
        case 'disposition':
          return api.resolveCase(request.caseId, request.value, request.reason ?? '人工复核')
        default:
          return api.commentCase(request.caseId, request.value)
      }
    },
    onSuccess: (item) => {
      client.setQueryData(queryKeys.caseDetail(item.case_id), item)
      void client.invalidateQueries({ queryKey: ['case-history', item.case_id] })
      void client.invalidateQueries({ queryKey: queryKeys.caseDetail(item.case_id) })
      void client.invalidateQueries({ queryKey: ['cases'] })
      void client.invalidateQueries({ queryKey: ['overview'] })
    },
  })
}
export function useCasesBatchMutation() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (request: {
      caseIds: string[]
      operation: 'assign' | 'close'
      assigneeId?: string
    }) => api.mutateCasesBatch(request.caseIds, request.operation, request.assigneeId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['cases'] })
      void client.invalidateQueries({ queryKey: ['overview'] })
    },
  })
}
export function useOrganization(enabled = true) {
  return useQuery({
    queryKey: queryKeys.organization,
    queryFn: ({ signal }) => api.organization(signal),
    enabled,
  })
}
export function useOrganizationList<K extends OrganizationKind>(
  kind: K,
  query: ListQuery = {},
  enabled = true,
) {
  return usePagedQuery(
    query,
    (value) => ['organization', kind, value] as const,
    (value, signal) => api.organizationList(kind, value, signal),
    enabled,
  )
}
export function useOrganizationMutation() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (request: { kind: string; payload: Record<string, unknown> }) =>
      api.saveOrganization(request.kind, request.payload),
    onSuccess: () => void client.invalidateQueries({ queryKey: queryKeys.organization }),
  })
}
export function useActionConnectors(enabled = true, manual = false) {
  return useQuery({
    queryKey: queryKeys.actionConnectors,
    queryFn: ({ signal }) => api.actionConnectors(signal),
    enabled,
    refetchInterval: manual ? false : undefined,
    refetchOnWindowFocus: manual ? false : undefined,
    refetchOnReconnect: manual ? false : undefined,
    retry: manual ? false : undefined,
  })
}
export function useActions(query: ListQuery = {}) {
  return usePagedQuery(query, queryKeys.actions, api.actions)
}
export function useActionMutation() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (request: {
      payload: {
        case_id?: string
        connector_id: string
        action_type: string
        ip: string
        campus_id?: string
        duration_seconds?: number
      }
      idempotencyKey: string
    }) => api.executeAction(request.payload, request.idempotencyKey),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['actions'] }),
  })
}
export function useUsers(query: ListQuery = {}) {
  return usePagedQuery(query, (value) => [...queryKeys.users, value] as const, api.users)
}
export function useUserMutation() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (request: {
      userId?: string
      operation?: 'profile' | 'password' | 'disable' | 'enable'
      payload: import('./types').UserMutation
    }) =>
      request.userId && request.operation
        ? api.updateUser(request.userId, request.operation, request.payload)
        : api.createUser(request.payload),
    onSuccess: () => void client.invalidateQueries({ queryKey: queryKeys.users }),
  })
}
export function useCampusExceptions(query: ListQuery = {}) {
  return usePagedQuery(
    query,
    (value) => [...queryKeys.campusExceptions, value] as const,
    api.campusExceptions,
  )
}
export function useCampusExceptionMutation() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (request: { exceptionId?: string; payload?: import('./types').CampusException }) =>
      request.exceptionId
        ? api.disableCampusException(request.exceptionId)
        : api.createCampusException(request.payload!),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: queryKeys.campusExceptions })
      void client.invalidateQueries({ queryKey: ['risks'] })
      void client.invalidateQueries({ queryKey: ['cases'] })
    },
  })
}

export function useCaseHistory(
  caseId: string,
  kind: CaseHistoryKind,
  enabled: boolean,
  cursor = '0',
  limit = 20,
) {
  return useQuery({
    queryKey: ['case-history', caseId, kind, cursor, limit],
    queryFn: ({ signal }) => api.caseHistory(caseId, kind, cursor, limit, signal),
    enabled: enabled && !!caseId,
  })
}

export function useAIRelayUsages(query: AIRelayUsageQuery, enabled = true) {
  return usePagedQuery(
    query,
    (value) => [...sharedQueryKeys.aiRelayUsagesPrefix, value],
    api.aiRelayUsages,
    enabled,
  )
}

export function useLicenseStatus(enabled = true) {
  return useQuery({
    queryKey: ['license-status'],
    queryFn: ({ signal }) => api.licenseStatus(signal),
    enabled,
    staleTime: 60_000,
    retry: false,
  })
}

export function useActivateLicense() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (licenseCode: string) => api.activateLicense(licenseCode),
    onSuccess: (next) => {
      client.setQueryData(['license-status'], next)
      if (next.valid && !next.blocked) {
        void client.invalidateQueries()
      } else {
        void client.invalidateQueries({ queryKey: ['license-status'] })
      }
    },
  })
}

export function useSyncLicenseOnline() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: () => api.syncLicenseOnline(),
    onSuccess: (next) => {
      client.setQueryData(['license-status'], next)
      if (next.valid && !next.blocked) {
        void client.invalidateQueries()
      } else {
        void client.invalidateQueries({ queryKey: ['license-status'] })
      }
    },
  })
}

export function useBehaviorAnomaliesOverview(enabled = true) {
  return useQuery({
    queryKey: ['behavior-anomalies', 'overview'],
    queryFn: ({ signal }) => api.behaviorAnomaliesOverview(signal),
    enabled,
  })
}

export function useBehaviorAnomaliesList(
  query: import('./types').BehaviorAnomalyListQuery,
  enabled = true,
) {
  return useQuery({
    queryKey: ['behavior-anomalies', 'list', query],
    queryFn: ({ signal }) => api.behaviorAnomaliesList(query, signal),
    enabled,
    placeholderData: keepPreviousData,
  })
}

export function useBehaviorAnomalyRules(enabled = true) {
  return useQuery({
    queryKey: ['behavior-anomalies', 'rules'],
    queryFn: ({ signal }) => api.behaviorAnomalyRules(signal),
    enabled,
  })
}

export function useTriggerBehaviorAnomalyScan() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: () => api.triggerBehaviorAnomalyScan(),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['behavior-anomalies'] })
    },
  })
}

export function useReviewBehaviorAnomalyFinding() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (payload: {
      findingId: string
      status: import('./types').BehaviorAnomalyFinding['status']
      note?: string
      add_whitelist?: boolean
      whitelist_value?: string
      whitelist_type?: string
    }) =>
      api.reviewBehaviorAnomalyFinding(payload.findingId, {
        status: payload.status,
        note: payload.note,
        add_whitelist: payload.add_whitelist,
        whitelist_value: payload.whitelist_value,
        whitelist_type: payload.whitelist_type,
      }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['behavior-anomalies'] })
    },
  })
}

export function useUpdateBehaviorAnomalyConfig() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (config: import('./types').BehaviorAnomalyConfig) =>
      api.updateBehaviorAnomalyConfig(config),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['behavior-anomalies'] })
    },
  })
}

export function useImportBehaviorAnomalyRules() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (payload: {
      rule_type: 'intel_domain' | 'high_risk_port' | 'whitelist_domain' | 'whitelist_ip'
      category?: string
      severity?: string
      label?: string
      lines: string
    }) => api.importBehaviorAnomalyRules(payload),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['behavior-anomalies'] })
    },
  })
}

export function useDeleteBehaviorAnomalyRule() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (ruleId: string) => api.deleteBehaviorAnomalyRule(ruleId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['behavior-anomalies'] })
    },
  })
}

export function useApiTokens(enabled = true) {
  return useQuery({
    queryKey: ['api-tokens'],
    queryFn: ({ signal }) => api.apiTokens(signal),
    enabled,
  })
}

export function useApiTokenCallLogs(tokenId?: string, enabled = true) {
  return useQuery({
    queryKey: ['api-token-call-logs', tokenId ?? 'all'],
    queryFn: ({ signal }) =>
      api.apiTokenCallLogs({ token_id: tokenId || undefined, limit: 100 }, signal),
    enabled,
  })
}

export function useCreateApiToken() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (payload: import('./types').APITokenCreateRequest) => api.createApiToken(payload),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['api-tokens'] })
    },
  })
}

export function useRevokeApiToken() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (tokenId: string) => api.revokeApiToken(tokenId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['api-tokens'] })
    },
  })
}

export function useDeleteApiToken() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (tokenId: string) => api.deleteApiToken(tokenId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['api-tokens'] })
    },
  })
}
