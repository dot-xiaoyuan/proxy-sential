import type {
  FourKSyncResult,
  IdentityBridge,
  IdentityBridgeRunPage,
  ManagedIdentityConfiguration,
  ManagedIdentitySource,
  SRun4KIntegration,
  SRun4KIntegrationRequest,
  SRun4KSyncResult,
  SRun4KTestResult,
} from './types'
import {
  awaitOperationTask,
  clearOperationTasks,
  isOperationTask,
  type OperationTask,
} from './operationTasks'
import type {
  InventoryDetail,
  EndpointObservationPage,
  EndpointObservationQuery,
  FourKDatabaseConfig,
  FourKDatabaseResponse,
  FourKAuthorizationCheck,
  CaseHistoryKind,
  CaseHistoryResponse,
  NativeObservationPage,
  ActivityOverview,
  ActivityOverviewQuery,
  ActivityReport,
  AccountIdentityProfile,
  AuditLog,
  AuditLogListResponse,
  CreateLabelRequest,
  DpiFlowDetail,
  DpiFlowListResponse,
  DpiOverview,
  DpiProtocolFlowItem,
  DpiTrendPoint,
  DeviceConflict,
  DeviceInventoryListResponse,
  DeviceInventoryMetadataResponse,
  DeviceListResponse,
  DeviceQuery,
  DeviceSignal,
  Evidence,
  EventListResponse,
  EventCountResponse,
  StreamBodyRef,
  StreamEventIndexPage,
  StreamEventIndexQuery,
  IpTrafficObservationPage,
  IpTrafficObservationQuery,
  AIRelayUsagePage,
  AIRelayUsageQuery,
  APITokenCallLogListResponse,
  APITokenCreateRequest,
  APITokenCreateResponse,
  APITokenListResponse,
  APITokenRecord,
  OpenAccountRouterStatusResponse,
  OpenIPRouterStatusResponse,
  OpenRouterListResponse,
  EventQuery,
  EvidenceQuery,
  EventTypeCount,
  FingerprintConflictItem,
  IngestDiagnostic,
  IngestStatus,
  IngestDiagnosticListResponse,
  IpDeviceInventory,
  IpActivityProfile,
  EndpointIdentityProfile,
  IdentityQuery,
  Label,
  NormalizedEventSummary,
  ObservedDevice,
  OnlineAccountListResponse,
  OnlineAccountQuery,
  OnlineIPListResponse,
  OnlineIPQuery,
  Overview,
  SystemStatus,
  ProxyReviewQuery,
  ProxyReviewResponse,
  RiskListResponse,
  StreamRiskCutoverResponse,
  StreamRiskCurrentPage,
  StreamRiskCurrentQuery,
  RiskQuery,
  RiskSnapshot,
  RuleReloadResult,
  LicenseStatus,
  BehaviorAnomalyOverview,
  BehaviorAnomalyListQuery,
  BehaviorAnomalyListResponse,
  BehaviorAnomalyRun,
  BehaviorAnomalyFinding,
  BehaviorAnomalyRulesResponse,
  BehaviorAnomalyConfig,
  Session,
  ShadowRunListResponse,
  ListQuery,
  DeviceFingerprintLibraryStatus,
  DeviceFingerprintBundleManifest,
  ProxyReviewCase,
  LoginRequest,
  RiskCase,
  RiskCaseListResponse,
  Organization,
  OrganizationKind,
  OrganizationListResponse,
  ActionConnector,
  EnforcementAction,
  Page,
  LocalUser,
  UserMutation,
  CampusException,
  DeviceRecognitionSummary,
  RouterAssessmentPage,
  RouterObservationDetail,
  RouterObservationQuery,
} from './types'

export class ApiError extends Error {
  status: number
  code?: string
  rawBody?: string
  constructor(status: number, message: string, code?: string, rawBody?: string) {
    super(message)
    this.status = status
    this.code = code
    this.rawBody = rawBody
  }
}

const ERROR_CODE_LABELS: Record<string, string> = {
  read_audit_logs_failed: '操作日志查询超时或暂不可用，请稍后重试',
  authentication_required: '登录状态已失效或凭证无效，请重新登录',
  permission_denied: '当前账号无权执行该操作',
  rate_limited: '请求过于频繁，请稍后再试',
  read_only: '当前处于只读模式，写操作已禁用',
}

/** 从后端 JSON 错误响应中提取可读消息，避免直接将原始 JSON 字符串暴露给用户。 */
function parseApiErrorBody(status: number, text: string): { message: string; code?: string } {
  const trimmed = text.trim()
  if (!trimmed) {
    return { message: status === 503 ? '服务暂时繁忙或查询超时，请稍后重试' : `请求失败（HTTP ${status}）` }
  }
  try {
    const parsed: unknown = JSON.parse(trimmed)
    if (parsed && typeof parsed === 'object') {
      const obj = parsed as {
        code?: unknown
        message?: unknown
        error?: { code?: unknown; message?: unknown } | string
      }
      const nested = obj.error && typeof obj.error === 'object' ? obj.error : undefined
      const code =
        typeof obj.code === 'string'
          ? obj.code
          : typeof nested?.code === 'string'
            ? nested.code
            : undefined
      const rawMsg =
        typeof obj.message === 'string'
          ? obj.message
          : typeof nested?.message === 'string'
            ? nested.message
            : typeof obj.error === 'string'
              ? obj.error
              : ''
      if (code && ERROR_CODE_LABELS[code]) {
        return { message: ERROR_CODE_LABELS[code], code }
      }
      const normalizedMsg = rawMsg.trim()
      if (
        normalizedMsg === 'internal storage or service error' ||
        normalizedMsg.includes('context deadline exceeded')
      ) {
        return { message: '服务查询超时或存储繁忙，请稍后重试', code }
      }
      if (normalizedMsg) {
        return { message: normalizedMsg, code }
      }
      if (code) {
        return { message: `请求失败（${code}）`, code }
      }
    }
  } catch {
    // 非 JSON 响应沿用纯文本内容。
  }
  return { message: trimmed }
}

// The stream/event-bus discovery read path deliberately omits the legacy
// indexed count and page-position endpoints. Callers can render a neutral
// capability note instead of a failure alert for this specific 409.
export function isDiscoveryReadPathUnsupported(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    error.status === 409 &&
    /"(metadata|position)_read_path"/.test(error.rawBody || error.message)
  )
}

let csrfToken = ''

const sessionEndpoints = new Set(['/session', '/auth/login', '/auth/logout'])
let unauthorizedHandler: (() => void) | undefined
let licenseBlockedHandler: (() => void) | undefined

export function setUnauthorizedHandler(handler: () => void) {
  unauthorizedHandler = handler
}

export function setLicenseBlockedHandler(handler: () => void) {
  licenseBlockedHandler = handler
}

export function getApiBase(): string {
  const envBase = import.meta.env.VITE_API_BASE
  if (envBase) {
    return envBase.replace(/\/+$/, '')
  }
  return '/api/v1'
}

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000

function combineAbortSignals(
  externalSignal?: AbortSignal | null,
  timeoutMs?: number,
): { signal: AbortSignal | undefined; cleanup: () => void } {
  const effectiveTimeout = timeoutMs === undefined ? DEFAULT_REQUEST_TIMEOUT_MS : timeoutMs
  if (!effectiveTimeout || effectiveTimeout <= 0) {
    return { signal: externalSignal ?? undefined, cleanup: () => {} }
  }
  const controller = new AbortController()
  const onExternalAbort = () => controller.abort(externalSignal?.reason)
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason)
      return { signal: controller.signal, cleanup: () => {} }
    }
    externalSignal.addEventListener('abort', onExternalAbort, { once: true })
  }
  const timer = globalThis.setTimeout(
    () => controller.abort(new DOMException('Request timeout', 'TimeoutError')),
    effectiveTimeout,
  )
  return {
    signal: controller.signal,
    cleanup: () => {
      globalThis.clearTimeout(timer)
      externalSignal?.removeEventListener('abort', onExternalAbort)
    },
  }
}

export async function requestBlob(
  path: string,
  init?: RequestInit & { timeoutMs?: number },
): Promise<Blob> {
  const baseUrl = getApiBase()
  const cleanPath = path.startsWith('/') ? path : `/${path}`
  const headers = new Headers(init?.headers)
  if (init?.method && init.method !== 'GET' && csrfToken) headers.set('X-CSRF-Token', csrfToken)
  const { timeoutMs, signal: externalSignal, ...fetchInit } = init ?? {}
  const { signal, cleanup } = combineAbortSignals(externalSignal, timeoutMs ?? 120_000)
  try {
    const response = await fetch(`${baseUrl}${cleanPath}`, {
      credentials: 'include',
      ...fetchInit,
      signal,
      headers,
    })
    if (!response.ok) {
      if (response.status === 401 && !sessionEndpoints.has(cleanPath.split('?')[0])) {
        csrfToken = ''
        clearOperationTasks()
        unauthorizedHandler?.()
      } else if (response.status === 402) {
        licenseBlockedHandler?.()
      }
      const text = await response.text()
      const parsed = parseApiErrorBody(response.status, text)
      throw new ApiError(response.status, parsed.message, parsed.code, text)
    }
    return await response.blob()
  } finally {
    cleanup()
  }
}

export async function request<T>(
  path: string,
  init?: RequestInit & { deferTaskPolling?: boolean; timeoutMs?: number },
): Promise<T> {
  const baseUrl = getApiBase()
  const cleanPath = path.startsWith('/') ? path : `/${path}`
  const headers = new Headers(init?.headers)
  if (!(init?.body instanceof FormData) && !headers.has('content-type'))
    headers.set('content-type', 'application/json')
  if (init?.method && init.method !== 'GET' && csrfToken) headers.set('X-CSRF-Token', csrfToken)
  const { deferTaskPolling, timeoutMs, signal: externalSignal, ...fetchInit } = init ?? {}
  const { signal, cleanup } = combineAbortSignals(externalSignal, timeoutMs)
  let response: Response
  let payload: unknown
  try {
    response = await fetch(`${baseUrl}${cleanPath}`, {
      credentials: 'include',
      ...fetchInit,
      signal,
      headers,
    })

    if (!response.ok) {
      if (response.status === 401 && !sessionEndpoints.has(cleanPath.split('?')[0])) {
        csrfToken = ''
        clearOperationTasks()
        unauthorizedHandler?.()
      } else if (response.status === 402) {
        licenseBlockedHandler?.()
      }
      const text = await response.text()
      const parsed = parseApiErrorBody(response.status, text)
      throw new ApiError(response.status, parsed.message, parsed.code, text)
    }

    if (response.status === 204) return undefined as T

    payload = await response.json()
  } finally {
    // 覆盖响应头与响应体读取全流程，解析完成后再释放超时计时器。
    cleanup()
  }

  if (response.status === 202 && !deferTaskPolling && isOperationTask(payload)) {
    const task = await awaitOperationTask(
      payload,
      (id) => request<OperationTask>(`/tasks/${encodeURIComponent(id)}`, { signal: externalSignal }),
      externalSignal ?? undefined,
    )
    if (task.status !== 'completed')
      throw new ApiError(
        task.response_status || 409,
        task.result ? JSON.stringify(task.result) : task.error || '任务已取消',
      )
    return task.result as T
  }
  return payload as T
}

function search(params: Record<string, string | number | boolean | undefined>) {
  const query = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') {
      query.set(key, String(value))
    }
  }
  const text = query.toString()
  return text ? `?${text}` : ''
}

export const api = {
  session: async (signal?: AbortSignal) => {
    const session = await request<Session>('/session', { signal })
    csrfToken = session.csrf_token ?? ''
    return session
  },
  login: async (payload: LoginRequest) => {
    const session = await request<Session>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
    csrfToken = session.csrf_token ?? ''
    return session
  },
  logout: async () => {
    await request<void>('/auth/logout', { method: 'POST' })
    csrfToken = ''
    clearOperationTasks()
  },
  overview: (query: ActivityOverviewQuery = {}, signal?: AbortSignal) =>
    request<Overview>(`/overview${search(query)}`, { signal }),
  systemStatus: (signal?: AbortSignal) => request<SystemStatus>('/system/status', { signal }),
  activityOverview: (query: ActivityOverviewQuery, signal?: AbortSignal) =>
    request<ActivityOverview>(`/activity/overview${search(query)}`, { signal }),
  activityReport: (
    query: ActivityOverviewQuery & { dimension: string; limit?: number },
    signal?: AbortSignal,
  ) => request<ActivityReport>(`/activity/reports${search(query)}`, { signal }),
  proxyReviews: (query: ProxyReviewQuery, signal?: AbortSignal) =>
    request<ProxyReviewResponse>(`/proxy-reviews${search(query)}`, { signal }),
  proxyReview: (caseId: string, window: '24h' | '7d', signal?: AbortSignal) =>
    request<ProxyReviewCase>(`/proxy-reviews/${encodeURIComponent(caseId)}${search({ window })}`, {
      signal,
    }),
  dpiOverview: (query: ActivityOverviewQuery, signal?: AbortSignal) =>
    request<DpiOverview>(`/dpi/overview${search(query)}`, { signal }),
  dpiTrends: (query: ActivityOverviewQuery, signal?: AbortSignal) =>
    request<{ points: DpiTrendPoint[] }>(`/dpi/trends${search(query)}`, { signal }),
  dpiProtocolFlows: (query: ActivityOverviewQuery, signal?: AbortSignal) =>
    request<{ items: DpiProtocolFlowItem[] }>(`/dpi/protocol-flows${search(query)}`, { signal }),
  dpiFingerprintConflicts: (query: ActivityOverviewQuery, signal?: AbortSignal) =>
    request<{ items: FingerprintConflictItem[] }>(`/dpi/fingerprint-conflicts${search(query)}`, {
      signal,
    }),
  dpiFlows: (query: EventQuery, signal?: AbortSignal) =>
    request<DpiFlowListResponse>(`/dpi/flows${search(query)}`, { signal }),
  dpiFlowsCount: (query: EventQuery, signal?: AbortSignal) =>
    request<EventCountResponse>(`/dpi/flows/count${search(query)}`, { signal }),
  dpiIpFlows: (ip: string, query: EventQuery, signal?: AbortSignal) =>
    request<DpiFlowListResponse>(`/dpi/ips/${encodeURIComponent(ip)}/flows${search(query)}`, {
      signal,
    }),
  dpiFlow: (flowId: string, signal?: AbortSignal) =>
    request<DpiFlowDetail>(`/dpi/flows/${encodeURIComponent(flowId)}`, { signal }),
  devices: (query: DeviceQuery, signal?: AbortSignal) =>
    request<DeviceListResponse>(`/devices${search(query)}`, { signal }),
  deviceInventory: (query: DeviceQuery, signal?: AbortSignal) =>
    request<DeviceInventoryListResponse>(`/device-inventory${search(query)}`, { signal }),
  onlineIPs: (query: OnlineIPQuery, signal?: AbortSignal) =>
    request<OnlineIPListResponse>(`/online-ips${search(query)}`, { signal }),
  onlineAccounts: (query: OnlineAccountQuery, signal?: AbortSignal) =>
    request<OnlineAccountListResponse>(`/online-accounts${search(query)}`, { signal }),
  inventoryDetail: (id: string, signal?: AbortSignal) =>
    request<InventoryDetail>(`/device-inventory/${encodeURIComponent(id)}`, { signal }),
  endpointObservations: (id: string, query: EndpointObservationQuery, signal?: AbortSignal) =>
    request<EndpointObservationPage>(
      `/endpoints/${encodeURIComponent(id)}/observations${search(query)}`,
      { signal },
    ),
  deviceInventoryMetadata: (query: DeviceQuery, signal?: AbortSignal) =>
    request<DeviceInventoryMetadataResponse>(`/device-inventory/metadata${search(query)}`, {
      signal,
    }),
  deviceRecognitionSummary: (window?: string, signal?: AbortSignal) =>
    request<DeviceRecognitionSummary>(
      window
        ? `/device-recognition/summary?window=${encodeURIComponent(window)}`
        : '/device-recognition/summary',
      { signal },
    ),
  routerObservations: (query: RouterObservationQuery = {}, signal?: AbortSignal) =>
    request<RouterAssessmentPage>(`/router-observations${search(query)}`, { signal }),
  routerObservation: (assessmentId: string, signal?: AbortSignal) =>
    request<RouterObservationDetail>(`/router-observations/${encodeURIComponent(assessmentId)}`, {
      signal,
    }),
  device: (deviceId: string, query: DeviceQuery, signal?: AbortSignal) =>
    request<ObservedDevice>(`/devices/${encodeURIComponent(deviceId)}${search(query)}`, { signal }),
  deviceSignals: (query: DeviceQuery, signal?: AbortSignal) =>
    request<{ items: DeviceSignal[] }>(`/device-signals${search(query)}`, { signal }),
  deviceFingerprintConflicts: (query: DeviceQuery, signal?: AbortSignal) =>
    request<{ items: DeviceConflict[] }>(`/device-fingerprint-conflicts${search(query)}`, {
      signal,
    }),
  risks: (query: RiskQuery, signal?: AbortSignal) =>
    request<RiskListResponse>(`/risks${search(query)}`, { signal }),
  streamRiskCutover: (signal?: AbortSignal) =>
    request<StreamRiskCutoverResponse>('/risks/stream-cutover', { signal }),
  streamRiskCurrent: (query: StreamRiskCurrentQuery, signal?: AbortSignal) =>
    request<StreamRiskCurrentPage>(`/risks/stream-current${search(query)}`, { signal }),
  streamRiskEvidence: (
    subjectType: 'ip' | 'account',
    subjectId: string,
    evidenceId: string,
    signal?: AbortSignal,
  ) =>
    request<Evidence>(
      `/risks/stream-evidence${search({ subject_type: subjectType, subject_id: subjectId, evidence_id: evidenceId })}`,
      { signal },
    ),
  ipRisk: (ip: string, signal?: AbortSignal) =>
    request<RiskSnapshot>(`/ips/${encodeURIComponent(ip)}/risk`, { signal }),
  ipEvidence: (ip: string, query: EvidenceQuery = {}, signal?: AbortSignal) =>
    request<{ evidence: Evidence[] }>(`/ips/${encodeURIComponent(ip)}/evidence${search(query)}`, {
      signal,
    }),
  ipActivity: (ip: string, limit = 50, signal?: AbortSignal) =>
    request<IpActivityProfile>(`/ips/${encodeURIComponent(ip)}/activity${search({ limit })}`, {
      signal,
    }),
  ipDevices: (ip: string, query: DeviceQuery = {}, signal?: AbortSignal) =>
    request<IpDeviceInventory>(`/ips/${encodeURIComponent(ip)}/devices${search(query)}`, {
      signal,
    }),
  ipEvents: (ip: string, limit = 50, signal?: AbortSignal) =>
    request<{ events: NormalizedEventSummary[] }>(
      `/ips/${encodeURIComponent(ip)}/events${search({ limit })}`,
      { signal },
    ),
  accountIdentity: (accountId: string, query: IdentityQuery = {}, signal?: AbortSignal) =>
    request<AccountIdentityProfile>(
      `/accounts/${encodeURIComponent(accountId)}/identity${search(query)}`,
      { signal },
    ),
  deviceNameEvidence: (endpointId: string, offset = 0, limit = 20, signal?: AbortSignal) =>
    request<{
      items: {
        value: string
        source: string
        kind: string
        event_id?: string
        sensor_id: string
        address?: string
        observed_at: string
        valid_until: string
        attribution: string
      }[]
      total: number
    }>(
      `/endpoints/${encodeURIComponent(endpointId)}/name-evidence?limit=${limit}&offset=${offset}`,
      { signal },
    ),
  updateDeviceName: (endpointId: string, value: string) =>
    request(`/endpoints/${encodeURIComponent(endpointId)}/name-note`, {
      method: 'POST',
      body: JSON.stringify({ value }),
    }),
  endpointIdentity: (endpointId: string, query: IdentityQuery = {}, signal?: AbortSignal) =>
    request<EndpointIdentityProfile>(
      `/endpoints/${encodeURIComponent(endpointId)}/identity${search(query)}`,
      { signal },
    ),
  aiRelayUsages: (query: AIRelayUsageQuery, signal?: AbortSignal) =>
    request<AIRelayUsagePage>(`/ai-relay/usages${search(query)}`, { signal }),
  events: (query: EventQuery, signal?: AbortSignal) =>
    request<EventListResponse>(`/events${search(query)}`, { signal }),
  eventsCount: (query: EventQuery, signal?: AbortSignal) =>
    request<EventCountResponse>(`/events/count${search(query)}`, { signal }),
  streamEventIndex: (query: StreamEventIndexQuery, signal?: AbortSignal) =>
    request<StreamEventIndexPage>(`/events/stream-index${search(query)}`, { signal }),
  ipTrafficObservations: (
    ip: string,
    query: IpTrafficObservationQuery,
    signal?: AbortSignal,
  ) =>
    request<IpTrafficObservationPage>(
      `/ips/${encodeURIComponent(ip)}/traffic-observations${search(query)}`,
      { signal },
    ),
  streamEventBody: (ref: StreamBodyRef, signal?: AbortSignal) =>
    request<NormalizedEventSummary>(`/events/stream-body${search({ ref: JSON.stringify(ref) })}`, {
      signal,
    }),
  event: (eventId: string, signal?: AbortSignal) =>
    request<NormalizedEventSummary>(`/events/${encodeURIComponent(eventId)}`, { signal }),
  ingestStatus: (signal?: AbortSignal) => request<IngestStatus>('/ingest/status', { signal }),
  ingestRuns: (query: ListQuery = {}, signal?: AbortSignal) =>
    request<ShadowRunListResponse>(`/ingest/runs${search(query)}`, { signal }),
  ingestDiagnostics: (query: ListQuery = {}, signal?: AbortSignal) =>
    request<IngestDiagnosticListResponse>(`/ingest/diagnostics${search(query)}`, { signal }),
  ingestDiagnostic: (diagnosticId: string, signal?: AbortSignal) =>
    request<IngestDiagnostic>(`/ingest/diagnostics/${encodeURIComponent(diagnosticId)}`, {
      signal,
    }),
  ingestEventTypes: (signal?: AbortSignal) =>
    request<{ event_types: EventTypeCount[] }>('/ingest/event-types', { signal }),
  ingestErrors: (query: ListQuery = {}, signal?: AbortSignal) =>
    request<IngestDiagnosticListResponse>(`/ingest/errors${search(query)}`, { signal }),
  createLabel: (payload: CreateLabelRequest) =>
    request<Label>('/labels', { method: 'POST', body: JSON.stringify(payload) }),
  auditLogs: (query: ListQuery = {}, signal?: AbortSignal) =>
    request<AuditLogListResponse>(`/audit-logs${search(query)}`, { signal }),
  auditLog: (auditId: string, signal?: AbortSignal) =>
    request<AuditLog>(`/audit-logs/${encodeURIComponent(auditId)}`, { signal }),
  deviceFingerprintLibrary: (signal?: AbortSignal) =>
    request<DeviceFingerprintLibraryStatus>('/device-fingerprint-library', { signal }),
  updateDeviceFingerprintLibrary: () =>
    request<DeviceFingerprintLibraryStatus>('/device-fingerprint-library/update', {
      method: 'POST',
    }),
  validateDeviceFingerprintBundle: (file: File) => {
    const body = new FormData()
    body.append('bundle', file)
    return request<DeviceFingerprintBundleManifest>('/device-fingerprint-library/validate', {
      method: 'POST',
      body,
    })
  },
  importDeviceFingerprintBundle: (file: File) => {
    const body = new FormData()
    body.append('bundle', file)
    return request<DeviceFingerprintLibraryStatus>('/device-fingerprint-library/import', {
      method: 'POST',
      body,
    })
  },
  reloadRules: () => request<RuleReloadResult>('/rules/reload', { method: 'POST' }),
  cases: (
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
    signal?: AbortSignal,
  ) => request<RiskCaseListResponse>(`/cases${search(query)}`, { signal }),
  caseHistory: (
    caseId: string,
    kind: CaseHistoryKind,
    cursor = '0',
    limit = 20,
    signal?: AbortSignal,
  ) =>
    request<CaseHistoryResponse>(
      `/cases/${encodeURIComponent(caseId)}/history/${kind}${search({ limit, cursor })}`,
      { signal },
    ),
  caseDetail: (caseId: string, signal?: AbortSignal) =>
    request<RiskCase>(`/cases/${encodeURIComponent(caseId)}`, { signal }),
  assignCase: (caseId: string, assignee_id: string) =>
    request<RiskCase>(`/cases/${encodeURIComponent(caseId)}/assign`, {
      method: 'POST',
      body: JSON.stringify({ assignee_id }),
    }),
  updateCaseStatus: (caseId: string, status: string) =>
    request<RiskCase>(`/cases/${encodeURIComponent(caseId)}/status`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),
  updateCasePriority: (caseId: string, priority: string) =>
    request<RiskCase>(`/cases/${encodeURIComponent(caseId)}/priority`, {
      method: 'POST',
      body: JSON.stringify({ priority }),
    }),
  resolveCase: (caseId: string, disposition: string, reason: string) =>
    request<RiskCase>(`/cases/${encodeURIComponent(caseId)}/disposition`, {
      method: 'POST',
      body: JSON.stringify({ disposition, reason }),
    }),
  commentCase: (caseId: string, comment: string) =>
    request<RiskCase>(`/cases/${encodeURIComponent(caseId)}/comments`, {
      method: 'POST',
      body: JSON.stringify({ comment }),
    }),
  mutateCasesBatch: (case_ids: string[], operation: 'assign' | 'close', assignee_id?: string) =>
    request<{ items: RiskCase[]; updated: number }>('/cases/batch', {
      method: 'POST',
      body: JSON.stringify({ case_ids, operation, assignee_id }),
    }),
  organization: (signal?: AbortSignal) => request<Organization>('/organization', { signal }),
  organizationList: <K extends OrganizationKind>(
    kind: K,
    query: ListQuery = {},
    signal?: AbortSignal,
  ) => request<OrganizationListResponse<K>>(`/organization${search({ ...query, kind })}`, { signal }),
  saveOrganization: <T>(kind: string, payload: T) =>
    request<T>(`/organization/${kind}`, { method: 'POST', body: JSON.stringify(payload) }),
  actionConnectors: (signal?: AbortSignal) =>
    request<{ items: ActionConnector[]; global_stop: boolean; read_only: boolean }>(
      '/actions/connectors',
      { signal },
    ),
  saveActionConnector: (payload: ActionConnector & { secret?: string }) =>
    request<ActionConnector>('/actions/connectors', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  identitySource: (id: string, signal?: AbortSignal) =>
    request<ManagedIdentitySource>(
      `/actions/connectors/${encodeURIComponent(id)}/identity-source`,
      { signal },
    ),
  saveIdentitySource: (
    id: string,
    value: { configuration: ManagedIdentityConfiguration; config_version: number },
  ) =>
    request<ManagedIdentitySource>(
      `/actions/connectors/${encodeURIComponent(id)}/identity-source`,
      { method: 'PUT', body: JSON.stringify(value) },
    ),
  fourKDatabase: (id: string, signal?: AbortSignal) =>
    request<FourKDatabaseResponse>(`/actions/connectors/${encodeURIComponent(id)}/4k-database`, {
      signal,
    }),
  saveFourKDatabase: (id: string, value: FourKDatabaseConfig) =>
    request<FourKDatabaseResponse>(`/actions/connectors/${encodeURIComponent(id)}/4k-database`, {
      method: 'PUT',
      body: JSON.stringify(value),
    }),
  checkFourKDatabase: (id: string) =>
    request<FourKAuthorizationCheck>(`/actions/connectors/${encodeURIComponent(id)}/4k-database`, {
      method: 'POST',
    }),
  syncFourK: (id: string, source = 'srun-office') =>
    request<FourKSyncResult>(`/actions/connectors/${encodeURIComponent(id)}/4k-sync`, {
      method: 'POST',
      body: JSON.stringify({ source }),
    }),
  srun4KIntegrations: (signal?: AbortSignal) =>
    request<{ items: SRun4KIntegration[] }>('/integrations/srun4k', { signal }),
  srun4KIntegration: (id: string, signal?: AbortSignal) =>
    request<SRun4KIntegration>(`/integrations/srun4k/${encodeURIComponent(id)}`, { signal }),
  createSRun4KIntegration: (value: SRun4KIntegrationRequest) =>
    request<SRun4KIntegration>('/integrations/srun4k', {
      method: 'POST',
      body: JSON.stringify(value),
    }),
  updateSRun4KIntegration: (id: string, value: SRun4KIntegrationRequest) =>
    request<SRun4KIntegration>(`/integrations/srun4k/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(value),
    }),
  testSRun4KIntegration: (id: string) =>
    request<SRun4KTestResult>(`/integrations/srun4k/${encodeURIComponent(id)}/test`, {
      method: 'POST',
    }),
  refreshSRun4KAuthorization: (id: string) =>
    request<SRun4KIntegration>(`/integrations/srun4k/${encodeURIComponent(id)}/authorization`, {
      method: 'POST',
    }),
  syncSRun4KIntegration: (id: string) =>
    request<SRun4KSyncResult>(`/integrations/srun4k/${encodeURIComponent(id)}/sync`, {
      method: 'POST',
    }),
  identityBridge: (signal?: AbortSignal) =>
    request<IdentityBridge>('/integrations/identity/bridge', { signal }),
  clearIdentityBridgeQuarantine: () =>
    request<{ cleared: number; quarantine_queue: number }>(
      '/integrations/identity/bridge/quarantine/clear',
      { method: 'POST' },
    ),
  updateIdentityBridge: (host: string) =>
    request<{ bridge_id: string; host: string; config_version: number; state: string }>(
      '/integrations/identity/bridge',
      { method: 'PUT', body: JSON.stringify({ host }) },
    ),
  identityBridgeRuns: (
    query: { kind?: string; status?: string; limit?: number; cursor?: string } = {},
    signal?: AbortSignal,
  ) =>
    request<IdentityBridgeRunPage>(`/integrations/identity/bridge/runs${search(query)}`, {
      signal,
    }),
  testActionConnector: (connectorId: string) =>
    request<{
      connector_id: string
      reachable: boolean
      checked_at: string
      identity_verified?: boolean
    }>(`/actions/connectors/${encodeURIComponent(connectorId)}/test`, { method: 'POST' }),
  actions: (query: ListQuery = {}, signal?: AbortSignal) =>
    request<{ items: EnforcementAction[]; page: Page }>(`/actions${search(query)}`, { signal }),
  executeAction: (
    payload: {
      case_id?: string
      connector_id: string
      action_type: string
      ip: string
      campus_id?: string
      duration_seconds?: number
    },
    idempotencyKey: string,
  ) =>
    request<EnforcementAction>('/actions/execute', {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
      body: JSON.stringify(payload),
    }),
  nativeObservations: (actionId: string, before?: string, signal?: AbortSignal) =>
    request<NativeObservationPage>(
      `/actions/${encodeURIComponent(actionId)}/native-observations?limit=50${before ? `&before=${encodeURIComponent(before)}` : ''}`,
      { signal },
    ),
  revokeAction: (actionId: string) =>
    request<EnforcementAction>(`/actions/${encodeURIComponent(actionId)}/revoke`, {
      method: 'POST',
    }),
  emergencyStop: (enabled: boolean) =>
    request<{ global_stop: boolean }>('/actions/emergency-stop', {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    }),
  users: (query: ListQuery = {}, signal?: AbortSignal) =>
    request<{ items: LocalUser[]; page: Page }>(`/users${search(query)}`, { signal }),
  createUser: (payload: UserMutation) =>
    request<LocalUser>('/users', { method: 'POST', body: JSON.stringify(payload) }),
  updateUser: (
    userId: string,
    operation: 'profile' | 'password' | 'disable' | 'enable',
    payload: UserMutation = {},
  ) =>
    request<LocalUser>(`/users/${encodeURIComponent(userId)}/${operation}`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  campusExceptions: (query: ListQuery = {}, signal?: AbortSignal) =>
    request<{ items: CampusException[]; page: Page }>(`/campus-exceptions${search(query)}`, {
      signal,
    }),
  createCampusException: (payload: CampusException) =>
    request<CampusException>('/campus-exceptions', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  disableCampusException: (exceptionId: string) =>
    request<CampusException>(`/campus-exceptions/${encodeURIComponent(exceptionId)}/disable`, {
      method: 'POST',
      body: '{}',
    }),
  licenseStatus: (signal?: AbortSignal) => request<LicenseStatus>('/license', { signal }),
  activateLicense: (licenseCode: string) =>
    request<LicenseStatus>('/license/activate', {
      method: 'POST',
      body: JSON.stringify({ license_code: licenseCode }),
    }),
  syncLicenseOnline: () =>
    request<LicenseStatus>('/license/sync', {
      method: 'POST',
      body: '{}',
    }),
  apiTokens: (signal?: AbortSignal) => request<APITokenListResponse>('/api-tokens', { signal }),
  apiTokenCallLogs: (
    query: { token_id?: string; limit?: number } = {},
    signal?: AbortSignal,
  ) => request<APITokenCallLogListResponse>(`/api-tokens/logs${search(query)}`, { signal }),
  createApiToken: (payload: APITokenCreateRequest) =>
    request<APITokenCreateResponse>('/api-tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeApiToken: (tokenId: string) =>
    request<APITokenRecord>(`/api-tokens/${encodeURIComponent(tokenId)}/revoke`, {
      method: 'POST',
      body: '{}',
    }),
  deleteApiToken: (tokenId: string) =>
    request<{ deleted: boolean; token_id: string }>(`/api-tokens/${encodeURIComponent(tokenId)}`, {
      method: 'DELETE',
    }),
  openRouterStatusByIP: (
    ip: string,
    days = 7,
    includeHistory = true,
    signal?: AbortSignal,
  ) =>
    request<OpenIPRouterStatusResponse>(
      `/open/router-status/by-ip${search({ ip, days, include_history: includeHistory })}`,
      { signal },
    ),
  openRouterStatusByAccount: (
    accountId: string,
    days = 7,
    includeHistory = true,
    signal?: AbortSignal,
  ) =>
    request<OpenAccountRouterStatusResponse>(
      `/open/router-status/by-account${search({ account_id: accountId, days, include_history: includeHistory })}`,
      { signal },
    ),
  openRouters: (
    query: {
      verdict?: 'all' | 'confirmed' | 'suspected'
      category?: 'all' | 'router' | 'shared_proxy'
      online_only?: boolean
      days?: number
      q?: string
      page?: number
      limit?: number
    } = {},
    signal?: AbortSignal,
  ) => request<OpenRouterListResponse>(`/open/routers${search(query)}`, { signal }),
  behaviorAnomaliesOverview: (signal?: AbortSignal) =>
    request<BehaviorAnomalyOverview>('/behavior-anomalies/overview', { signal }),
  behaviorAnomaliesList: (query: BehaviorAnomalyListQuery = {}, signal?: AbortSignal) =>
    request<BehaviorAnomalyListResponse>(`/behavior-anomalies${search(query)}`, { signal }),
  triggerBehaviorAnomalyScan: () =>
    request<BehaviorAnomalyRun>('/behavior-anomalies/scan', {
      method: 'POST',
      body: '{}',
    }),
  reviewBehaviorAnomalyFinding: (
    findingId: string,
    payload: {
      status: BehaviorAnomalyFinding['status']
      note?: string
      add_whitelist?: boolean
      whitelist_value?: string
      whitelist_type?: string
    },
  ) =>
    request<BehaviorAnomalyFinding>(`/behavior-anomalies/${encodeURIComponent(findingId)}/review`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  behaviorAnomalyRules: (signal?: AbortSignal) =>
    request<BehaviorAnomalyRulesResponse>('/behavior-anomalies/rules', { signal }),
  updateBehaviorAnomalyConfig: (config: BehaviorAnomalyConfig) =>
    request<BehaviorAnomalyConfig>('/behavior-anomalies/config', {
      method: 'PUT',
      body: JSON.stringify(config),
    }),
  importBehaviorAnomalyRules: (payload: {
    rule_type: 'intel_domain' | 'high_risk_port' | 'whitelist_domain' | 'whitelist_ip'
    category?: string
    severity?: string
    label?: string
    lines: string
  }) =>
    request<{ imported: number }>('/behavior-anomalies/rules/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteBehaviorAnomalyRule: (ruleId: string) =>
    request<void>(`/behavior-anomalies/rules/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    }),
}
