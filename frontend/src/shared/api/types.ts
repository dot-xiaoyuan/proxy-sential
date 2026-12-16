import type { components, operations } from './generated'

export type NativeObservationPage = components['schemas']['NativeObservationPage']

export type Permission =
  | 'policies:read'
  | 'policies:manage'
  | 'policies:authorize'
  | components['schemas']['Permission']
  | 'exports:read'
  | 'exports:create'
  | 'cases:read'
  | 'cases:write'
  | 'identity:read'
  | 'organization:read'
  | 'organization:write'
  | 'actions:read'
  | 'actions:execute'
  | 'actions:revoke'
  | 'integrations:write'
  | 'users:manage'
  | 'notifications:read'
  | 'notifications:manage'
export type Role = components['schemas']['Role']
export type Session = Omit<components['schemas']['Session'], 'permissions'> & {
  permissions: Permission[]
  csrf_token?: string
}

export type LoginRequest = components['schemas']['LoginRequest']
export type RiskCase = {
  case_id: string
  subject_type: string
  subject_id: string
  ip?: string
  account_id?: string
  endpoint_id?: string
  campus_id?: string
  department?: string
  person_type?: string
  building_id?: string
  network_zone_id?: string
  ssid?: string
  vlan?: string
  ap?: string
  nas_ip?: string
  auth_session_id?: string
  identity_conflict?: boolean
  identity_blocker?: string
  status: 'new' | 'assigned' | 'investigating' | 'waiting_data' | 'resolved' | 'closed' | 'reopened'
  disposition?:
    | 'confirmed_proxy'
    | 'confirmed_shared_access'
    | 'confirmed_router'
    | 'false_positive'
    | 'benign'
    | 'needs_more_data'
  priority: 'high' | 'medium' | 'low'
  assignee_id?: string
  risk_score: number
  risk_confidence: number
  assessment_level: string
  risk_kind?: 'shared_access' | 'router_observation'
  assessment_current?: boolean
  assessment_updated_at?: string
  assessment_window?: string
  due_at: string
  first_seen: string
  last_seen: string
  created_at: string
  updated_at: string
  comments?: Array<{ comment_id: string; author_id: string; body: string; created_at: string }>
  timeline?: Array<{ event_id: string; actor_id: string; type: string; created_at: string }>
  evidence_snapshot?: ProxyReviewCase
  history_page?: Partial<Record<CaseHistoryKind, Page>>
  evidence_history?: CaseEvidenceSnapshot[]
}
export type CaseHistoryKind = 'evidence' | 'comments' | 'timeline'
export type CaseEvidenceSnapshot = {
  snapshot_id: string
  evidence: ProxyReviewCase
  ruleset_version?: string
  created_at: string
}
export type CaseHistoryRow =
  | CaseEvidenceSnapshot
  | NonNullable<RiskCase['comments']>[number]
  | NonNullable<RiskCase['timeline']>[number]
export type CaseHistoryResponse = { items: CaseHistoryRow[]; page: Page }
export type RiskCaseListResponse = { items: RiskCase[]; page: Page }
export type Organization = {
  campuses: Array<{ campus_id: string; code: string; name: string; enabled: boolean }>
  buildings: Array<{
    building_id: string
    campus_id: string
    code: string
    name: string
    enabled: boolean
  }>
  network_zones: Array<{
    network_zone_id: string
    campus_id: string
    building_id?: string
    name: string
    cidrs: string[]
    ssids: string[]
    vlans: string[]
    enabled: boolean
  }>
  access_points: Array<{
    access_point_id: string
    campus_id: string
    building_id?: string
    network_zone_id?: string
    kind: string
    name: string
    management_ip?: string
    enabled: boolean
  }>
}
export type OrganizationKind = keyof Organization
export type OrganizationListResponse<K extends OrganizationKind = OrganizationKind> = {
  items: Organization[K]
  page: Page
}
export type ActionConnector = {
  certificate_pem?: string
  connector_type?: 'hmac' | 'srun4k'
  connector_id: string
  name: string
  endpoint_url: string
  action_mapping: Record<string, string>
  mode: 'shadow' | 'active'
  enabled: boolean
  shadow_ready: boolean
  circuit_open_until?: string
  consecutive_failures?: number
  shadow_started_at?: string
  shadow_validation_since?: string
  shadow_candidate_count?: number
  shadow_reviewed_count?: number
  shadow_accuracy?: number
  updated_at: string
}
export type FourKSyncResult = components['schemas']['FourKSyncResult']
export type SRun4KCredentials = {
  database_username?: string
  database_password?: string
  redis_password?: string
  northbound_certificate?: string
}
export type SRun4KIntegrationRequest = components['schemas']['SRun4KIntegrationRequest']
export type SRun4KIntegration = components['schemas']['SRun4KIntegration']
export type SRun4KTestResult = {
  connector_id: string
  checked_at: string
  online_total: number
  channels: Record<string, string>
  enforcement_ready: boolean
}
export type SRun4KSyncResult = components['schemas']['SRun4KSyncResult']
export type IdentityBridge = components['schemas']['IdentityBridge']
export type IdentityBridgeRun = components['schemas']['IdentityBridgeRun']
export type IdentityBridgeRunPage = components['schemas']['IdentityBridgeRunPage']
export type EnforcementAction = {
  action_id: string
  idempotency_key: string
  case_id?: string
  connector_id: string
  action_type: string
  subject_id: string
  ip?: string
  account_id?: string
  endpoint_id?: string
  campus_id?: string
  session_id?: string
  ruleset_version?: string
  remote_action_id?: string
  parent_action_id?: string
  retry_count?: number
  next_attempt_at?: string
  cooldown_until?: string
  expires_at?: string
  status: string
  mode: string
  evidence_review_status?:
    'rule_verified' | 'pending_review' | 'insufficient_evidence' | 'unverified'
  evidence_review_reason?: string
  blockers?: string[]
  last_error?: string
  created_at: string
  updated_at: string
  policy_parameters?: {
    decision_id?: string
    episode_id?: string
    policy_id?: string
    policy_revision?: number
    evidence_version?: string
    observation_id?: string
  }
}
export type LocalUser = components['schemas']['LocalUser']
export type UserMutation = components['schemas']['UserMutation']
export type CampusException = components['schemas']['CampusException']
export type RiskLevel = components['schemas']['RiskLevel']
export type RecommendedAction = components['schemas']['RecommendedAction']
export type RiskSnapshot = components['schemas']['RiskSnapshot'] & {
  assessment_level?: RiskLevel
  review_disposition?: string
  automation_eligible?: boolean
  automation_blockers?: string[]
}
export type NegativeEvidence = components['schemas']['NegativeEvidence']
export type RiskListResponse = components['schemas']['RiskListResponse']
export type StreamRiskCutoverResponse = components['schemas']['StreamRiskCutoverResponse']
export type StreamRiskCurrentPage = components['schemas']['StreamRiskCurrentPage']
export type StreamRiskCurrentQuery = {
  subject_type?: 'ip' | 'account'
  level?: RiskLevel
  limit?: number
  cursor?: string
}
export type EventListResponse = components['schemas']['EventListResponse']
export type EventCountResponse = { total: number; queried_at: string }
export type StreamBodyRef = components['schemas']['StreamBodyRef']
export type StreamEventIndexItem = components['schemas']['StreamEventIndexItem']
export type StreamEventIndexPage = components['schemas']['StreamEventIndexPage']
export type IpTrafficObservationPage = components['schemas']['IpTrafficObservationPage']
export type IpTrafficObservationQuery = {
  from: string
  to: string
  source_owner: 'handshake-sidecar' | 'packet-sidecar'
  protocol?: 'handshake' | 'ttl' | 'hop_limit'
  sensor_id?: string
  limit?: number
  cursor?: string
}
export type StreamEventIndexQuery = {
  scope_id: string
  from: string
  to: string
  protocol?: string
  limit?: number
  cursor?: string
}
export type Evidence = components['schemas']['Evidence']
export type NormalizedEventSummary = components['schemas']['NormalizedEventSummary']
export type ActivityCount = components['schemas']['ActivityCount']
export type ActivityReport = components['schemas']['ActivityReport']
export type ActivityAccess = components['schemas']['ActivityAccess']
export type IpActivityProfile = components['schemas']['IpActivityProfile']
export type ActivityIpSummary = components['schemas']['ActivityIpSummary']
export type ActivityOverview = components['schemas']['ActivityOverview']
export type ProxyReviewResponse = components['schemas']['ProxyReviewResponse'] & { page: Page }
export type ProxyReviewCase = components['schemas']['ProxyReviewCase']
export type ProxyRuleMatch = components['schemas']['ProxyRuleMatch']
export type Collector = components['schemas']['Collector']
export type IngestDiagnostic = components['schemas']['IngestDiagnostic']
export type IngestStatus = components['schemas']['IngestStatus']
export type EventTypeCount = components['schemas']['EventTypeCount']
export type LabelKind = components['schemas']['LabelKind']
export type CreateLabelRequest = components['schemas']['CreateLabelRequest']
export type Label = components['schemas']['Label']
export type ShadowRun = components['schemas']['ShadowRun']
export type AuditLog = components['schemas']['AuditLog']
export type Overview = components['schemas']['Overview'] & {
  window?: string
  sensor_id?: string
  as_of?: string
  first_seen?: string
  last_seen?: string
  data_source?: string
  active_ip_count?: number
  open_case_count?: number
  overdue_case_count?: number
}
export type SystemStatus =
  operations['getSystemStatus']['responses'][200]['content']['application/json']
export type RootFilesystemStatus = components['schemas']['RootFilesystemStatus']
export type RuleReloadResult = components['schemas']['RuleReloadResult']
export type DpiOverview = components['schemas']['DpiOverview']
export type DpiTrendPoint = components['schemas']['DpiTrendPoint']
export type DpiProtocolFlowItem = components['schemas']['DpiProtocolFlow']
export type FingerprintConflictItem = components['schemas']['DpiFingerprintConflict']
export type DpiFlowSample = components['schemas']['DpiFlowSample']
export type DpiFlowListResponse = components['schemas']['DpiFlowListResponse']
export type DpiFlowDetail = components['schemas']['DpiFlowDetail']
export type DeviceSignal = components['schemas']['DeviceSignal']
export type ObservedDevice = components['schemas']['ObservedDevice']
export type DeviceConflict = components['schemas']['DeviceConflict']
export type IpDeviceInventory = components['schemas']['IpDeviceInventory']
export type DeviceListResponse = components['schemas']['DeviceListResponse']
export type DeviceInventoryListItem = components['schemas']['DeviceInventoryListItem']
export type InventoryDetail = components['schemas']['InventoryDetail']
export type EndpointOnlineStatus = components['schemas']['EndpointOnlineStatus']
export type InventoryAssociation = components['schemas']['InventoryAssociation']
export type EndpointObservation = components['schemas']['EndpointObservation']
export type EndpointObservationPage = components['schemas']['EndpointObservationPage']
export type EndpointObservationQuery = {
  kind: 'account' | 'ip' | 'access'
  value?: string
  source?: string
  start?: string
  end?: string
  cursor?: string
  limit?: number
}
export type DeviceInventoryListResponse = components['schemas']['DeviceInventoryListResponse']
export type DeviceInventoryMetadataResponse =
  components['schemas']['DeviceInventoryMetadataResponse']
export type BrandInference = components['schemas']['BrandInference']
export type EndpointDeviceInventory = components['schemas']['EndpointDeviceInventory']
export type RouterEvidence = components['schemas']['RouterEvidence']
export type RouterAuthBinding = components['schemas']['RouterAuthBinding']
export type RouterAssessment = components['schemas']['RouterAssessment']
export type RouterObservationDetail = components['schemas']['RouterObservationDetail']
export type RouterAssessmentPage = components['schemas']['RouterAssessmentPage']
export type EndpointEntity = components['schemas']['EndpointEntity']
export type UpdateEndpointRegistrationRequest =
  components['schemas']['UpdateEndpointRegistrationRequest']
export type AccountSession = components['schemas']['AccountSession']
export type IdentityIPMACHistory = components['schemas']['IdentityIPMACHistory']
export type IdentityAccessHistory = components['schemas']['IdentityAccessHistory']
export type AccountIdentityProfile = components['schemas']['AccountIdentityProfile']
export type EndpointIdentityProfile = components['schemas']['EndpointIdentityProfile']
export type EndpointDomainEvidence = components['schemas']['EndpointDomainEvidence']

export type RiskQuery = {
  level?: RiskLevel
  q?: string
  sensor_id?: string
  campus_id?: string
  window?: '10m' | '1h' | '24h'
  department?: string
  person_type?: string
  ssid?: string
  vlan?: string
  ap?: string
  nas_ip?: string
  as_of?: string
  from?: string
  to?: string
  limit?: number
  cursor?: string
}

export type EvidenceQuery = {
  limit?: number
}

export type EventQuery = {
  q?: string
  type?: string
  sensor_id?: string
  campus_id?: string
  department?: string
  person_type?: string
  ssid?: string
  vlan?: string
  ap?: string
  nas_ip?: string
  from?: string
  to?: string
  window?: '10m' | '15m' | '1h' | '24h' | '7d' | '30d'
  src_ip?: string
  dst_ip?: string
  domain?: string
  user_agent?: string
  fingerprint?: string
  port?: number
  proto?: string
  app_protocol?: string
  limit?: number
  cursor?: string
}

export type ActivityOverviewQuery = {
  sensor_id?: string
  campus_id?: string
  as_of?: string
  window?: '10m' | '15m' | '1h' | '24h' | '7d' | '30d'
}

export type ProxyReviewQuery = {
  sensor_id?: string
  window?: '24h' | '7d'
  limit?: number
  cursor?: string
  q?: string
  view?: 'summary' | 'full'
}

export type Page = { limit: number; next_cursor: string | null; total: number }
export type ListQuery = { limit?: number; cursor?: string; q?: string }
export type ShadowRunListResponse = { runs: ShadowRun[]; page: Page }
export type AuditLogListResponse = { logs: AuditLog[]; page: Page }
export type IngestDiagnosticListResponse = { diagnostics: IngestDiagnostic[]; page: Page }
export type DeviceFingerprintLibraryStatus = components['schemas']['DeviceFingerprintLibraryStatus']
export type DeviceFingerprintBundleSource = components['schemas']['DeviceFingerprintBundleSource']
export type DeviceFingerprintBundleManifest = components['schemas']['DeviceFingerprintBundleManifest']
export type DeviceRecognitionSummary = components['schemas']['DeviceRecognitionSummary']
export type OnlineIPListResponse = components['schemas']['OnlineIPListResponse']
export type OnlineIPItem = components['schemas']['OnlineIPItem']
export type OnlineIPCounts = components['schemas']['OnlineIPCounts']

export type OnlineIPQuery = {
  risk_scope?: 'all' | 'confirmed' | 'suspected' | 'normal' | 'exempt'
  ip_family?: 'all' | 'ipv4' | 'ipv6'
  q?: string
  device_type?: string
  brand?: string
  page?: number
  limit?: number
  refresh?: boolean
}

export type OnlineAccountListResponse = components['schemas']['OnlineAccountListResponse']
export type OnlineAccountItem = components['schemas']['OnlineAccountItem']
export type OnlineAccountDevice = components['schemas']['OnlineAccountDevice']
export type OnlineAccountCounts = components['schemas']['OnlineAccountCounts']
export type OnlineAccountTypeCount = components['schemas']['OnlineAccountTypeCount']

export type OnlineAccountQuery = {
  risk_scope?: 'all' | 'confirmed' | 'suspected' | 'multi_device' | 'normal' | 'exempt'
  q?: string
  device_type?: string
  brand?: string
  page?: number
  limit?: number
  refresh?: boolean
}

export type DeviceQuery = {
  search_type?: 'all' | 'account' | 'ip' | 'mac' | 'name'
  include_metadata?: boolean
  refresh?: boolean
  view?: 'recent' | 'history'
  brand?: string
  os_family?: string
  device_type?: string
  confidence_level?: 'high' | 'medium' | 'low' | 'unidentified'
  auth_online?: boolean
  sensor_id?: string
  campus_id?: string
  department?: string
  person_type?: string
  ssid?: string
  vlan?: string
  ap?: string
  nas_ip?: string
  window?: '10m' | '15m' | '1h' | '24h' | '7d' | '30d'
  ip?: string
  q?: string
  limit?: number
  cursor?: string
  include_weak?: boolean
  ecosystem?: string
}

export type RouterObservationQuery = {
  keyword?: string
  ip?: string
  mac?: string
  vlan?: string
  brand?: string
  model?: string
  role?: string
  status?: 'candidate' | 'likely' | 'confirmed'
  include_candidates?: boolean
  source?: string
  confidence_min?: number
  confidence_max?: number
  first_seen_from?: string
  first_seen_to?: string
  last_seen_from?: string
  last_seen_to?: string
  infrastructure?: boolean
  has_auth_binding?: boolean
  limit?: number
  cursor?: string
}

export type IdentityQuery = {
  sensor_id?: string
  window?: '10m' | '1h' | '24h'
  from?: string
  to?: string
  limit?: number
}

export type ProxyProtocolEvidence = components['schemas']['ProxyProtocolEvidence']

export type FourKDatabaseConfig = components['schemas']['FourKDatabaseConfig']
export type FourKDatabaseResponse = components['schemas']['FourKDatabaseResponse']
export type FourKAuthorizationCheck = {
  read_only: true
  authorization_id: number
  app_id: string
  organization: string
  expires_at: number
  checked_at: string
  management_api_verified: false
}

export type ManagedIdentityConfiguration = components['schemas']['ManagedIdentityConfiguration']
export type ManagedIdentitySource = components['schemas']['ManagedIdentitySource']

export type SharedPolicyDecision = {
  decision_id: string
  observation_id: string
  policy_id?: string
  policy_revision: number
  evidence_version: string
  account_id: string
  ip: string
  campus_id: string
  access_domain: string
  evaluated_at: string
  evidence_expires_at: string
  mode: 'manual' | 'observe'
  planned_action: string
  delivery_status: 'record_only' | 'not_sent'
  result: 'matched' | 'insufficient' | 'expired' | 'whitelist_suppressed'
  reasons: string[]
  evidence_review_status?:
    | 'rule_verified'
    | 'pending_review'
    | 'insufficient_evidence'
    | 'unverified'
  evidence_review_reason?: string
  evidence?: {
    authenticated_router?: { assessment_id: string }
    persistent_nat_proof?: {
      basis: string
      account_id?: string
      session_id?: string
      mac?: string
      oui_vendor?: string
      matched_brand?: string
      observed_count?: number
      observed_days?: number
      observed_hours?: number
      cross_ttl_64_128?: boolean
    }
    rule_version?: string
    from?: string
    to?: string
    device_lower_bound?: number
    records?: { event_id: string; source: string; collector_instance_id?: string }[]
  }
  attribution?: {
    confirmation_basis?: string
    state?: string
    confidence?: number
    reasons?: string[]
  }
}

export type RulesStatus = components['schemas']['RulesStatus']
export type LicenseStatus = components['schemas']['LicenseStatus']
export type BehaviorAnomalyRun = components['schemas']['BehaviorAnomalyRun']
export type BehaviorAnomalyOverview = components['schemas']['BehaviorAnomalyOverview']
export type BehaviorAnomalyFinding = components['schemas']['BehaviorAnomalyFinding']
export type BehaviorAnomalyListResponse = components['schemas']['BehaviorAnomalyListResponse']
export type BehaviorAnomalyConfig = components['schemas']['BehaviorAnomalyConfig']
export type BehaviorAnomalyCustomRule = components['schemas']['BehaviorAnomalyCustomRule']
export type BehaviorAnomalyRulesResponse = components['schemas']['BehaviorAnomalyRulesResponse']
export type BehaviorAnomalyListQuery = {
  category?: string
  severity?: string
  status?: string
  rule_key?: string
  keyword?: string
  page?: number
  page_size?: number
}

export type AIRelayUsagePage = components['schemas']['AIRelayUsagePage']
export type AIRelayUsage = components['schemas']['AIRelayUsage']
export type AIRelayUsageQuery = {
  from?: string
  to?: string
  ip?: string
  domain?: string
  campus_id?: string
  sensor_id?: string
  limit?: number
  cursor?: string
}

export type APITokenRecord = components['schemas']['APITokenRecord']
export type APITokenListResponse = components['schemas']['APITokenListResponse']
export type APITokenCallLog = components['schemas']['APITokenCallLog']
export type APITokenCallLogListResponse = components['schemas']['APITokenCallLogListResponse']
export type APITokenCreateRequest = components['schemas']['APITokenCreateRequest']
export type APITokenCreateResponse = components['schemas']['APITokenCreateResponse']
export type OpenCurrentIPStatus = components['schemas']['OpenCurrentIPStatus']
export type OpenHistoricalRecord = components['schemas']['OpenHistoricalRecord']
export type OpenHistorySummary = components['schemas']['OpenHistorySummary']
export type OpenIPRouterStatusResponse = components['schemas']['OpenIPRouterStatusResponse']
export type OpenAccountRouterStatusResponse =
  components['schemas']['OpenAccountRouterStatusResponse']
export type OpenRouterListResponse = components['schemas']['OpenRouterListResponse']
