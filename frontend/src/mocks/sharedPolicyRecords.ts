import type { SharedPolicyDecision } from '../shared/api/types'
export const sharedDecisionFixture: SharedPolicyDecision = {
  decision_id: 'shared-observe-demo',
  observation_id: 'shared-behavior-test',
  policy_id: 'builtin:shared-access-observe',
  policy_revision: 1,
  evidence_version: '8e79c1a7fabc0123456789abcdef012345',
  account_id: 'campus-student-001',
  ip: '192.0.2.44',
  campus_id: 'ncu',
  access_domain: 'bond0-router-minimal-overnight',
  evaluated_at: new Date().toISOString(),
  evidence_expires_at: new Date(Date.now() + 180000).toISOString(),
  mode: 'manual',
  planned_action: 'disconnect',
  delivery_status: 'record_only',
  result: 'matched',
  reasons: ['confirmed_shared_observation'],
  evidence_review_status: 'rule_verified',
  evidence: {
    rule_version: 'shared-access/v5',
    from: new Date(Date.now() - 60000).toISOString(),
    to: new Date().toISOString(),
    device_lower_bound: 2,
    records: [
      {
        event_id: 'handshake-' + 'a'.repeat(96),
        source: 'handshake-sidecar',
        collector_instance_id: 'ncu184-router-minimal-demo',
      },
    ],
  },
}
export const fourStageDemoDecisions: SharedPolicyDecision[] = [
  {
    decision_id: 'dec-4stage-notify',
    observation_id: 'shared-4stage-demo',
    policy_id: 'mock:dorm-4stage-record-only',
    policy_revision: 1,
    evidence_version: '4stage-ev-v1',
    account_id: '2024010815',
    ip: '10.133.2.88',
    campus_id: 'ncu',
    access_domain: 'dorm-east',
    evaluated_at: '2026-11-30T01:05:00Z',
    evidence_expires_at: '2026-12-30T01:05:00Z',
    mode: 'observe',
    planned_action: 'notify',
    delivery_status: 'record_only',
    result: 'matched',
    reasons: ['authenticated_router_access', 'confirmed_shared_observation'],
    evidence_review_status: 'rule_verified',
    evidence: {
      rule_version: 'shared-access/v5',
      from: '2026-11-30T01:00:00Z',
      to: '2026-11-30T01:05:00Z',
      device_lower_bound: 3,
      authenticated_router: { assessment_id: 'router-demo-xdr3010' },
      records: [],
    },
  },
  {
    decision_id: 'dec-4stage-ratelimit',
    observation_id: 'shared-4stage-demo',
    policy_id: 'mock:dorm-4stage-record-only',
    policy_revision: 1,
    evidence_version: '4stage-ev-v2',
    account_id: '2024010815',
    ip: '10.133.2.88',
    campus_id: 'ncu',
    access_domain: 'dorm-east',
    evaluated_at: '2026-11-30T01:15:00Z',
    evidence_expires_at: '2026-12-30T01:15:00Z',
    mode: 'observe',
    planned_action: 'rate_limit',
    delivery_status: 'record_only',
    result: 'matched',
    reasons: ['authenticated_router_access', 'confirmed_shared_observation'],
    evidence_review_status: 'rule_verified',
    evidence: {
      rule_version: 'shared-access/v5',
      from: '2026-11-30T01:00:00Z',
      to: '2026-11-30T01:15:00Z',
      device_lower_bound: 3,
      authenticated_router: { assessment_id: 'router-demo-xdr3010' },
      records: [],
    },
  },
  {
    decision_id: 'dec-4stage-disconnect',
    observation_id: 'shared-4stage-demo',
    policy_id: 'mock:dorm-4stage-record-only',
    policy_revision: 1,
    evidence_version: '4stage-ev-v3',
    account_id: '2024010815',
    ip: '10.133.2.88',
    campus_id: 'ncu',
    access_domain: 'dorm-east',
    evaluated_at: '2026-11-30T01:30:00Z',
    evidence_expires_at: '2026-12-30T01:30:00Z',
    mode: 'observe',
    planned_action: 'disconnect',
    delivery_status: 'record_only',
    result: 'matched',
    reasons: ['authenticated_router_access', 'confirmed_shared_observation'],
    evidence_review_status: 'rule_verified',
    evidence: {
      rule_version: 'shared-access/v5',
      from: '2026-11-30T01:00:00Z',
      to: '2026-11-30T01:30:00Z',
      device_lower_bound: 3,
      authenticated_router: { assessment_id: 'router-demo-xdr3010' },
      records: [],
    },
  },
  {
    decision_id: 'dec-4stage-block',
    observation_id: 'shared-4stage-demo',
    policy_id: 'mock:dorm-4stage-record-only',
    policy_revision: 1,
    evidence_version: '4stage-ev-v4',
    account_id: '2024010815',
    ip: '10.133.2.88',
    campus_id: 'ncu',
    access_domain: 'dorm-east',
    evaluated_at: '2026-11-30T02:00:00Z',
    evidence_expires_at: '2026-12-30T02:00:00Z',
    mode: 'observe',
    planned_action: 'block',
    delivery_status: 'record_only',
    result: 'matched',
    reasons: ['authenticated_router_access', 'confirmed_shared_observation'],
    evidence_review_status: 'rule_verified',
    evidence: {
      rule_version: 'shared-access/v5',
      from: '2026-11-30T01:00:00Z',
      to: '2026-11-30T02:00:00Z',
      device_lower_bound: 3,
      authenticated_router: { assessment_id: 'router-demo-xdr3010' },
      records: [],
    },
  },
]
export function sharedDecisionMock(url: URL) {
  const result = url.searchParams.get('result') || 'matched'
  const obsFilter = url.searchParams.get('observation_id')
  const accountFilter = url.searchParams.get('account_id')
  if (obsFilter === 'shared-4stage-demo') {
    return {
      processing: [],
      items: fourStageDemoDecisions,
      next_cursor: '',
    }
  }
  const item = {
    ...sharedDecisionFixture,
    result: result === 'all' ? 'matched' : result,
    reasons:
      result === 'insufficient'
        ? ['capture_interval_incomplete:handshake-sidecar', 'identity_snapshot_index_pending']
        : result === 'expired'
          ? ['shared_evidence_expired']
          : sharedDecisionFixture.reasons,
  }
  const filtered =
    accountFilter === 'empty' ||
    (obsFilter && obsFilter !== item.observation_id)
  const list = filtered
    ? []
    : result === 'matched' || result === 'all'
      ? [...fourStageDemoDecisions, item]
      : [item]
  return {
    processing:
      url.searchParams.get('include_processing') === 'true' && result === 'insufficient'
        ? [
            {
              ip: '2001:db8:1234:5678:90ab:cdef:1234:5678',
              state: 'failed',
              first_received_at: new Date().toISOString(),
            },
          ]
        : [],
    items: list,
    next_cursor: url.searchParams.get('cursor') ? '' : 'demo-cursor',
  }
}
