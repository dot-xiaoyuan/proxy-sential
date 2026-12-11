/** 跨页面共享的查询键常量，确保总览、报表、共享监测与详情页复用同一份缓存。 */
export const sharedQueryKeys = {
  routerSummary: ['router-observations-summary'] as const,
  sharedSummary: (window: string) => ['shared-access-observations-summary', window] as const,
  sharedSummaryPrefix: ['shared-access-observations-summary'] as const,
  sharedTrend: (window: string) => ['policy-decisions-shared-trend', window] as const,
  sharedTrendPrefix: ['policy-decisions-shared-trend'] as const,
  sharedObservationDetail: (id: string) => ['shared-access-observation', id] as const,
  sharedCoverageStatus: ['shared-access-status'] as const,
  behaviorReportsOutboxRecent: ['behavior-reports', 'outbox', 'recent-50'] as const,
  aiRelayUsagesPrefix: ['ai-relay-usages'] as const,
} as const
