import type { SharedBehavior } from '../../pages/sharedAccessShared'
import { behaviorSignals } from '../../pages/sharedAccessShared'
import type { components } from '../../shared/api/generated'
import { isRouterConfirmationBasis } from '../../shared/sharedAccessBasis'

export type SharedBehaviorReport = components['schemas']['SharedBehaviorReport']

export type FeatureDimensionKey =
  | 'network_access'
  | 'protocol_stack'
  | 'terminal_behavior'
  | 'os_attribute'

export type FeatureDimensionMeta = {
  key: FeatureDimensionKey
  label: string
  shortLabel: string
}

const SIGNAL_DIMENSION_MAP: Record<string, { dimension: FeatureDimensionKey; short: string }> = {
  router_identity: { dimension: 'network_access', short: '确认路由器' },
  ieee1905_association: { dimension: 'network_access', short: '多端组网' },
  vendor_gateway_identity: { dimension: 'network_access', short: '网关厂商特征' },
  ttl_path: { dimension: 'protocol_stack', short: 'TTL 路径' },
  tcp_stack: { dimension: 'protocol_stack', short: 'TCP 特征' },
  tls_stack: { dimension: 'protocol_stack', short: 'TLS 指纹' },
  dhcp_stack: { dimension: 'protocol_stack', short: 'DHCP 指纹' },
  ua_os: { dimension: 'terminal_behavior', short: '多系统 UA' },
  coexisting_device_models: { dimension: 'terminal_behavior', short: '多型号共现' },
  confirmed_same_exit_endpoints: { dimension: 'terminal_behavior', short: '同账号多端' },
  device_model: { dimension: 'terminal_behavior', short: '终端型号' },
}

export const FEATURE_DIMENSIONS: FeatureDimensionMeta[] = [
  { key: 'network_access', label: '接入与组网', shortLabel: '接入' },
  { key: 'protocol_stack', label: '协议与路径', shortLabel: '协议' },
  { key: 'terminal_behavior', label: '终端共现行为', shortLabel: '行为' },
  { key: 'os_attribute', label: '系统属性', shortLabel: '系统' },
]

export type BehaviorTagEntry = {
  key: string
  dimension: FeatureDimensionKey
  label: string
  fullLabel: string
  score?: number
  explanation?: string
}

// 从共享观测记录中提取多维终端行为特征与操作系统属性标签。
export function extractBehaviorFeatureTags(item: SharedBehavior): {
  osAttributes: string[]
  behaviorTags: BehaviorTagEntry[]
  totalScore: number
} {
  const osSet = new Set<string>()
  for (const dev of item.known_devices ?? []) {
    const rawOs = (dev.os_family || '').trim()
    if (rawOs && rawOs.toLowerCase() !== 'unknown') {
      osSet.add(rawOs)
    }
  }

  const scoreMap = new Map<string, { score: number; explanation: string }>()
  for (const comp of item.score_components ?? []) {
    if (comp.signal) {
      scoreMap.set(comp.signal, { score: comp.score, explanation: comp.explanation })
    }
  }

  const seenSignals = new Set<string>()
  const behaviorTags: BehaviorTagEntry[] = []

  for (const sig of item.signal_groups ?? []) {
    if (!sig || seenSignals.has(sig)) continue
    seenSignals.add(sig)
    const meta = SIGNAL_DIMENSION_MAP[sig]
    const comp = scoreMap.get(sig)
    behaviorTags.push({
      key: sig,
      dimension: meta?.dimension ?? 'terminal_behavior',
      label: meta?.short ?? (behaviorSignals[sig] || sig),
      fullLabel: behaviorSignals[sig] || sig,
      score: comp?.score,
      explanation: comp?.explanation,
    })
  }

  for (const comp of item.score_components ?? []) {
    if (!comp.signal || seenSignals.has(comp.signal)) continue
    seenSignals.add(comp.signal)
    const meta = SIGNAL_DIMENSION_MAP[comp.signal]
    behaviorTags.push({
      key: comp.signal,
      dimension: meta?.dimension ?? 'terminal_behavior',
      label: meta?.short ?? (behaviorSignals[comp.signal] || comp.signal),
      fullLabel: behaviorSignals[comp.signal] || comp.signal,
      score: comp.score,
      explanation: comp.explanation,
    })
  }

  const totalScore = (item.score_components ?? []).reduce(
    (sum, comp) => sum + (typeof comp.score === 'number' ? comp.score : 0),
    0,
  )

  return {
    osAttributes: [...osSet],
    behaviorTags,
    totalScore,
  }
}

export type SuspiciousRatioSummary = {
  totalOutlets: number
  confirmedCount: number
  pendingCount: number
  suspiciousCount: number
  routerCount: number
  exemptCount: number
  confirmedRatio: number
  pendingRatio: number
  suspiciousRatio: number
  fromSummaryApi: boolean
}

function clampPercent(numerator: number, denominator: number): number {
  if (denominator <= 0 || numerator <= 0) return 0
  return Math.min(100, Math.max(0, Math.round((numerator / denominator) * 100)))
}

// 结合全局汇总接口与当前列表数据计算可疑占比摘要（不造数，无数据返回 0，百分比严格收敛在 0–100）。
export function computeSuspiciousRatioSummary(
  items: SharedBehavior[],
  summary?: SharedBehaviorReport,
): SuspiciousRatioSummary {
  if (summary && typeof summary.outlets === 'number' && summary.outlets > 0) {
    const totalOutlets = summary.outlets
    const confirmedCount = Math.max(0, summary.confirmed ?? 0)
    const pendingCount = Math.max(0, summary.pending_review ?? 0)
    const suspiciousCount = Math.min(totalOutlets, confirmedCount + pendingCount)
    const routerCount = (summary.router ?? 0) + (summary.router_pending ?? 0)
    const exemptCount = summary.exempt ?? 0
    return {
      totalOutlets,
      confirmedCount,
      pendingCount,
      suspiciousCount,
      routerCount,
      exemptCount,
      confirmedRatio: clampPercent(confirmedCount, totalOutlets),
      pendingRatio: clampPercent(pendingCount, totalOutlets),
      suspiciousRatio: clampPercent(suspiciousCount, totalOutlets),
      fromSummaryApi: true,
    }
  }

  const totalOutlets = items.length
  const confirmedCount = items.filter((item) => item.status === 'confirmed').length
  const pendingCount = items.filter((item) => item.status !== 'confirmed').length
  const suspiciousCount = totalOutlets
  const routerCount = items.filter(
    (item) =>
      isRouterConfirmationBasis(item.confirmation_basis) ||
      item.router?.status === 'confirmed' ||
      item.router?.status === 'likely' ||
      item.router?.status === 'candidate',
  ).length
  const exemptCount = items.filter((item) => Boolean(item.whitelist_match)).length

  return {
    totalOutlets,
    confirmedCount,
    pendingCount,
    suspiciousCount,
    routerCount,
    exemptCount,
    confirmedRatio: clampPercent(confirmedCount, totalOutlets),
    pendingRatio: clampPercent(pendingCount, totalOutlets),
    suspiciousRatio: clampPercent(suspiciousCount, totalOutlets),
    fromSummaryApi: false,
  }
}

export type DimensionDistributionItem = {
  key: string
  dimension: FeatureDimensionKey
  label: string
  count: number
  sharePercent: number
}

// 汇总当前观测列表中的多维识别特征出现频次与占比。
export function summarizeFeatureDimensions(items: SharedBehavior[]): DimensionDistributionItem[] {
  if (items.length === 0) return []
  const counts = new Map<string, DimensionDistributionItem>()
  for (const item of items) {
    const { osAttributes, behaviorTags } = extractBehaviorFeatureTags(item)
    const seenKeysInRow = new Set<string>()
    for (const tag of behaviorTags) {
      const k = `sig:${tag.key}`
      if (seenKeysInRow.has(k)) continue
      seenKeysInRow.add(k)
      const prev = counts.get(k)
      counts.set(k, {
        key: k,
        dimension: tag.dimension,
        label: tag.label,
        count: (prev?.count ?? 0) + 1,
        sharePercent: 0,
      })
    }
    for (const os of osAttributes) {
      const k = `os:${os}`
      if (seenKeysInRow.has(k)) continue
      seenKeysInRow.add(k)
      const prev = counts.get(k)
      counts.set(k, {
        key: k,
        dimension: 'os_attribute',
        label: os,
        count: (prev?.count ?? 0) + 1,
        sharePercent: 0,
      })
    }
  }
  return [...counts.values()]
    .map((entry) => ({
      ...entry,
      sharePercent: Math.round((entry.count / items.length) * 100),
    }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
}
