// 共享上网确认依据与冲突码通用判定/翻译工具（供 shared/entities/features/pages 统一复用）。

const ROUTER_CONFIRMATION_BASES = new Set([
  'authenticated_router',
  'persistent_router_oui_nat',
])

const PERSISTENT_NAT_BASES = new Set([
  'persistent_router_oui_nat',
  'persistent_cross_ttl_nat',
])

const CONFIRMED_SHARED_BASES = new Set([
  'authenticated_router',
  'ieee1905_association',
  'persistent_router_oui_nat',
  'persistent_cross_ttl_nat',
])

function normalizeBasis(basis?: string | null): string {
  return (basis ?? '').trim().toLowerCase()
}

/** 判断确认依据是否代表已确认路由器共享（含认证直连路由器与纯路由厂商持久共享通道）。 */
export function isRouterConfirmationBasis(basis?: string | null): boolean {
  return ROUTER_CONFIRMATION_BASES.has(normalizeBasis(basis))
}

/** 判断确认依据是否属于跨时段持久 NAT 共享确认通道。 */
export function isPersistentNATBasis(basis?: string | null): boolean {
  return PERSISTENT_NAT_BASES.has(normalizeBasis(basis))
}

/** 判断确认依据是否属于已确认共享上网通道（含路由器、组网与持久 NAT）。 */
export function isConfirmedSharedBasis(basis?: string | null): boolean {
  return CONFIRMED_SHARED_BASES.has(normalizeBasis(basis))
}

/** 将共享行为采集/归属冲突英文码翻译为一线可读中文。 */
export function formatBehaviorConflict(raw: string): string {
  const trimmed = (raw ?? '').trim()
  if (!trimmed) return ''
  const [code, source] = trimmed.split(':')
  const sourceName =
    source === 'handshake-sidecar'
      ? '握手采集'
      : source === 'packet-sidecar'
        ? '报文采集'
        : source === 'flow-syn-sidecar'
          ? 'TCP SYN 采集'
          : source || ''
  const prefix = sourceName ? `${sourceName}：` : ''
  switch (code) {
    case 'capture_interval_incomplete':
      return `${prefix}观测时间窗覆盖不完整（仅按已采集到的有效证据判定）`
    case 'capture_unlocated_loss':
      return `${prefix}存在未定位丢包（不作为加分项，不影响已确认的共享证据）`
    case 'coverage_not_verified':
      return `${prefix}采集覆盖状态尚未核验`
    case 'identity_conflict':
      return '该接入地址在同一时段存在多个认证账号关联冲突'
    case 'feature_value_limit':
      return '特征采样数量达到单窗上限（不作为额外加分项）'
    case 'infrastructure_ownership':
      return '命中校内基础设施归属证据，已排除私接路由确认'
    default:
      return trimmed
  }
}
