import { Progress, Tag, Tooltip, Typography } from 'antd'
import type { DeviceRecognitionSummary } from '../../shared/api/types'
import { brandIconPaths } from './brandIcons'
import { resolveDeviceBrand } from './brandMatcher'
import { DiscoveryDeviceIcon } from './DiscoveryDeviceIcon'
import { formatDeviceTypeLabel, normalizeDeviceTypeKey } from './deviceTypeLabels'
import { isRandomizedMAC } from './mac'

// 常用品牌配色徽标（使用纯 CSS 类控制配色，避免 TSX 内联样式）
const BRAND_BADGE_THEME: Record<string, { text: string; toneClass: string }> = {
  ruijie: { text: '锐', toneClass: 'is-blue' },
  h3c: { text: 'H3', toneClass: 'is-cyan' },
  hikvision: { text: '海', toneClass: 'is-red' },
  dahua: { text: '大', toneClass: 'is-orange' },
  uniview: { text: '宇', toneClass: 'is-blue' },
  proxmox: { text: 'PM', toneClass: 'is-orange' },
  tplink: { text: 'TP', toneClass: 'is-cyan' },
  sangfor: { text: '深', toneClass: 'is-indigo' },
  hillstone: { text: '山', toneClass: 'is-green' },
  yealink: { text: '亿', toneClass: 'is-indigo' },
  canon: { text: '佳', toneClass: 'is-red' },
  epson: { text: '爱', toneClass: 'is-blue' },
  brother: { text: '兄', toneClass: 'is-indigo' },
  ecs: { text: '精', toneClass: 'is-slate' },
  vivo: { text: 'V', toneClass: 'is-blue' },
  oppo: { text: 'O', toneClass: 'is-green' },
}

export function isMeaningfulAssetValue(value?: string): boolean {
  const clean = (value || '').trim().toLowerCase()
  return Boolean(clean && clean !== 'unknown' && clean !== 'other_unknown')
}

export function RandomMacBadge({ mac, randomized }: { mac?: string; randomized?: boolean }) {
  const isRandom = Boolean(randomized || (mac && isRandomizedMAC(mac)))
  if (!isRandom) return null
  return (
    <Tooltip title="该设备开启了隐私随机 MAC 地址（LAA），可能随重连变化，不通过 MAC 前缀判断厂商">
      <span className="asset-random-mac-tag">随机 MAC</span>
    </Tooltip>
  )
}

export function AssetTypeCell({
  type,
  confidence,
}: {
  type?: string
  confidence?: number
}) {
  if (!isMeaningfulAssetValue(type)) return null
  const label = formatDeviceTypeLabel(type)
  if (!label) return null
  const tentative = typeof confidence === 'number' && confidence > 0 && confidence < 0.8
  return (
    <span className="asset-type-cell">
      <DiscoveryDeviceIcon type={type} />
      <Typography.Text strong={!tentative} type={tentative ? 'secondary' : undefined}>
        {label}
      </Typography.Text>
    </span>
  )
}

export function AssetBrandCell({
  brand,
  vendor,
  model,
  osFamily,
  brandReference,
  conflict,
}: {
  brand?: string
  vendor?: string
  model?: string
  osFamily?: string
  brandReference?: string
  conflict?: boolean
}) {
  const raw = isMeaningfulAssetValue(brand)
    ? brand!
    : isMeaningfulAssetValue(vendor)
      ? vendor!
      : ''
  const resolved = raw ? resolveDeviceBrand({ brand: raw }) : { key: 'unknown', name: '', nameEn: '' }
  const cleanModel = isMeaningfulAssetValue(model) ? model!.trim() : ''
  const cleanOS = isMeaningfulAssetValue(osFamily) ? osFamily!.trim() : ''
  const sub = [cleanModel, cleanOS].filter(Boolean).join(' · ')
  const cleanRef = !resolved.name && isMeaningfulAssetValue(brandReference) ? brandReference! : ''

  if (!resolved.name && !sub && !cleanRef && !conflict) {
    return null
  }

  const paths = resolved.key !== 'unknown' ? brandIconPaths[resolved.key] : undefined
  const theme = BRAND_BADGE_THEME[resolved.key]
  const fallbackLetter = (resolved.name || raw).slice(0, 1).toUpperCase()

  return (
    <div className="asset-brand-cell">
      {resolved.name ? (
        <span className="asset-brand-row" title={raw || resolved.name}>
          {paths ? (
            <span className="asset-brand-icon-wrap" aria-hidden="true">
              <svg
                fill="currentColor"
                viewBox={resolved.key === 'realme' ? '0 0 80 24' : '0 0 24 24'}
                xmlns="http://www.w3.org/2000/svg"
              >
                {paths.map((d, idx) => (
                  <path key={idx} d={d} />
                ))}
              </svg>
            </span>
          ) : (
            <span
              className={`asset-brand-monogram ${theme?.toneClass ?? 'is-slate'}`}
              aria-hidden="true"
            >
              {theme?.text ?? fallbackLetter}
            </span>
          )}
          <span className="asset-brand-name">{resolved.name}</span>
        </span>
      ) : cleanRef ? (
        <span className="asset-brand-sub-plain">{cleanRef} · 网卡参考</span>
      ) : null}
      {sub && (
        <Typography.Text type="secondary" className="asset-brand-sub" title={sub}>
          {sub}
        </Typography.Text>
      )}
      {conflict && <Tag className="device-conflict-tag">线索冲突</Tag>}
    </div>
  )
}

export function AssetConfidenceCell({
  confidence,
  deviceType,
  brand,
}: {
  confidence?: number
  deviceType?: string
  brand?: string
}) {
  const hasType = isMeaningfulAssetValue(deviceType)
  const hasBrand = isMeaningfulAssetValue(brand)
  if (!hasType && !hasBrand) return null
  if (typeof confidence !== 'number' || !Number.isFinite(confidence) || confidence <= 0) {
    return null
  }

  const rawPct = confidence <= 1 ? confidence * 100 : confidence
  const pct = Math.max(10, Math.min(100, Math.round(rawPct)))
  const level =
    pct >= 85
      ? { label: '高可信', cls: 'is-high', stroke: '#15803d' }
      : pct >= 65
        ? { label: '较可信', cls: 'is-medium', stroke: '#2257a7' }
        : { label: '特征推测', cls: 'is-low', stroke: '#d97706' }

  return (
    <div className="asset-confidence-cell">
      <div className="asset-conf-top">
        <strong className="tabular-num">{pct}%</strong>
        <span className={`asset-conf-badge ${level.cls}`}>{level.label}</span>
      </div>
      <Progress
        percent={pct}
        size="small"
        showInfo={false}
        strokeColor={level.stroke}
        railColor="#e2e8f0"
        className="asset-conf-bar"
      />
    </div>
  )
}

// 顶部快捷设备类型胶囊（与 204 对齐，空类型筛选项遵循规范标记为「空值」）
export const QUICK_TYPE_PILLS: Array<{ key: string; label: string; normalized: string[] }> = [
  { key: '', label: '全部设备', normalized: [] },
  { key: 'mobile,tablet', label: '手机与平板', normalized: ['phone', 'tablet'] },
  { key: 'desktop,laptop', label: '桌面电脑', normalized: ['pc', 'laptop'] },
  { key: 'router,switch,firewall,gateway', label: '路由器与网设', normalized: ['router', 'switch', 'firewall', 'gateway'] },
  { key: 'access_point', label: '无线 AP', normalized: ['ap'] },
  { key: 'printer', label: '打印机', normalized: ['printer'] },
  { key: 'camera,nvr', label: '监控摄像头', normalized: ['camera', 'nvr'] },
  { key: 'virtual_machine', label: '虚拟机', normalized: ['vm'] },
  { key: 'server', label: '服务器', normalized: ['server'] },
  { key: 'unknown', label: '空值', normalized: [] },
]

export function DeviceTypeQuickPills({
  value,
  summary,
  total,
  onChange,
}: {
  value: string
  summary?: DeviceRecognitionSummary
  total?: number
  onChange: (next: string) => void
}) {
  const typeCounts = new Map<string, number>()
  for (const row of summary?.top_type_brands ?? []) {
    const k = normalizeDeviceTypeKey(row.device_type)
    if (!k || !row.count || row.count <= 0) continue
    typeCounts.set(k, (typeCounts.get(k) ?? 0) + row.count)
  }

  const allTotal = total ?? summary?.total_endpoints
  const knownTotal = summary?.coverage?.device_type?.known
  const emptyTotal =
    typeof summary?.total_endpoints === 'number' && typeof knownTotal === 'number'
      ? Math.max(0, summary.total_endpoints - knownTotal)
      : undefined

  const countFor = (pill: (typeof QUICK_TYPE_PILLS)[number]): number | undefined => {
    if (!pill.key) return allTotal
    if (pill.key === 'unknown') return emptyTotal
    if (!summary?.top_type_brands) return undefined
    return pill.normalized.reduce((sum, t) => sum + (typeCounts.get(t) ?? 0), 0)
  }

  return (
    <div className="asset-quick-pills" role="group" aria-label="设备类型快捷筛选">
      {QUICK_TYPE_PILLS.map((pill) => {
        const cnt = countFor(pill)
        if (pill.key && pill.key !== 'unknown' && summary?.top_type_brands && cnt === 0 && value !== pill.key) {
          return null
        }
        const active = value === pill.key
        return (
          <button
            key={pill.key || 'all'}
            type="button"
            className={`asset-quick-pill${active ? ' is-active' : ''}`}
            aria-pressed={active}
            onClick={() => onChange(active && pill.key ? '' : pill.key)}
          >
            <span>{pill.label}</span>
            {cnt !== undefined && (
              <strong className="tabular-num">{cnt.toLocaleString('zh-CN')}</strong>
            )}
          </button>
        )
      })}
    </div>
  )
}
