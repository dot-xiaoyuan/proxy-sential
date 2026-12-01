// 归一化设备类型 key，统一兼容中英文与后端多种原始类型值。
export function normalizeDeviceTypeKey(raw?: string): string {
  const v = (raw || '').trim().toLowerCase()
  if (!v || v === 'unknown' || v === 'other_unknown') return ''
  if (v === 'mobile' || v === 'smartphone' || v === 'handset') return 'phone'
  if (v === 'desktop' || v === 'workstation' || v === 'computer') return 'pc'
  if (v === 'notebook') return 'laptop'
  if (v === 'access_point' || v === 'wireless_ap') return 'ap'
  if (v === 'ip_camera' || v === 'webcam') return 'camera'
  if (v === 'virtual_machine' || v === 'vmware') return 'vm'
  return v
}

export const deviceTypeChineseLabels: Record<string, string> = {
  phone: '手机',
  pc: '台式电脑',
  laptop: '笔记本',
  tablet: '平板',
  router: '路由器',
  ap: '无线 AP',
  printer: '打印机',
  camera: '摄像头',
  iot: '物联网设备',
  server: '服务器',
  switch: '交换机',
  firewall: '防火墙',
  gateway: '网关',
  vm: '虚拟设备',
  tv: '智能电视',
  media_player: '影音终端',
}

export function formatDeviceTypeLabel(raw?: string): string {
  const key = normalizeDeviceTypeKey(raw)
  if (!key) return ''
  return deviceTypeChineseLabels[key] ?? raw!.trim()
}

export type SummarizableDevice = {
  device_type?: string
  brand?: string
  model?: string
  os_family?: string
}

// 从设备列表或显式统计映射计算归一化类型计数。
export function summarizeDeviceTypes(
  devices?: SummarizableDevice[],
  explicitCounts?: Record<string, number>,
): { key: string; label: string; count: number }[] {
  const map = new Map<string, number>()
  if (explicitCounts && Object.keys(explicitCounts).length > 0) {
    for (const [rawKey, count] of Object.entries(explicitCounts)) {
      if (!count || count <= 0) continue
      const key = normalizeDeviceTypeKey(rawKey)
      if (!key) continue
      map.set(key, (map.get(key) ?? 0) + count)
    }
  } else if (devices && devices.length > 0) {
    for (const dev of devices) {
      const key = normalizeDeviceTypeKey(dev.device_type)
      if (!key) continue
      map.set(key, (map.get(key) ?? 0) + 1)
    }
  }
  return Array.from(map.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([key, count]) => ({
      key,
      label: formatDeviceTypeLabel(key),
      count,
    }))
}
