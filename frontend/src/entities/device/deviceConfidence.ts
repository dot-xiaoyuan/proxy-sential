import type { RouterAssessment } from '../../shared/api/types'
import { isMeaningfulAssetValue } from './AssetRecognitionCells'

export interface DeviceConfidenceLike {
  device_type?: string
  device_type_confidence?: number
  brand?: string
  brand_confidence?: number
  brand_inference?: { confidence?: number } | null
  os_family?: string
  os_family_confidence?: number
}

/**
 * 统一读取终端主识别置信度，确保终端列表与终端详情档案展示完全同值。
 */
export function deviceRecognitionConfidence(device?: DeviceConfidenceLike | null): number | undefined {
  if (!device) return undefined
  if (
    isMeaningfulAssetValue(device.device_type) &&
    typeof device.device_type_confidence === 'number' &&
    device.device_type_confidence > 0
  ) {
    return device.device_type_confidence
  }
  if (
    isMeaningfulAssetValue(device.brand) &&
    typeof device.brand_confidence === 'number' &&
    device.brand_confidence > 0
  ) {
    return device.brand_confidence
  }
  if (typeof device.brand_inference?.confidence === 'number' && device.brand_inference.confidence > 0) {
    return device.brand_inference.confidence
  }
  if (
    isMeaningfulAssetValue(device.os_family) &&
    typeof device.os_family_confidence === 'number' &&
    device.os_family_confidence > 0
  ) {
    return device.os_family_confidence
  }
  return undefined
}

/**
 * 统一计算路由器台账/详情展示的「设备识别度」百分比，与控制面终端融合规则严格同构。
 */
export function routerDeviceRecognitionPercent(
  item: Pick<
    RouterAssessment,
    'status' | 'confidence' | 'brand' | 'model' | 'brand_reference_only' | 'infrastructure' | 'ambiguous'
  >,
): number {
  const base = Number.isFinite(item.confidence) ? Math.round(item.confidence) : 0
  const clampedBase = Math.max(0, Math.min(100, base))
  if (item.brand_reference_only || item.infrastructure || item.ambiguous) {
    return clampedBase
  }
  switch (item.status) {
    case 'confirmed':
      return Math.min(99, Math.max(95, clampedBase))
    case 'likely':
      return Math.min(99, Math.max(88, clampedBase))
    case 'candidate': {
      const hasBrandOrModel = Boolean(item.brand?.trim() || item.model?.trim())
      return Math.min(99, Math.max(hasBrandOrModel ? 85 : 75, clampedBase))
    }
    default:
      return clampedBase
  }
}
