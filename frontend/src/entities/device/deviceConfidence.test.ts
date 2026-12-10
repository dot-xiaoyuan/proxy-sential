import { describe, expect, it } from 'vitest'
import { deviceRecognitionConfidence, routerDeviceRecognitionPercent } from './deviceConfidence'

describe('deviceConfidence', () => {
  it('computes routerDeviceRecognitionPercent identically to backend lifting rules', () => {
    // 184 现场 210.35.150.93：likely(60) + TP-Link TL-WDR5666 -> 88%
    expect(
      routerDeviceRecognitionPercent({
        status: 'likely',
        confidence: 60,
        brand: 'TP-Link',
        model: 'TL-WDR5666',
        brand_reference_only: false,
        infrastructure: false,
        ambiguous: false,
      }),
    ).toBe(88)

    // candidate 带品牌型号 -> 85%，无品牌型号 -> 75%
    expect(
      routerDeviceRecognitionPercent({
        status: 'candidate',
        confidence: 35,
        brand: 'TP-Link',
        model: 'TL-WDR5666',
        brand_reference_only: false,
        infrastructure: false,
        ambiguous: false,
      }),
    ).toBe(85)
    expect(
      routerDeviceRecognitionPercent({
        status: 'candidate',
        confidence: 35,
        brand: '',
        model: '',
        brand_reference_only: false,
        infrastructure: false,
        ambiguous: false,
      }),
    ).toBe(75)

    // confirmed -> >=95%
    expect(
      routerDeviceRecognitionPercent({
        status: 'confirmed',
        confidence: 90,
        brand: 'Huawei',
        model: 'AX3',
        brand_reference_only: false,
        infrastructure: false,
        ambiguous: false,
      }),
    ).toBe(95)

    // 纯参考 / 基础设施 / 歧义设备不提权，保留原始分数
    expect(
      routerDeviceRecognitionPercent({
        status: 'candidate',
        confidence: 35,
        brand: 'TP-Link',
        model: '',
        brand_reference_only: true,
        infrastructure: false,
        ambiguous: false,
      }),
    ).toBe(35)
  })

  it('returns undefined when endpoint has no recognized device type, brand or os (e.g. 222.204.19.24)', () => {
    expect(
      deviceRecognitionConfidence({
        device_type: '',
        device_type_confidence: 0,
        brand: '',
        brand_confidence: 0,
        os_family: '',
        os_family_confidence: 0,
      }),
    ).toBeUndefined()
  })

  it('prefers device_type_confidence over lower brand/os confidences', () => {
    expect(
      deviceRecognitionConfidence({
        device_type: 'router',
        device_type_confidence: 0.88,
        brand: 'TP-Link',
        brand_confidence: 0.85,
      }),
    ).toBe(0.88)
  })
})
