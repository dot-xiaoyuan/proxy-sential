import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { fullPolicyDemoBehavior, sharedBehavior } from '../../mocks/sharedAccess'
import { EndpointBehaviorTags } from './EndpointBehaviorTags'
import {
  computeSuspiciousRatioSummary,
  extractBehaviorFeatureTags,
  summarizeFeatureDimensions,
} from './endpointBehaviorTagUtils'
import type { SharedBehavior } from '../../pages/sharedAccessShared'

afterEach(cleanup)

describe('EndpointBehaviorTags', () => {
  it('提取多维终端属性与行为特征分项并计算评分占比', () => {
    const extracted = extractBehaviorFeatureTags(fullPolicyDemoBehavior as SharedBehavior)
    expect(extracted.osAttributes).toEqual(['Linux', 'iOS', 'Windows'])
    expect(extracted.totalScore).toBe(96)
    expect(extracted.behaviorTags.map((t) => t.key)).toEqual([
      'router_identity',
      'ua_os',
      'ttl_path',
      'tls_stack',
    ])

    render(<EndpointBehaviorTags item={fullPolicyDemoBehavior as SharedBehavior} />)
    expect(screen.getByText('Linux')).toBeInTheDocument()
    expect(screen.getByText('iOS')).toBeInTheDocument()
    expect(screen.getByText('Windows')).toBeInTheDocument()
    expect(screen.getByText('确认路由器')).toBeInTheDocument()
    expect(screen.getByText('+1 项特征')).toBeInTheDocument()
  })

  it('根据汇总接口或列表回退正确计算可疑占比与特征维度分布', () => {
    const items = [fullPolicyDemoBehavior as SharedBehavior, sharedBehavior as SharedBehavior]
    const withSummary = computeSuspiciousRatioSummary(items, {
      as_of: '2026-12-10T00:00:00Z',
      outlets: 10,
      confirmed: 2,
      pending_review: 3,
      router: 2,
      router_pending: 1,
      exempt: 1,
    })
    expect(withSummary.fromSummaryApi).toBe(true)
    expect(withSummary.confirmedRatio).toBe(20)
    expect(withSummary.pendingRatio).toBe(30)
    expect(withSummary.suspiciousRatio).toBe(50)
    expect(withSummary.routerCount).toBe(3)

    const clamped = computeSuspiciousRatioSummary(items, {
      as_of: '2026-12-10T00:00:00Z',
      outlets: 10,
      confirmed: 5,
      pending_review: 120,
      router: 2,
      router_pending: 1,
      exempt: 1,
    })
    expect(clamped.pendingRatio).toBe(100)
    expect(clamped.suspiciousRatio).toBe(100)
    expect(clamped.suspiciousCount).toBe(10)

    const fallback = computeSuspiciousRatioSummary(items)
    expect(fallback.fromSummaryApi).toBe(false)
    expect(fallback.confirmedRatio).toBe(50)

    const dimensions = summarizeFeatureDimensions(items)
    expect(dimensions.some((d) => d.key === 'sig:ua_os' && d.count === 2 && d.sharePercent === 100)).toBe(
      true,
    )
    expect(dimensions.some((d) => d.key === 'os:iOS' && d.count === 2)).toBe(true)
  })
})
