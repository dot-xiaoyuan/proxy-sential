import { useMemo } from 'react'

import type { components } from '../../shared/api/generated'
import { AppChart, type AppChartOption } from '../../shared/ui/AppChart'

type Bucket = components['schemas']['SharedDecisionTrend']['buckets'][number]

const clock = new Intl.DateTimeFormat('zh-CN', {
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
})

const seriesMeta = [
  {
    name: '策略命中',
    field: 'matched',
    color: '#2257a7',
    areaTop: 'rgba(34, 87, 167, 0.16)',
    areaBottom: 'rgba(34, 87, 167, 0.01)',
    lineWidth: 2.5,
    dashed: false,
    z: 3,
  },
  {
    name: '证据不足',
    field: 'insufficient',
    color: '#f59e0b',
    areaTop: 'rgba(245, 158, 11, 0.12)',
    areaBottom: 'rgba(245, 158, 11, 0.01)',
    lineWidth: 2,
    dashed: false,
    z: 2,
  },
  {
    name: '证据过期',
    field: 'expired',
    color: '#94a3b8',
    areaTop: 'rgba(148, 163, 184, 0.10)',
    areaBottom: 'rgba(148, 163, 184, 0.01)',
    lineWidth: 1.5,
    dashed: true,
    z: 1,
  },
] as const

export function SharedTrendChart({ buckets }: { buckets: Bucket[] }) {
  const option = useMemo<AppChartOption>(
    () => ({
      animation: false,
      aria: {
        enabled: true,
        label: { description: '按时间桶展示策略命中、证据不足和证据过期的判定记录数' },
      },
      tooltip: {
        trigger: 'axis',
        appendToBody: true,
        confine: true,
        backgroundColor: '#ffffff',
        borderColor: '#e2e8f0',
        borderWidth: 1,
        textStyle: { color: '#0f172a', fontSize: 12 },
        extraCssText:
          'box-shadow: 0 8px 24px rgba(15, 23, 42, 0.12); border-radius: 8px; padding: 8px 12px;',
        axisPointer: {
          type: 'line',
          lineStyle: { color: '#94a3b8', type: 'dashed' },
        },
      },
      grid: { top: 32, right: 12, bottom: 24, left: 46 },
      legend: {
        top: 0,
        right: 4,
        icon: 'circle',
        itemWidth: 8,
        itemHeight: 8,
        itemGap: 14,
        textStyle: { color: '#475569', fontSize: 12 },
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: buckets.map((bucket) => clock.format(new Date(bucket.from))),
        axisLine: { lineStyle: { color: '#e2e8f0' } },
        axisTick: { show: false },
        axisLabel: { color: '#64748b', fontSize: 11, margin: 8 },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: { color: '#64748b', fontSize: 11 },
        splitLine: { lineStyle: { color: '#eef2f6', type: 'dashed' } },
      },
      series: seriesMeta.map(({ name, field, color, areaTop, areaBottom, lineWidth, dashed, z }) => ({
        name,
        type: 'line',
        smooth: 0.35,
        showSymbol: false,
        symbol: 'circle',
        symbolSize: 6,
        z,
        data: buckets.map((bucket) => bucket[field]),
        lineStyle: {
          width: lineWidth,
          color,
          type: dashed ? 'dashed' : 'solid',
        },
        itemStyle: { color },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: areaTop },
              { offset: 1, color: areaBottom },
            ],
          },
        },
      })),
    }),
    [buckets],
  )

  return (
    <AppChart
      ariaLabel="按时间桶展示策略命中、证据不足和证据过期的判定记录数"
      className="defense-trend-chart"
      option={option}
    />
  )
}
