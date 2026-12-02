import { useEffect, useRef } from 'react'
import * as echarts from 'echarts/core'
import type { ComposeOption } from 'echarts/core'
import {
  BarChart,
  LineChart,
  PieChart,
  type BarSeriesOption,
  type LineSeriesOption,
  type PieSeriesOption,
} from 'echarts/charts'
import {
  AriaComponent,
  GridComponent,
  LegendComponent,
  TitleComponent,
  TooltipComponent,
  type AriaComponentOption,
  type GridComponentOption,
  type LegendComponentOption,
  type TitleComponentOption,
  type TooltipComponentOption,
} from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

// 仅注册实际使用的图表与组件，避免打入全量 ECharts 产物。
echarts.use([
  BarChart,
  LineChart,
  PieChart,
  TitleComponent,
  GridComponent,
  TooltipComponent,
  LegendComponent,
  AriaComponent,
  CanvasRenderer,
])

export type AppChartOption = ComposeOption<
  | BarSeriesOption
  | LineSeriesOption
  | PieSeriesOption
  | TitleComponentOption
  | GridComponentOption
  | TooltipComponentOption
  | LegendComponentOption
  | AriaComponentOption
>

export interface AppChartProps {
  option: AppChartOption
  className?: string
  ariaLabel?: string
}

function normalizeTooltip(
  tooltip: AppChartOption['tooltip'],
): AppChartOption['tooltip'] {
  if (!tooltip) return tooltip
  if (Array.isArray(tooltip)) {
    return tooltip.map((item) => ({
      appendToBody: true,
      confine: true,
      ...item,
    }))
  }
  return {
    appendToBody: true,
    confine: true,
    ...tooltip,
  }
}

export function AppChart({ option, className, ariaLabel }: AppChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const chartRef = useRef<echarts.ECharts | null>(null)

  useEffect(() => {
    const element = containerRef.current
    if (!element) return

    let chart: echarts.ECharts | null = null
    try {
      const probe = document.createElement('canvas')
      if (typeof probe.getContext !== 'function' || !probe.getContext('2d')) {
        return
      }
      chart = echarts.getInstanceByDom(element) ?? echarts.init(element)
      chartRef.current = chart
    } catch {
      // jsdom 等无完整 Canvas 实现的测试环境下安全跳过绘制。
      return
    }

    let timer: ReturnType<typeof globalThis.setTimeout> | undefined
    const scheduleResize = () => {
      if (timer) globalThis.clearTimeout(timer)
      timer = globalThis.setTimeout(() => {
        chartRef.current?.resize()
      }, 80)
    }

    const observer =
      typeof ResizeObserver !== 'undefined' ? new ResizeObserver(scheduleResize) : null
    observer?.observe(element)

    return () => {
      if (timer) globalThis.clearTimeout(timer)
      observer?.disconnect()
      chart?.dispose()
      chartRef.current = null
    }
  }, [])

  useEffect(() => {
    const chart = chartRef.current
    if (!chart) return
    // 将 tooltip 统一挂载至 body 并限制在视口内，防止被图表容器 overflow: hidden 裁切遮挡。
    const normalizedOption: AppChartOption = option.tooltip
      ? { ...option, tooltip: normalizeTooltip(option.tooltip) }
      : option
    chart.setOption(normalizedOption, { notMerge: true })
    const frame =
      typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function'
        ? window.requestAnimationFrame(() => chartRef.current?.resize())
        : undefined
    return () => {
      if (frame !== undefined && typeof window !== 'undefined') {
        window.cancelAnimationFrame(frame)
      }
    }
  }, [option])

  return (
    <div
      ref={containerRef}
      className={className ? `app-chart ${className}` : 'app-chart'}
      role="img"
      aria-label={ariaLabel}
    />
  )
}
