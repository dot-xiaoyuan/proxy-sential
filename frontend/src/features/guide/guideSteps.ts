import { canAccessRoute } from '../../app/navigation'
import type { Session } from '../../shared/api/types'

// 跨页引导第 5 步用于联动打开/关闭共享轨迹抽屉的浏览器自定义事件名。
export const GUIDE_OPEN_TRACE_EVENT = 'proxy-sentinel:guide-open-first-trace'
export const GUIDE_CLOSE_TRACE_EVENT = 'proxy-sentinel:guide-close-trace'

export type GuideQuickLink = {
  label: string
  to: string
}

export type GuideStepConfig = {
  id: string
  indexLabel: string
  stageLabel: string
  title: string
  summary: string
  detail: string
  route: string
  selector: string
  fallbackSelector?: string
  openFirstSharedTrace?: boolean
  quickLinks?: GuideQuickLink[]
}

export type ResolvedGuideStep = GuideStepConfig & {
  accessible: boolean
}

// 顶部全流程因果链（简洁呈现「配置 → 发现 → 打标 → 策略 → 打击时间线 → 上报」）。
export const GUIDE_FLOW_STAGES: string[] = [
  '接入认证',
  '资产发现',
  '共享打标',
  '策略条件',
  '打击时间线',
  '通知上报',
]

// 聚焦共享上网核心闭环的 7 步跨页交互引导。
export const GUIDE_STEPS: GuideStepConfig[] = [
  {
    id: 'sources',
    indexLabel: '01',
    stageLabel: '接入配置',
    title: '数据源与 4K 认证对接',
    summary: '核对镜像流量采集、4K 认证会话同步与运行诊断状态。',
    detail:
      '系统通过镜像口采集路由器与多终端流量特征，并与 4K 认证源在线会话实时关联。在此确认采集源与认证对接状态正常，是后续共享识别与账号归因的前提。',
    route: '/settings/sources',
    selector: '[data-guide="sources-root"]',
    quickLinks: [{ label: '查看运行诊断', to: '/settings/sources?tab=diagnostics' }],
  },
  {
    id: 'overview',
    indexLabel: '02',
    stageLabel: '态势总览',
    title: '防代理实时态势总览',
    summary: '掌握在线终端规模、在线路由器、确认共享账号与策略命中趋势。',
    detail:
      '总览页汇总当前在线终端数、识别出的在线路由器数、确认共享账号及策略命中走势，点击任意指标卡片即可下钻到对应明细列表。',
    route: '/overview',
    selector: '[data-guide="overview-metrics"]',
    fallbackSelector: '.app-content',
  },
  {
    id: 'devices-network',
    indexLabel: '03',
    stageLabel: '资产发现',
    title: '路由器与多终端资产发现',
    summary: '查看从镜像流量中自动识别出的私接路由器型号、归属账号与活跃度。',
    detail:
      '系统结合路由协议、TTL/握手与设备指纹自动发现私接路由器并关联终端台账，为共享行为定性提供设备级依据。',
    route: '/devices?tab=network',
    selector: '[data-guide="devices-network"]',
    quickLinks: [{ label: '查看终端列表', to: '/devices?tab=terminal' }],
  },
  {
    id: 'shared-access',
    indexLabel: '04',
    stageLabel: '共享打标',
    title: '共享上网识别与打标签',
    summary: '按「疑似共享 / 已确认共享」、置信度与路由器特征筛选排查对象。',
    detail:
      '每条记录都会标明账号/出口 IP、接入方式标签（确认路由器接入 / 疑似共享）、识别设备类型与共享置信度；顶部支持按状态、置信度区间与“仅看接入路由器”快速筛选。',
    route: '/shared-access',
    selector: '[data-guide="shared-access-list"]',
  },
  {
    id: 'shared-trace',
    indexLabel: '05',
    stageLabel: '打击时间线',
    title: '证据窗口、策略命中与打击时间线',
    summary: '展开单条共享轨迹抽屉，按时间顺序核验发现、定性、命中与处置记录。',
    detail:
      '轨迹抽屉完整串联：首次发现共享 → 路由器/多设备定性 → 持续时长观测 → 命中哪条防代理策略及触发条件 → 阶梯处置动作（观察模式下明确标注“仅记录、未执行”）。若当前页暂无记录，可切换“历史记录”查看归档轨迹。',
    route: '/shared-access',
    selector: '[data-guide="shared-trace-timeline"]',
    fallbackSelector: '[data-guide="shared-access-list"]',
    openFirstSharedTrace: true,
  },
  {
    id: 'policies',
    indexLabel: '06',
    stageLabel: '策略条件',
    title: '防代理策略条件与黑白名单',
    summary: '配置触发条件、超限设备门槛、阶梯处置动作与白名单豁免。',
    detail:
      '在此定义什么条件下触发打击：包括触发类型（共享上网/终端配额/黑名单）、设备数量阈值、持续时长、生效时段，以及“消息提醒 → 带宽降速 → 强制下线 → 封禁账号”阶梯动作；支持先用顶部账号试算验证，也可前往白名单配置豁免对象。',
    route: '/policies',
    selector: '[data-guide="policies-table"]',
    quickLinks: [
      { label: '白名单豁免', to: '/policies/whitelist' },
      { label: '黑名单管理', to: '/policies/blacklist' },
    ],
  },
  {
    id: 'notifications',
    indexLabel: '07',
    stageLabel: '台账与通知',
    title: '通知提醒、违规上报与统计报表',
    summary: '管理提醒通道与模板、行为上报流水及历史共享统计报表。',
    detail:
      '命中策略后的消息提醒通道、模板、发送记录及违规行为上报平台均在此统一配置与核验；结合统计报表与历史共享台账，可完成闭环复盘与运维审计。',
    route: '/settings/notifications',
    selector: '[data-guide="notifications-root"]',
    quickLinks: [
      { label: '统计报表', to: '/reports' },
      { label: '历史共享台账', to: '/shared-access?behavior_view=history' },
    ],
  },
]

export function splitRouteTarget(route: string): { pathname: string; search: string } {
  const idx = route.indexOf('?')
  if (idx < 0) return { pathname: route, search: '' }
  return { pathname: route.slice(0, idx), search: route.slice(idx) }
}

export function resolveGuideSteps(session: Session | null | undefined): ResolvedGuideStep[] {
  return GUIDE_STEPS.map((step) => {
    const { pathname, search } = splitRouteTarget(step.route)
    return {
      ...step,
      accessible: session ? canAccessRoute(session, pathname, search) : false,
    }
  })
}
