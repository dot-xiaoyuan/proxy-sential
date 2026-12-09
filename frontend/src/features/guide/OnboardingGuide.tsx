import './onboarding-guide.css'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import {
  CompassOutlined,
  PlayCircleOutlined,
  RightOutlined,
} from '@ant-design/icons'
import { Button, Drawer, Space, Tag, Tour } from 'antd'
import type { TourProps } from 'antd'

import { canAccessRoute } from '../../app/navigation'
import type { Session } from '../../shared/api/types'
import {
  GUIDE_CLOSE_TRACE_EVENT,
  GUIDE_FLOW_STAGES,
  GUIDE_OPEN_TRACE_EVENT,
  resolveGuideSteps,
  splitRouteTarget,
  type GuideQuickLink,
} from './guideSteps'

type OnboardingGuideProps = {
  session: Session
}

function routeMatches(currentPathname: string, currentSearch: string, targetRoute: string): boolean {
  const { pathname, search } = splitRouteTarget(targetRoute)
  if (currentPathname !== pathname) return false
  if (!search) return true
  const expected = new URLSearchParams(search)
  const actual = new URLSearchParams(currentSearch)
  for (const [k, v] of expected.entries()) {
    if (actual.get(k) !== v) return false
  }
  return true
}

function queryStepElement(selector: string, fallbackSelector?: string): HTMLElement | null {
  const primary = document.querySelector<HTMLElement>(selector)
  if (primary) return primary
  if (fallbackSelector) {
    return document.querySelector<HTMLElement>(fallbackSelector)
  }
  return null
}

// 系统内嵌跨页使用引导：顶栏按钮按需打开全流程清单，支持一键从头逐步高亮或点击任一步骤直达。
export function OnboardingGuide({ session }: OnboardingGuideProps) {
  const navigate = useNavigate()
  const location = useLocation()
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [tourOpen, setTourOpen] = useState(false)
  const [activeIndex, setActiveIndex] = useState(0)
  const [targetElement, setTargetElement] = useState<HTMLElement | null>(null)

  const allSteps = useMemo(() => resolveGuideSteps(session), [session])
  const tourSteps = useMemo(() => allSteps.filter((step) => step.accessible), [allSteps])
  const currentStep = tourOpen ? tourSteps[activeIndex] ?? null : null

  const closeTour = useCallback(() => {
    setTourOpen(false)
    setTargetElement(null)
    window.dispatchEvent(new CustomEvent(GUIDE_CLOSE_TRACE_EVENT))
  }, [])

  const startTourAtStepId = useCallback(
    (stepId?: string) => {
      if (tourSteps.length === 0) return
      const nextIdx = stepId ? Math.max(0, tourSteps.findIndex((s) => s.id === stepId)) : 0
      setDrawerOpen(false)
      setActiveIndex(nextIdx)
      setTourOpen(true)
    },
    [tourSteps],
  )

  const jumpOnlyToRoute = useCallback(
    (route: string) => {
      setDrawerOpen(false)
      closeTour()
      navigate(route)
    },
    [closeTour, navigate],
  )

  // 切换引导步骤时：自动跳转到目标路由、按需展开首条共享轨迹抽屉，并轮询等待懒加载 DOM 挂载。
  useEffect(() => {
    if (!tourOpen || !currentStep) return

    if (!routeMatches(location.pathname, location.search, currentStep.route)) {
      setTargetElement(null)
      navigate(currentStep.route)
    }

    if (currentStep.openFirstSharedTrace) {
      window.dispatchEvent(new CustomEvent(GUIDE_OPEN_TRACE_EVENT))
    } else {
      window.dispatchEvent(new CustomEvent(GUIDE_CLOSE_TRACE_EVENT))
    }

    let cancelled = false
    let attempts = 0
    const maxAttempts = 25

    const resolveTarget = () => {
      if (cancelled) return
      // 第 5 步需要等待轨迹抽屉内容渲染，前几次仅查找主锚点，超时后再退回列表锚点。
      const primary = document.querySelector<HTMLElement>(currentStep.selector)
      if (primary) {
        setTargetElement(primary)
        return
      }
      attempts += 1
      if (attempts >= maxAttempts) {
        setTargetElement(queryStepElement(currentStep.selector, currentStep.fallbackSelector))
        return
      }
      if (currentStep.openFirstSharedTrace && attempts === 4) {
        // 路由刚切换到 /shared-access 时再补发一次，确保组件已挂载监听。
        window.dispatchEvent(new CustomEvent(GUIDE_OPEN_TRACE_EVENT))
      }
      window.setTimeout(resolveTarget, 100)
    }

    resolveTarget()
    return () => {
      cancelled = true
    }
  }, [tourOpen, currentStep, location.pathname, location.search, navigate])

  const filterAccessibleLinks = useCallback(
    (links?: GuideQuickLink[]) =>
      (links ?? []).filter((link) => {
        const { pathname, search } = splitRouteTarget(link.to)
        return canAccessRoute(session, pathname, search)
      }),
    [session],
  )

  const antdTourSteps: TourProps['steps'] = useMemo(
    () =>
      tourSteps.map((step, idx) => {
        const links = filterAccessibleLinks(step.quickLinks)
        return {
          title: `${step.indexLabel} · ${step.title}`,
          description: (
            <div className="onboarding-tour-desc">
              <p className="onboarding-tour-text">{step.detail}</p>
              {links.length > 0 && (
                <div className="onboarding-tour-links">
                  {links.map((link) => (
                    <Button
                      key={link.to}
                      size="small"
                      type="link"
                      onClick={() => jumpOnlyToRoute(link.to)}
                    >
                      前往{link.label}
                    </Button>
                  ))}
                </div>
              )}
            </div>
          ),
          target: idx === activeIndex && targetElement ? () => targetElement : null,
          nextButtonProps: {
            children: idx === tourSteps.length - 1 ? '完成引导' : '下一步',
          },
          prevButtonProps: {
            children: '上一步',
          },
        }
      }),
    [tourSteps, activeIndex, targetElement, filterAccessibleLinks, jumpOnlyToRoute],
  )

  return (
    <>
      <Button
        className="onboarding-guide-trigger"
        data-testid="onboarding-guide-button"
        icon={<CompassOutlined aria-hidden="true" />}
        onClick={() => setDrawerOpen(true)}
        size="small"
        type="text"
      >
        使用引导
      </Button>

      <Drawer
        data-testid="onboarding-guide-drawer"
        onClose={() => setDrawerOpen(false)}
        open={drawerOpen}
        placement="right"
        size={460}
        title="共享上网治理 · 使用引导"
      >
        <div className="onboarding-guide-drawer-body">
          <div className="onboarding-flow-strip" aria-label="共享上网治理主流程">
            {GUIDE_FLOW_STAGES.map((stage, idx) => (
              <span className="onboarding-flow-node" key={stage}>
                <span>{stage}</span>
                {idx < GUIDE_FLOW_STAGES.length - 1 && (
                  <RightOutlined className="onboarding-flow-arrow" aria-hidden="true" />
                )}
              </span>
            ))}
          </div>

          <div className="onboarding-guide-actions">
            <Button
              block
              data-testid="onboarding-start-tour"
              disabled={tourSteps.length === 0}
              icon={<PlayCircleOutlined aria-hidden="true" />}
              onClick={() => startTourAtStepId()}
              type="primary"
            >
              从头开始跨页引导（共 {tourSteps.length} 步）
            </Button>
          </div>

          <div className="onboarding-guide-list">
            {allSteps.map((step) => (
              <div
                className={
                  step.accessible
                    ? 'onboarding-step-card'
                    : 'onboarding-step-card onboarding-step-card-disabled'
                }
                data-testid={`onboarding-step-card-${step.id}`}
                key={step.id}
              >
                <div className="onboarding-step-head">
                  <div className="onboarding-step-title-wrap">
                    <span className="onboarding-step-index">{step.indexLabel}</span>
                    <span className="onboarding-step-title">{step.title}</span>
                  </div>
                  <Tag color={step.accessible ? 'blue' : 'default'}>
                    {step.accessible ? step.stageLabel : '无权限'}
                  </Tag>
                </div>
                <p className="onboarding-step-summary">{step.summary}</p>
                <div className="onboarding-step-footer">
                  <Space size={8}>
                    <Button
                      disabled={!step.accessible}
                      onClick={() => startTourAtStepId(step.id)}
                      size="small"
                      type="primary"
                      ghost
                    >
                      引导查看
                    </Button>
                    <Button
                      disabled={!step.accessible}
                      onClick={() => jumpOnlyToRoute(step.route)}
                      size="small"
                      type="link"
                    >
                      直接前往
                    </Button>
                  </Space>
                </div>
              </div>
            ))}
          </div>
        </div>
      </Drawer>

      <Tour
        current={activeIndex}
        onChange={(next) => setActiveIndex(next)}
        onClose={closeTour}
        onFinish={closeTour}
        open={tourOpen && tourSteps.length > 0}
        steps={antdTourSteps}
      />
    </>
  )
}
