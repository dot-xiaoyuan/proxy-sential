import { expect, test } from '@playwright/test'

test('全流程交互式使用引导：从接入配置到共享打标、打击时间线、策略与通知上报 7 步闭环', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  const errors: string[] = []
  page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`))
  page.on('console', (msg) => {
    if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`)
  })
  page.on('response', (res) => {
    if (res.status() >= 400 && !res.url().includes('/auth/session')) {
      errors.push(`http ${res.status()} ${res.url()}`)
    }
  })

  // 1. 进入总览并打开顶栏「使用引导」抽屉
  await page.goto('/overview')
  const trigger = page.getByTestId('onboarding-guide-button')
  await expect(trigger).toBeVisible({ timeout: 15000 })
  await trigger.click()

  await expect(page.getByText('共享上网治理 · 使用引导')).toBeVisible()
  await expect(page.getByTestId('onboarding-step-card-sources')).toBeVisible()
  await expect(page.getByTestId('onboarding-step-card-shared-trace')).toBeVisible()
  await expect(page.getByTestId('onboarding-step-card-notifications')).toBeVisible()

  // 2. 启动从头跨页引导并逐步走通 7 步核心闭环
  await page.getByTestId('onboarding-start-tour').click()

  const tour = page.locator('.ant-tour')
  await expect(tour).toBeVisible({ timeout: 10000 })

  // Step 01: 数据源与 4K 认证对接
  await expect(page).toHaveURL(/\/settings\/sources/)
  await expect(tour).toContainText('01 · 数据源与 4K 认证对接')
  await tour.getByRole('button', { name: '下一步' }).click()

  // Step 02: 防代理实时态势总览
  await expect(page).toHaveURL(/\/overview/)
  await expect(tour).toContainText('02 · 防代理实时态势总览')
  await tour.getByRole('button', { name: '下一步' }).click()

  // Step 03: 路由器与多终端资产发现
  await expect(page).toHaveURL(/\/devices\?tab=network/)
  await expect(tour).toContainText('03 · 路由器与多终端资产发现')
  await tour.getByRole('button', { name: '下一步' }).click()

  // Step 04: 共享上网识别与打标签
  await expect(page).toHaveURL(/\/shared-access/)
  await expect(tour).toContainText('04 · 共享上网识别与打标签')
  await tour.getByRole('button', { name: '下一步' }).click()

  // Step 05: 自动展开首条共享轨迹抽屉并展示打击时间线
  await expect(page).toHaveURL(/\/shared-access/)
  await expect(tour).toContainText('05 · 证据窗口、策略命中与打击时间线')
  await expect(page.locator('[data-guide="shared-trace-timeline"]')).toBeVisible({ timeout: 10000 })
  await expect(page.getByText('共享与打击时间线')).toBeVisible()
  await tour.getByRole('button', { name: '下一步' }).click()

  // Step 06: 防代理策略条件与黑白名单（离开第 5 步后轨迹抽屉应自动关闭）
  await expect(page).toHaveURL(/\/policies/)
  await expect(tour).toContainText('06 · 防代理策略条件与黑白名单')
  await expect(page.getByRole('button', { name: '新建防代理策略' })).toBeEnabled()
  await expect(page.getByText('共享确认记录', { exact: true })).toHaveCount(0)
  const recordOnlyPolicyRow = page
    .locator('tr[data-row-key]')
    .filter({ has: page.getByText('共享上网四级分级策略（仅记录）', { exact: true }) })
  await expect(recordOnlyPolicyRow.getByRole('switch')).toBeEnabled()
  await expect(recordOnlyPolicyRow.getByRole('button', { name: '编辑策略' })).toBeEnabled()
  await expect(tour.getByRole('button', { name: '前往白名单豁免' })).toBeVisible()
  await tour.getByRole('button', { name: '下一步' }).click()

  // Step 07: 通知提醒、违规上报与统计报表
  await expect(page).toHaveURL(/\/settings\/notifications/)
  await expect(tour).toContainText('07 · 通知提醒、违规上报与统计报表')
  await expect(tour.getByRole('button', { name: '前往统计报表' })).toBeVisible()
  await tour.getByRole('button', { name: '完成引导' }).click()
  await expect(tour).toBeHidden()

  // 3. 验证单步直达：从抽屉直接点击第 6 步「引导查看」跳转到策略页
  await trigger.click()
  await page.getByTestId('onboarding-step-card-policies').getByRole('button', { name: '引导查看' }).click()
  await expect(page).toHaveURL(/\/policies/)
  await expect(tour).toContainText('06 · 防代理策略条件与黑白名单')
  await tour.getByRole('button', { name: '前往白名单豁免' }).click()
  await expect(page).toHaveURL(/\/policies\/whitelist/)
  await expect(tour).toBeHidden()

  expect(errors).toEqual([])
})
