import { expect, test } from '@playwright/test'

test.describe('Automated UI/UX Designer Probe & Design System Audit', () => {
  const routes = [
    '/overview',
    '/reports',
    '/shared-access?tab=associations',
    '/shared-access?tab=associations&behavior_view=history',
    '/shared-access?tab=reviews',
    '/actions?tab=decisions',
    '/actions?tab=actions',
    '/ai-relay',
    '/behavior-anomalies',
    '/devices',
    '/devices?tab=network',
    '/devices?tab=network&network_view=candidates',
    '/devices?tab=network&network_view=profiles',
    '/policies',
    '/policies/whitelist',
    '/policies/blacklist',
    '/settings/notifications',
    '/settings/notifications?tab=reports',
    '/settings/rules',
    '/settings/sources',
    '/settings/sources?tab=actions',
    '/settings/security',
    '/settings/security?tab=organization',
    '/settings/license',
    '/audit',
  ]
  const viewports = [
    { width: 390, height: 844 },
    { width: 743, height: 774 },
    { width: 1280, height: 800 },
    { width: 1440, height: 900 },
  ]

  test('audit responsive 3-viewport anti-overflow and element inline-style purity', async ({
    page,
  }) => {
    test.setTimeout(120_000)
    for (const viewport of viewports)
      for (const route of routes) {
        await test.step(`${viewport.width}x${viewport.height} ${route}`, async () => {
          await page.setViewportSize(viewport)
          await page.goto(route, { waitUntil: 'domcontentloaded' })
          await page.locator('.app-content').waitFor({ state: 'visible' })

          // 1. 全局与 DOM 内部容器防溢出检测
          const overflowAudit = await page.evaluate(() => {
            const docOverflow = document.documentElement.scrollWidth > window.innerWidth + 2
            const selectors = [
              '.page',
              '.surface',
              '.details-grid',
              '.sample-list',
              '.evidence-item',
            ]
            const internalOverflows: string[] = []

            selectors.forEach((sel) => {
              document.querySelectorAll(sel).forEach((el, index) => {
                const style = window.getComputedStyle(el)
                const isScrollable =
                  style.overflowX === 'auto' ||
                  style.overflowX === 'scroll' ||
                  el.querySelector('[style*="overflow-x: auto"]') !== null ||
                  el.querySelector('.ant-tabs-nav-wrap') !== null ||
                  el.querySelector('.ant-table-content') !== null

                if (!isScrollable && el.scrollWidth > el.clientWidth + 2) {
                  internalOverflows.push(
                    `${sel}[${index}] (${el.scrollWidth}px > ${el.clientWidth}px)`,
                  )
                }
              })
            })

            return { docOverflow, internalOverflows }
          })

          expect(overflowAudit.docOverflow).toBe(false)
          expect(overflowAudit.internalOverflows).toEqual([])

          // 2. 按钮与标签防竖排 nowrap 校验
          const nowrapAudit = await page.evaluate(() => {
            const elements = document.querySelectorAll(
              '.ant-btn, .ant-tag, .mock-badge, .list-cell-nowrap, .nowrap-cell, .ellipsis-cell',
            )
            const brokenElements: string[] = []
            elements.forEach((el, idx) => {
              const style = window.getComputedStyle(el)
              if (style.whiteSpace !== 'nowrap') {
                brokenElements.push(
                  `${el.tagName.toLowerCase()}.${el.className.split(' ')[0]}[${idx}]`,
                )
              }
            })
            return brokenElements
          })

          expect(nowrapAudit).toEqual([])

          // 3. 可见按钮可访问名称底线校验（杜绝无名纯图标按钮）
          const unlabeledButtons = await page.evaluate(() => {
            const buttons = document.querySelectorAll('.app-header button, .app-content button')
            const missing: string[] = []
            buttons.forEach((btn, idx) => {
              const style = window.getComputedStyle(btn)
              const rect = btn.getBoundingClientRect()
              if (
                style.display === 'none' ||
                style.visibility === 'hidden' ||
                rect.width === 0 ||
                rect.height === 0
              ) {
                return
              }
              const text = (btn.textContent ?? '').trim()
              const ariaLabel = (btn.getAttribute('aria-label') ?? '').trim()
              const ariaLabelledBy = (btn.getAttribute('aria-labelledby') ?? '').trim()
              const title = (btn.getAttribute('title') ?? '').trim()
              if (!text && !ariaLabel && !ariaLabelledBy && !title) {
                const cls = typeof btn.className === 'string' ? btn.className.split(' ')[0] : ''
                missing.push(`button.${cls}[${idx}]`)
              }
            })
            return missing
          })

          expect(unlabeledButtons).toEqual([])

          // 4. 表格与指标数字等宽对齐（tabular-nums）校验
          const nonTabularCells = await page.evaluate(() => {
            const nodes = document.querySelectorAll(
              '.ant-table-tbody .ant-table-cell, .ant-statistic-content-value',
            )
            const broken: string[] = []
            nodes.forEach((el, idx) => {
              const rect = el.getBoundingClientRect()
              if (rect.width === 0 || rect.height === 0) return
              const numeric = window.getComputedStyle(el).fontVariantNumeric
              if (!numeric.includes('tabular-nums')) {
                broken.push(`${el.tagName.toLowerCase()}[${idx}](${numeric})`)
              }
            })
            return broken.slice(0, 5)
          })

          expect(nonTabularCells).toEqual([])
        })
      }
  })

  test('cold overview becomes operable within 1.5 seconds', async ({ page, context }) => {
    await context.setExtraHTTPHeaders({ 'Cache-Control': 'no-cache' })
    const started = Date.now()
    await page.goto('/overview')
    await expect(page.getByRole('heading', { name: '防代理总览' })).toBeVisible()
    expect(Date.now() - started).toBeLessThan(1500)
  })

  test('desktop navigation and header stay fixed while content scrolls', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 })
    await page.goto('/devices')
    await expect(page.getByRole('heading', { name: '认证在线 IP', level: 1 })).toBeVisible()
    await page.locator('.app-content').evaluate((element) => {
      const probe = document.createElement('div')
      probe.dataset.scrollProbe = 'true'
      probe.style.height = '1200px'
      probe.style.flex = '0 0 1200px'
      element.append(probe)
    })
    const before = await page.evaluate(() => ({
      sider: document.querySelector('.app-sider')?.getBoundingClientRect().top,
      header: document.querySelector('.app-header')?.getBoundingClientRect().top,
      height: document.querySelector('.app-content')?.scrollHeight,
      viewportHeight: document.querySelector('.app-content')?.clientHeight,
    }))
    expect(before.height ?? 0).toBeGreaterThan(before.viewportHeight ?? 0)
    await page.locator('.app-content').evaluate((element) => element.scrollTo(0, 600))
    const after = await page.evaluate(() => ({
      sider: document.querySelector('.app-sider')?.getBoundingClientRect().top,
      header: document.querySelector('.app-header')?.getBoundingClientRect().top,
    }))
    expect(Math.abs((after.sider ?? 99) - (before.sider ?? 0))).toBeLessThanOrEqual(1)
    expect(Math.abs((after.header ?? 99) - (before.header ?? 0))).toBeLessThanOrEqual(1)
  })

  test('list pages expose primary content before filters dominate the viewport', async ({
    page,
  }) => {
    test.setTimeout(120_000)
    const probes = [
      { route: '/devices?tab=network&network_view=profiles', selector: '.compact-list-table' },
      { route: '/devices', selector: '.device-inventory-surface' },
      { route: '/actions?tab=decisions', selector: '.compact-list-table' },
      { route: '/cases', selector: '.compact-list-table' },
      { route: '/audit', selector: '.compact-list-table' },
    ]
    for (const viewport of [
      { width: 390, height: 844 },
      { width: 1280, height: 800 },
    ]) {
      await page.setViewportSize(viewport)
      for (const probe of probes) {
        await page.goto(probe.route, { waitUntil: 'domcontentloaded' })
        await page.locator('.app-content').waitFor({ state: 'visible' })
        const top = await page
          .locator(probe.selector)
          .first()
          .evaluate((element) => element.getBoundingClientRect().top)
        expect(
          top,
          `${probe.route} primary content starts too low at ${viewport.width}px`,
        ).toBeLessThan(viewport.height * 0.86)
      }
    }
  })

  test('page chrome stays compact and mobile navigation does not dominate the viewport', async ({
    page,
  }) => {
    test.setTimeout(120_000)
    for (const viewport of viewports) {
      await page.setViewportSize(viewport)
      for (const route of routes) {
        await page.goto(route, { waitUntil: 'domcontentloaded' })
        await page.locator('.app-content').waitFor({ state: 'visible' })
        const metrics = await page.evaluate(() => {
          const content = document.querySelector('.app-content')?.getBoundingClientRect()
          const header = document.querySelector('.page-header')?.getBoundingClientRect()
          return { contentTop: content?.top ?? 0, headerBottom: header?.bottom ?? 0 }
        })
        if (metrics.headerBottom > 0)
          expect(
            metrics.headerBottom - metrics.contentTop,
            `${route} page header is too tall at ${viewport.width}px`,
          ).toBeLessThan(150)
      }
    }

    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/shared-access?tab=associations')
    await page.getByRole('button', { name: '打开导航' }).click()
    const drawer = page.locator('.mobile-nav .ant-drawer-content-wrapper')
    await expect(drawer).toBeVisible()
    const drawerMetrics = await drawer.evaluate((element) => {
      const rect = element.getBoundingClientRect()
      const menuItems = [...element.querySelectorAll('.ant-menu-item,.ant-menu-submenu-title')].map(
        (item) => item.getBoundingClientRect().height,
      )
      return { width: rect.width, maxItemHeight: Math.max(...menuItems) }
    })
    expect(drawerMetrics.width).toBeLessThanOrEqual(328)
    expect(drawerMetrics.width).toBeLessThanOrEqual(390 * 0.86)
    expect(drawerMetrics.maxItemHeight).toBeLessThanOrEqual(40)
  })

  test('shared device profiles keep the table bounded and use cards on mobile', async ({
    page,
  }) => {
    for (const viewport of [
      { width: 390, height: 844 },
      { width: 1280, height: 800 },
      { width: 1440, height: 900 },
    ]) {
      await page.setViewportSize(viewport)
      await page.goto('/devices?tab=network&network_view=profiles', {
        waitUntil: 'domcontentloaded',
      })
      const table = page.locator('.compact-list-table')
      await expect(table).toBeVisible()
      await expect(table.locator('.ant-table-row').first()).toBeVisible()
      const metrics = await table.evaluate((element) => ({
        overflowing: element.scrollWidth > element.clientWidth + 2,
        documentOverflowing: document.documentElement.scrollWidth > innerWidth + 2,
        rowDisplay: getComputedStyle(element.querySelector('.ant-table-row')!).display,
      }))
      expect(metrics.overflowing).toBe(false)
      expect(metrics.documentOverflowing).toBe(false)
      if (viewport.width < 560) expect(metrics.rowDisplay).not.toBe('table-row')
    }
  })

  test('extreme unbroken strings do not trigger page-level horizontal overflow', async ({
    page,
  }) => {
    const stressTargets = [
      { route: '/devices', selector: '.ant-table-tbody .ant-table-row td' },
      { route: '/behavior-anomalies', selector: '.behavior-anomaly-phenomenon-title' },
    ]
    const extremeToken = 'ultra_long_unbroken_proxy_endpoint_identifier_2026_12_08_aa_bb_cc_dd_ee_ff_00112233445566778899'

    for (const viewport of [
      { width: 390, height: 844 },
      { width: 1280, height: 800 },
    ]) {
      await page.setViewportSize(viewport)
      for (const target of stressTargets) {
        await page.goto(target.route, { waitUntil: 'domcontentloaded' })
        await page.locator('.app-content').waitFor({ state: 'visible' })
        const injected = await page.evaluate(
          ({ selector, text }) => {
            const node = document.querySelector(selector)
            if (!node) return false
            node.textContent = text
            return true
          },
          { selector: target.selector, text: extremeToken },
        )
        if (!injected) continue
        const docOverflow = await page.evaluate(
          () => document.documentElement.scrollWidth > window.innerWidth + 2,
        )
        expect(
          docOverflow,
          `${target.route} overflowed horizontally under extreme unbroken text at ${viewport.width}px`,
        ).toBe(false)
      }
    }
  })

  test('audit 1080p, 2K and 4K high-resolution anti-overflow and balanced layout', async ({
    page,
  }) => {
    test.setTimeout(180_000)
    const highResViewports = [
      { width: 1920, height: 1080 },
      { width: 2560, height: 1440 },
      { width: 3840, height: 2160 },
    ]
    const layoutScaleRoutes = new Set([
      '/overview',
      '/shared-access?tab=associations',
      '/devices',
      '/devices?tab=network&network_view=profiles',
      '/settings/license',
      '/reports',
    ])

    for (const viewport of highResViewports) {
      await page.setViewportSize(viewport)
      for (const route of routes) {
        await test.step(`${viewport.width}x${viewport.height} ${route}`, async () => {
          await page.goto(route, { waitUntil: 'domcontentloaded' })
          await page.locator('.app-content').waitFor({ state: 'visible' })

          const audit = await page.evaluate(() => {
            const docOverflow = document.documentElement.scrollWidth > window.innerWidth + 2
            const selectors = ['.page', '.surface', '.details-grid', '.sample-list', '.evidence-item']
            const internalOverflows: string[] = []
            selectors.forEach((sel) => {
              document.querySelectorAll(sel).forEach((el, index) => {
                const style = window.getComputedStyle(el)
                const isScrollable =
                  style.overflowX === 'auto' ||
                  style.overflowX === 'scroll' ||
                  el.querySelector('[style*="overflow-x: auto"]') !== null ||
                  el.querySelector('.ant-tabs-nav-wrap') !== null ||
                  el.querySelector('.ant-table-content') !== null
                if (!isScrollable && el.scrollWidth > el.clientWidth + 2) {
                  internalOverflows.push(`${sel}[${index}] (${el.scrollWidth}px > ${el.clientWidth}px)`)
                }
              })
            })

            const brokenNowrap: string[] = []
            document
              .querySelectorAll('.ant-btn, .ant-tag, .mock-badge, .list-cell-nowrap, .nowrap-cell')
              .forEach((el, idx) => {
                if (window.getComputedStyle(el).whiteSpace !== 'nowrap') {
                  brokenNowrap.push(`${el.tagName.toLowerCase()}[${idx}]`)
                }
              })

            const contentEl = document.querySelector('.app-content')
            const pageEl = document.querySelector('.app-content .page')
            const contentStyle = contentEl ? window.getComputedStyle(contentEl) : null
            const contentRect = contentEl?.getBoundingClientRect()
            const pageRect = pageEl?.getBoundingClientRect()
            const padLeft = contentStyle ? Number.parseFloat(contentStyle.paddingLeft) || 0 : 0
            const padRight = contentStyle ? Number.parseFloat(contentStyle.paddingRight) || 0 : 0
            const innerLeft = (contentRect?.left ?? 0) + padLeft
            const innerRight = (contentRect?.right ?? 0) - padRight
            const leftGap = pageRect ? pageRect.left - innerLeft : 0
            const rightGap = pageRect ? innerRight - pageRect.right : 0

            const hasShadowTerm = (document.body.innerText || '').includes('影子')

            return {
              docOverflow,
              internalOverflows,
              brokenNowrap,
              pageWidth: pageRect?.width ?? 0,
              gapDiff: Math.abs(leftGap - rightGap),
              hasShadowTerm,
            }
          })

          expect(audit.docOverflow).toBe(false)
          expect(audit.internalOverflows).toEqual([])
          expect(audit.brokenNowrap).toEqual([])
          expect(audit.hasShadowTerm).toBe(false)

          if (layoutScaleRoutes.has(route) && viewport.width >= 2560 && audit.pageWidth > 0) {
            const minExpected = viewport.width >= 3840 ? 2100 : 1800
            expect(
              audit.pageWidth,
              `${route} did not scale up at ${viewport.width}px (${audit.pageWidth}px)`,
            ).toBeGreaterThanOrEqual(minExpected)
            expect(audit.pageWidth).toBeLessThanOrEqual(2800)
            expect(
              audit.gapDiff,
              `${route} horizontal margins unbalanced at ${viewport.width}px (diff ${audit.gapDiff}px)`,
            ).toBeLessThanOrEqual(28)
          }
        })
      }
    }
  })
})
