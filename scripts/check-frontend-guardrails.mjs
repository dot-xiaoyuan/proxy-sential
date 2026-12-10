import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const frontendRoot = path.join(root, 'frontend')
const srcRoot = path.join(frontendRoot, 'src')

const errors = []

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) {
      walk(full, out)
    } else {
      out.push(full)
    }
  }
  return out
}

// 1. Disallow competing UI component libraries in frontend/package.json
const pkgPath = path.join(frontendRoot, 'package.json')
const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'))
const allDeps = { ...pkg.dependencies, ...pkg.devDependencies }
const bannedUiPrefixes = ['@arco-design/', '@douyinfe/semi-', '@carbon/']
for (const dep of Object.keys(allDeps)) {
  if (bannedUiPrefixes.some((p) => dep.startsWith(p))) {
    errors.push(`frontend/package.json: forbidden competing UI library "${dep}"`)
  }
}

// 2. Scan frontend/src TSX files (excluding tests and MSW mocks)
const inlineStyleRe = /\bstyle=\{\{/
const emojiRe = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u
const rawCaptureFieldRe = /\b(eve_json|suricata_raw)\b/
const configProviderThemeRe = /<ConfigProvider\b[^>]*theme=/
// Disallow placeholder words in UI string literals (excluding explicit sanitizer regex/sets)
const forbiddenPlaceholderLiteralRe = /['"`](?:未识别|未获取|未关联|未观测|未知)['"`]/
// Recurring ablation failure mode: re-implementing normalizeConfidencePercent instead of reusing ConfidenceBadge.tsx
const dupNormalizeConfidenceRe = /\bfunction\s+normalizeConfidencePercent\b|\bconst\s+normalizeConfidencePercent\s*=/
const nativeButtonTagRe = /<button\b([^>]*)>/g
const transitionAllRe = /\btransition\s*:\s*all\b/i
const lowContrastMutedRe = /(?:^|[;\s{])color\s*:\s*#94a3b8\b/i
const fontSizePxRe = /\bfont-size\s*:\s*(\d+(?:\.\d+)?)px/i
const forbiddenShadowTermRe = /影子/
const forbiddenJargonTermRe = /(?:活跃出口|共享出口|认证出口|强锚点|本页观测对象|新鲜输入|标准设备事件|标准发现事件|不启动回填|历史重算|读模型|物化更新|设备投影|明细投影|终端台账投影|追平证明|文件截止点|索引截止点|新存查链|字段待适配|语法待适配|回放样例|快照校验|上游标识|厂商类型先验|同出口|协议栈)/
const forbiddenDeprecatedConfidenceTermRe = /(?:身份置信度|设备置信度|路由器置信度|风险摘要与置信度|识别置信度)/
const redTagColorRe = /\bcolor=(?:\{?\s*['"`](?:red|error|volcano)['"`]\s*\}?)/
const descriptiveTagRe = /(?:地址已转移|设备类型|品牌推测|系统推测|虚拟设备)/
const nonViolationTagFiles = [
  'frontend/src/entities/device/',
  'frontend/src/shared/ui/DeviceTypeChips.tsx',
  'frontend/src/pages/SharedDeviceProfiles.tsx',
]

const allSrcFiles = walk(srcRoot)
const nonTestCodeFiles = allSrcFiles.filter((f) => {
  const rel = path.relative(frontendRoot, f).replaceAll(path.sep, '/')
  if (!f.endsWith('.ts') && !f.endsWith('.tsx')) return false
  if (rel.includes('.test.') || rel.includes('.spec.')) return false
  return true
})
const files = nonTestCodeFiles.filter((f) => {
  const rel = path.relative(frontendRoot, f).replaceAll(path.sep, '/')
  if (!f.endsWith('.tsx')) return false
  if (rel.startsWith('src/mocks/')) return false
  return true
})
const cssFiles = allSrcFiles.filter((f) => f.endsWith('.css'))

// 2a. Scan all non-test TS/TSX files (including mock fixtures) for forbidden "影子" user-facing term
for (const file of nonTestCodeFiles) {
  const rel = path.relative(root, file).replaceAll(path.sep, '/')
  const lines = readFileSync(file, 'utf8').split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    const lineNo = i + 1
    if (line.includes('guardrail-allow:')) continue
    const trimmed = line.trim()
    if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) continue
    if (forbiddenShadowTermRe.test(line)) {
      errors.push(`${rel}:${lineNo}: forbidden user-facing term "影子" detected; use "观察模式" or "观察评估"`)
    }
    if (forbiddenJargonTermRe.test(line)) {
      errors.push(`${rel}:${lineNo}: forbidden internal jargon detected; use plain运维中文 instead`)
    }
    if (forbiddenDeprecatedConfidenceTermRe.test(line)) {
      errors.push(`${rel}:${lineNo}: deprecated ambiguous confidence term detected; use "共享置信度" or "设备识别度"`)
    }
  }
}

for (const file of files) {
  const rel = path.relative(root, file).replaceAll(path.sep, '/')
  const content = readFileSync(file, 'utf8')
  const lines = content.split(/\r?\n/)

  if (configProviderThemeRe.test(content) && rel !== 'frontend/src/app/App.tsx') {
    errors.push(`${rel}: second ConfigProvider theme detected (theme must stay in src/app/theme.ts + App.tsx)`)
  }

  for (const match of content.matchAll(nativeButtonTagRe)) {
    const attrs = match[1]
    if (!/\btype=/.test(attrs)) {
      const lineNo = content.slice(0, match.index).split(/\r?\n/).length
      if (!lines[lineNo - 1]?.includes('guardrail-allow:')) {
        errors.push(`${rel}:${lineNo}: native <button> must declare explicit type="button"|"submit"|"reset"`)
      }
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    const lineNo = i + 1
    if (line.includes('guardrail-allow:')) continue

    if (inlineStyleRe.test(line)) {
      errors.push(`${rel}:${lineNo}: inline JSX style={{...}} is forbidden; use CSS classes/tokens`)
    }
    if (emojiRe.test(line)) {
      errors.push(`${rel}:${lineNo}: emoji in TSX is forbidden; use @ant-design/icons or SVG`)
    }
    if (rawCaptureFieldRe.test(line)) {
      errors.push(`${rel}:${lineNo}: raw capture backend field reference is forbidden in UI`)
    }
    if (forbiddenPlaceholderLiteralRe.test(line)) {
      errors.push(`${rel}:${lineNo}: forbidden missing-field placeholder literal (render empty content instead)`)
    }
    if (dupNormalizeConfidenceRe.test(line) && rel !== 'frontend/src/shared/ui/ConfidenceBadge.tsx') {
      errors.push(`${rel}:${lineNo}: duplicate normalizeConfidencePercent helper; reuse from src/shared/ui/ConfidenceBadge.tsx`)
    }
    if (
      redTagColorRe.test(line) &&
      (nonViolationTagFiles.some((prefix) => rel.startsWith(prefix)) || descriptiveTagRe.test(line))
    ) {
      errors.push(`${rel}:${lineNo}: descriptive/device-attribute <Tag> must use neutral/light colors, not red/error/volcano`)
    }
  }
}

// 3. Scan frontend/src CSS files for design-engineering floor violations
for (const file of cssFiles) {
  const rel = path.relative(root, file).replaceAll(path.sep, '/')
  const lines = readFileSync(file, 'utf8').split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    const lineNo = i + 1
    if (line.includes('guardrail-allow:')) continue

    if (transitionAllRe.test(line)) {
      errors.push(`${rel}:${lineNo}: "transition: all" is forbidden; specify explicit transition properties`)
    }
    if (lowContrastMutedRe.test(line)) {
      errors.push(`${rel}:${lineNo}: low-contrast text color "#94a3b8" (< 4.5:1 on white) is forbidden; use var(--ps-text-muted)`)
    }
    const fontMatch = line.match(fontSizePxRe)
    if (fontMatch && Number.parseFloat(fontMatch[1]) < 11) {
      errors.push(`${rel}:${lineNo}: font-size ${fontMatch[1]}px is below 11px readability floor`)
    }
  }
}

if (errors.length > 0) {
  process.stderr.write(`Frontend guardrail check failed (${errors.length}):\n`)
  for (const err of errors) {
    process.stderr.write(`  - ${err}\n`)
  }
  process.exit(1)
}

process.stdout.write(`Frontend guardrails passed (${files.length} TSX, ${cssFiles.length} CSS files checked).\n`)
