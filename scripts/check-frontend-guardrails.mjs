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

const files = walk(srcRoot).filter((f) => {
  const rel = path.relative(frontendRoot, f).replaceAll(path.sep, '/')
  if (!f.endsWith('.tsx')) return false
  if (rel.includes('.test.') || rel.startsWith('src/mocks/')) return false
  return true
})

for (const file of files) {
  const rel = path.relative(root, file).replaceAll(path.sep, '/')
  const content = readFileSync(file, 'utf8')
  const lines = content.split(/\r?\n/)

  if (configProviderThemeRe.test(content) && rel !== 'frontend/src/app/App.tsx') {
    errors.push(`${rel}: second ConfigProvider theme detected (theme must stay in src/app/theme.ts + App.tsx)`)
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
  }
}

if (errors.length > 0) {
  process.stderr.write(`Frontend guardrail check failed (${errors.length}):\n`)
  for (const err of errors) {
    process.stderr.write(`  - ${err}\n`)
  }
  process.exit(1)
}

process.stdout.write(`Frontend guardrails passed (${files.length} TSX files checked).\n`)
