#!/usr/bin/env node
/**
 * Proxy Sentinel 控制面 OpenAPI v1 与 Go 错误码导出及一致性校验脚本。
 *
 * 用法：
 *   node scripts/export-api-reference.mjs --check   # 默认模式：校验文档与契约/源码一致性
 *   node scripts/export-api-reference.mjs --write   # 根据最新 OpenAPI 与 Go 源码刷新文档生成区块
 */

import { readFileSync, writeFileSync, readdirSync, existsSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const OPENAPI_PATH = path.join(ROOT_DIR, 'schemas/control-plane-v1.openapi.yaml')
const CONTROLPLANE_DIR = path.join(ROOT_DIR, 'internal/controlplane')
const API_REF_DOC_PATH = path.join(ROOT_DIR, 'docs/api/control-plane-v1-reference.md')
const ERROR_DOC_PATH = path.join(ROOT_DIR, 'docs/api/error-codes-v1.md')

const HTTP_STATUS_MAP = {
  'http.StatusBadRequest': '400',
  'http.StatusUnauthorized': '401',
  'http.StatusPaymentRequired': '402',
  'http.StatusForbidden': '403',
  'http.StatusNotFound': '404',
  'http.StatusMethodNotAllowed': '405',
  'http.StatusRequestTimeout': '408',
  'http.StatusConflict': '409',
  'http.StatusRequestEntityTooLarge': '413',
  'http.StatusUnprocessableEntity': '422',
  'http.StatusTooManyRequests': '429',
  'http.StatusInternalServerError': '500',
  'http.StatusNotImplemented': '501',
  'http.StatusBadGateway': '502',
  'http.StatusServiceUnavailable': '503',
}

// ============================================================================
// 1. 轻量零依赖 YAML 1.2 子集解析器（支持块映射、块序列、流式对象/数组、锚点与别名）
// ============================================================================

function stripYAMLComment(line) {
  let quote = null
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (quote === '"') {
      if (ch === '\\') {
        i++
        continue
      }
      if (ch === '"') quote = null
    } else if (quote === "'") {
      if (ch === "'" && line[i + 1] === "'") {
        i++
        continue
      }
      if (ch === "'") quote = null
    } else {
      if (ch === '"' || ch === "'") {
        quote = ch
      } else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
        return line.slice(0, i)
      }
    }
  }
  return line
}

function findUnquotedColon(str) {
  let quote = null
  let braceDepth = 0
  let bracketDepth = 0
  for (let i = 0; i < str.length; i++) {
    const ch = str[i]
    if (quote === '"') {
      if (ch === '\\') {
        i++
        continue
      }
      if (ch === '"') quote = null
    } else if (quote === "'") {
      if (ch === "'" && str[i + 1] === "'") {
        i++
        continue
      }
      if (ch === "'") quote = null
    } else {
      if (ch === '"' || ch === "'") quote = ch
      else if (ch === '{') braceDepth++
      else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1)
      else if (ch === '[') bracketDepth++
      else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1)
      else if (ch === ':' && braceDepth === 0 && bracketDepth === 0) {
        if (i + 1 === str.length || /\s/.test(str[i + 1])) {
          return i
        }
      }
    }
  }
  return -1
}

function parseScalar(raw, anchors) {
  const s = raw.trim()
  if (s === '' || s === 'null' || s === '~') return null
  if (s === 'true') return true
  if (s === 'false') return false
  if (s.startsWith('*')) {
    const aliasName = s.slice(1).trim()
    if (Object.prototype.hasOwnProperty.call(anchors, aliasName)) {
      return anchors[aliasName]
    }
    throw new Error(`未定义的 YAML 别名: *${aliasName}`)
  }
  if (s.startsWith('&')) {
    const sp = s.search(/\s/)
    if (sp > 1) {
      const anchorName = s.slice(1, sp)
      const val = parseFlowOrScalar(s.slice(sp + 1).trim(), anchors)
      anchors[anchorName] = val
      return val
    }
  }
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return JSON.parse(s)
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'")
  }
  if (/^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$/.test(s)) {
    return Number(s)
  }
  return s
}

function parseFlowValue(str, startIdx, anchors, inMappingValue = false) {
  let i = startIdx
  const skipWS = () => {
    while (i < str.length && /\s/.test(str[i])) i++
  }
  skipWS()
  if (str[i] === '{') {
    i++
    const obj = {}
    skipWS()
    if (str[i] === '}') {
      return [obj, i + 1]
    }
    while (i < str.length) {
      skipWS()
      if (str[i] === '}') {
        i++
        break
      }
      // 解析 key
      let key
      if (str[i] === '"' || str[i] === "'") {
        const [k, nextI] = parseFlowString(str, i)
        key = k
        i = nextI
      } else {
        let kStart = i
        while (i < str.length && str[i] !== ':' && str[i] !== '}' && str[i] !== ',') i++
        key = str.slice(kStart, i).trim()
      }
      skipWS()
      if (str[i] !== ':') {
        throw new Error(`流式映射缺少冒号: ${str.slice(startIdx, startIdx + 60)}`)
      }
      i++
      const [val, nextI] = parseFlowValue(str, i, anchors, true)
      obj[key] = val
      i = nextI
      skipWS()
      if (str[i] === ',') {
        i++
        continue
      }
      if (str[i] === '}') {
        i++
        break
      }
    }
    return [obj, i]
  }
  if (str[i] === '[') {
    i++
    const arr = []
    skipWS()
    if (str[i] === ']') {
      return [arr, i + 1]
    }
    while (i < str.length) {
      skipWS()
      if (str[i] === ']') {
        i++
        break
      }
      const [val, nextI] = parseFlowValue(str, i, anchors, false)
      arr.push(val)
      i = nextI
      skipWS()
      if (str[i] === ',') {
        i++
        continue
      }
      if (str[i] === ']') {
        i++
        break
      }
    }
    return [arr, i]
  }
  if (str[i] === '"' || str[i] === "'") {
    return parseFlowString(str, i)
  }
  // 无引号流式标量：在流式映射值中，若逗号后不构成下一个 "key:" 键值对，则视作普通文本逗号
  let start = i
  while (i < str.length && str[i] !== '}' && str[i] !== ']') {
    if (str[i] === ',') {
      if (!inMappingValue) break
      const restAfterComma = str.slice(i + 1)
      const nextStop = restAfterComma.search(/[},]/)
      const segment = nextStop === -1 ? restAfterComma : restAfterComma.slice(0, nextStop)
      if (/^\s*("[^"]*"|'[^']*'|[^:\s][^:]*?)\s*:(\s|$)/.test(segment)) {
        break
      }
    }
    i++
  }
  return [parseScalar(str.slice(start, i), anchors), i]
}

function parseFlowString(str, startIdx) {
  const quote = str[startIdx]
  let i = startIdx + 1
  let out = ''
  if (quote === '"') {
    while (i < str.length) {
      if (str[i] === '\\' && i + 1 < str.length) {
        const next = str[i + 1]
        if (next === 'n') out += '\n'
        else if (next === 't') out += '\t'
        else if (next === 'r') out += '\r'
        else out += next
        i += 2
        continue
      }
      if (str[i] === '"') {
        return [out, i + 1]
      }
      out += str[i++]
    }
  } else {
    while (i < str.length) {
      if (str[i] === "'" && str[i + 1] === "'") {
        out += "'"
        i += 2
        continue
      }
      if (str[i] === "'") {
        return [out, i + 1]
      }
      out += str[i++]
    }
  }
  return [out, i]
}

function parseFlowOrScalar(raw, anchors) {
  const s = raw.trim()
  if (s.startsWith('{') || s.startsWith('[')) {
    const [val] = parseFlowValue(s, 0, anchors)
    return val
  }
  return parseScalar(s, anchors)
}

function parseYAML(text) {
  const rawLines = text.split(/\r?\n/)
  const tokens = []
  for (let idx = 0; idx < rawLines.length; idx++) {
    const rawLine = rawLines[idx]
    const cleaned = stripYAMLComment(rawLine)
    if (cleaned.trim() === '' || cleaned.trim() === '---' || cleaned.trim() === '...') continue
    const indent = cleaned.length - cleaned.trimStart().length
    tokens.push({ indent, text: cleaned.trim(), rawLine, line: idx + 1 })
  }

  const anchors = {}
  let pos = 0

  function consumeBlockScalar(parentIndent, style) {
    const startIdx = pos
    if (startIdx >= tokens.length || tokens[startIdx].indent <= parentIndent) {
      return ''
    }
    const baseLine = tokens[startIdx].line
    const blockIndent = tokens[startIdx].indent
    const lines = []
    let prevRawIdx = baseLine - 1
    while (pos < tokens.length && tokens[pos].indent >= blockIndent) {
      const curRawIdx = tokens[pos].line - 1
      for (let gap = prevRawIdx + 1; gap < curRawIdx; gap++) {
        if (rawLines[gap].trim() === '') lines.push('')
      }
      lines.push(tokens[pos].rawLine.slice(blockIndent))
      prevRawIdx = curRawIdx
      pos++
    }
    const folded = style.startsWith('>')
    let result = folded
      ? lines.map((l) => (l === '' ? '\n' : l.trim())).join(' ').replace(/ *\n */g, '\n')
      : lines.join('\n')
    if (style.endsWith('-')) result = result.replace(/\n+$/, '')
    else if (!style.endsWith('+')) result = result.replace(/\n+$/, '') + '\n'
    return result.trim()
  }

  function parseBlock(minIndent) {
    if (pos >= tokens.length) return null
    const first = tokens[pos]
    if (first.indent < minIndent) return null
    if (first.text === '-' || first.text.startsWith('- ')) {
      return parseSequence(first.indent)
    }
    if (findUnquotedColon(first.text) !== -1) {
      return parseMapping(first.indent)
    }
    pos++
    return parseFlowOrScalar(first.text, anchors)
  }

  function parseSequence(seqIndent) {
    const arr = []
    while (pos < tokens.length) {
      const tok = tokens[pos]
      if (tok.indent < seqIndent) break
      if (tok.indent > seqIndent) break
      if (!(tok.text === '-' || tok.text.startsWith('- '))) break

      const rest = tok.text === '-' ? '' : tok.text.slice(2).trim()
      pos++

      if (rest === '') {
        if (pos < tokens.length && tokens[pos].indent > seqIndent) {
          arr.push(parseBlock(seqIndent + 1))
        } else {
          arr.push(null)
        }
        continue
      }

      if (rest.startsWith('&') && rest.indexOf(' ') === -1 && pos < tokens.length && tokens[pos].indent > seqIndent) {
        const anchorName = rest.slice(1)
        const val = parseBlock(seqIndent + 1)
        anchors[anchorName] = val
        arr.push(val)
        continue
      }

      const colonIdx = findUnquotedColon(rest)
      if (colonIdx !== -1 && !rest.startsWith('{') && !rest.startsWith('[')) {
        // 行内起始映射项：- name: foo\n  in: query
        const itemIndent = seqIndent + 2
        const obj = {}
        assignMappingEntry(obj, rest, itemIndent)
        while (pos < tokens.length && tokens[pos].indent === itemIndent) {
          const nextTok = tokens[pos]
          if (nextTok.text === '-' || nextTok.text.startsWith('- ')) break
          pos++
          assignMappingEntry(obj, nextTok.text, itemIndent)
        }
        arr.push(obj)
      } else {
        arr.push(parseFlowOrScalar(rest, anchors))
      }
    }
    return arr
  }

  function assignMappingEntry(obj, entryText, baseIndent) {
    const colonIdx = findUnquotedColon(entryText)
    if (colonIdx === -1) {
      throw new Error(`期望映射键值对但得到: ${entryText}`)
    }
    const rawKey = entryText.slice(0, colonIdx).trim()
    const key = parseScalar(rawKey, anchors)
    const rest = entryText.slice(colonIdx + 1).trim()

    if (rest === '') {
      if (pos < tokens.length && (tokens[pos].indent > baseIndent || (tokens[pos].indent === baseIndent && (tokens[pos].text === '-' || tokens[pos].text.startsWith('- '))))) {
        obj[key] = parseBlock(baseIndent)
      } else {
        obj[key] = null
      }
      return
    }

    if (/^[|>][+-]?$/.test(rest)) {
      obj[key] = consumeBlockScalar(baseIndent, rest)
      return
    }

    if (rest.startsWith('&')) {
      const sp = rest.search(/\s/)
      if (sp === -1) {
        const anchorName = rest.slice(1)
        if (pos < tokens.length && (tokens[pos].indent > baseIndent || (tokens[pos].indent === baseIndent && (tokens[pos].text === '-' || tokens[pos].text.startsWith('- '))))) {
          const val = parseBlock(baseIndent)
          anchors[anchorName] = val
          obj[key] = val
        } else {
          anchors[anchorName] = null
          obj[key] = null
        }
        return
      }
    }

    obj[key] = parseFlowOrScalar(rest, anchors)
  }

  function parseMapping(mapIndent) {
    const obj = {}
    while (pos < tokens.length) {
      const tok = tokens[pos]
      if (tok.indent < mapIndent) break
      if (tok.indent > mapIndent) break
      if (tok.text === '-' || tok.text.startsWith('- ')) break
      pos++
      assignMappingEntry(obj, tok.text, mapIndent)
    }
    return obj
  }

  return parseBlock(0)
}

// ============================================================================
// 2. OpenAPI 契约解析与分组
// ============================================================================

const DOMAIN_RULES = [
  { prefix: '/auth/', group: '认证与会话管理', desc: '本地登录、登出及 OIDC 单点登录鉴权入口' },
  { prefix: '/session', group: '认证与会话管理', desc: '当前登录会话、权限及 CSRF Token 查询' },
  { prefix: '/license', group: '授权与许可管理', desc: '离线/在线 License 状态查询、RSA 激活与同步' },
  { prefix: '/overview', group: '运营总览与活动态势', desc: '运营总览工作台、在线指标与统计口径汇总' },
  { prefix: '/activity/', group: '运营总览与活动态势', desc: '活动态势概览及多维度统计报表' },
  { prefix: '/policies', group: '防代理策略、执行与黑白名单', desc: '防代理策略配置、延迟复验与错峰执行窗口、模拟试算' },
  { prefix: '/policy-executions', group: '防代理策略、执行与黑白名单', desc: '策略命中执行审批、人工授权、手动执行与撤销' },
  { prefix: '/policy-decisions', group: '防代理策略、执行与黑白名单', desc: '策略判定结果与共享趋势追踪' },
  { prefix: '/policy-imports', group: '防代理策略、执行与黑白名单', desc: '策略批量导入预检与发布' },
  { prefix: '/whitelist', group: '防代理策略、执行与黑白名单', desc: '防代理白名单规则维护与启停' },
  { prefix: '/blacklist', group: '防代理策略、执行与黑白名单', desc: '防代理黑名单规则维护与启停' },
  { prefix: '/shared-access/', group: '共享上网检测与复核', desc: '共享上网观察记录、人工复核队列、共享终端画像与下线预览/执行' },
  { prefix: '/proxy-reviews', group: '共享上网检测与复核', desc: '防代理案件复核队列与详情查询' },
  { prefix: '/violation-', group: '共享上网检测与复核', desc: '违规观察记录、7 天观察仪表板与本地仅记录释放预览' },
  { prefix: '/mcp', group: '共享上网检测与复核', desc: '只读 MCP JSON-RPC 观察工具接口' },
  { prefix: '/discovery/', group: '网络发现与设备资产', desc: '主动/被动设备发现源、扫描任务、位置游标与候选关联' },
  { prefix: '/router-observations', group: '网络发现与设备资产', desc: '路由器识别观察列表、摘要与详情' },
  { prefix: '/device-inventory', group: '终端档案与设备指纹', desc: '终端库存快照列表、元数据与定位游标' },
  { prefix: '/devices', group: '终端档案与设备指纹', desc: '终端档案查询与设备详情' },
  { prefix: '/device-recognition/', group: '终端档案与设备指纹', desc: '设备类型识别覆盖率汇总' },
  { prefix: '/device-signals', group: '终端档案与设备指纹', desc: '底层设备特征信号检索' },
  { prefix: '/device-fingerprint-', group: '终端档案与设备指纹', desc: '离线/在线设备特征库、规则、覆盖统计及冲突核查' },
  { prefix: '/endpoints', group: '终端档案与设备指纹', desc: '端点实名登记、名称备注证据及观察轨迹' },
  { prefix: '/accounts/', group: '终端档案与设备指纹', desc: '账号身份画像与配额查询' },
  { prefix: '/risks', group: '风险评分与 IP 取证', desc: '风险快照、流式当前态及取证明细查询' },
  { prefix: '/ips/', group: '风险评分与 IP 取证', desc: '按 IP 维度查询风险、证据、活动、设备与流量观察' },
  { prefix: '/labels', group: '风险评分与 IP 取证', desc: '人工标注标签提交' },
  { prefix: '/campus-exceptions', group: '风险评分与 IP 取证', desc: '校园基础设施例外配置' },
  { prefix: '/events', group: '标准事件与采集诊断', desc: 'ClickHouse 标准事件明细、计数与索引/正文分离检索' },
  { prefix: '/ingest/', group: '标准事件与采集诊断', desc: '采集入库健康状态、运行批次、错误与诊断信息' },
  { prefix: '/dpi/', group: 'DPI 协议流与 AI 中转识别', desc: 'DPI 深度包检测概览、协议流与指纹冲突' },
  { prefix: '/ai-relay/', group: 'DPI 协议流与 AI 中转识别', desc: 'AI 中转站域名库管理与访问使用记录' },
  { prefix: '/application-library/', group: 'DPI 协议流与 AI 中转识别', desc: '应用识别特征库任务控制' },
  { prefix: '/behavior-anomalies', group: '异常上网行为分析与外发', desc: '异常上网行为体检、规则配置与人工复核' },
  { prefix: '/behavior-reports/', group: '异常上网行为分析与外发', desc: '异常行为报告外发通道与发件箱管理' },
  { prefix: '/destination-targets/', group: '异常上网行为分析与外发', desc: '特定目标外联监测规则与命中结果' },
  { prefix: '/actions', group: '北向处置连接器与深澜 4K 集成', desc: '北向动作提交、回调、紧急停止与连接器配置' },
  { prefix: '/integrations/', group: '北向处置连接器与深澜 4K 集成', desc: '深澜 4K 接入、认证桥接、产品目录与身份事件入箱' },
  { prefix: '/system/', group: '系统运维、审计、导出与权限', desc: '系统运行状态、导出任务、异步任务、审计日志与用户/组织/通知配置' },
  { prefix: '/exports', group: '系统运维、审计、导出与权限', desc: '异步数据导出任务创建、进度查询、取消与下载' },
  { prefix: '/tasks/', group: '系统运维、审计、导出与权限', desc: '后台异步任务状态查询与取消' },
  { prefix: '/audit-logs', group: '系统运维、审计、导出与权限', desc: '全局操作审计日志与游标检索' },
  { prefix: '/users', group: '系统运维、审计、导出与权限', desc: '本地 RBAC 用户管理' },
  { prefix: '/organization', group: '系统运维、审计、导出与权限', desc: '校区、楼栋与接入点组织结构维护' },
  { prefix: '/notifications/', group: '系统运维、审计、导出与权限', desc: '处置通知模板、通知通道与发送队列管理' },
  { prefix: '/rules/', group: '系统运维、审计、导出与权限', desc: '检测规则状态查询与热加载' },
  { prefix: '/cases', group: '共享上网检测与复核', desc: '工单案件查询与处理' },
  { prefix: '/shadow', group: '系统运维、审计、导出与权限', desc: '影子任务运行状态查询' },
]

function classifyEndpointGroup(apiPath) {
  for (const rule of DOMAIN_RULES) {
    if (apiPath.startsWith(rule.prefix) || apiPath === rule.prefix.replace(/\/$/, '')) {
      return rule.group
    }
  }
  return '其他接口'
}

function summarizeSchemaRef(schemaObj) {
  if (!schemaObj || typeof schemaObj !== 'object') return '-'
  if (schemaObj.$ref) {
    return '`' + schemaObj.$ref.replace('#/components/schemas/', '').replace('#/components/responses/', '') + '`'
  }
  if (schemaObj.type === 'array' && schemaObj.items) {
    return `array\\<${summarizeSchemaRef(schemaObj.items)}\\>`
  }
  if (schemaObj.type) return `\`${schemaObj.type}\``
  return 'object'
}

function resolveParameters(rawParams, components) {
  if (!Array.isArray(rawParams)) return []
  return rawParams.map((p) => {
    if (p && p.$ref) {
      const refName = p.$ref.replace('#/components/parameters/', '')
      return components?.parameters?.[refName] || { name: refName, in: 'ref', required: false }
    }
    return p
  }).filter(Boolean)
}

function collectOpenAPIOperations(spec) {
  const ops = []
  const paths = spec.paths || {}
  const httpMethods = ['get', 'post', 'put', 'patch', 'delete']
  for (const [apiPath, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue
    const pathParams = resolveParameters(pathItem.parameters, spec.components)
    for (const method of httpMethods) {
      const op = pathItem[method]
      if (!op) continue
      const opParams = resolveParameters(op.parameters, spec.components)
      const mergedParams = [...pathParams, ...opParams]
      const paramSummary = mergedParams.length
        ? mergedParams.map((p) => `${p.name}(${p.in}${p.required ? ',必填' : ''})`).join(', ')
        : '无'
      let reqBody = '无'
      if (op.requestBody?.content) {
        const mediaTypes = Object.keys(op.requestBody.content)
        const firstMedia = op.requestBody.content[mediaTypes[0]]
        reqBody = `${mediaTypes.join('/')} (${summarizeSchemaRef(firstMedia?.schema)})`
      }
      const resParts = []
      if (op.responses && typeof op.responses === 'object') {
        for (const [code, resObj] of Object.entries(op.responses)) {
          if (resObj?.$ref) {
            resParts.push(`${code}:${resObj.$ref.replace('#/components/responses/', '')}`)
          } else {
            const ct = resObj?.content ? Object.values(resObj.content)[0] : null
            if (ct?.schema) {
              resParts.push(`${code}:${summarizeSchemaRef(ct.schema)}`)
            } else {
              resParts.push(`${code}`)
            }
          }
        }
      }
      ops.push({
        method: method.toUpperCase(),
        path: apiPath,
        group: classifyEndpointGroup(apiPath),
        operationId: op.operationId || '-',
        description: String(op.description || op.summary || '-').replace(/\r?\n/g, ' ').replace(/\|/g, '\\|'),
        params: paramSummary.replace(/\|/g, '\\|'),
        requestBody: reqBody.replace(/\|/g, '\\|'),
        responses: resParts.join('; ').replace(/\|/g, '\\|'),
      })
    }
  }
  return ops
}

// ============================================================================
// 3. Go 源码真实错误码提取与中文语义映射
// ============================================================================

const ERROR_EXACT_ZH = {
  // 认证、会话、权限与安全基础
  authentication_required: { zh: '未登录或会话已失效，需要重新登录认证。', advice: '引导用户跳转登录页，或检查 Cookie `proxy_sentinel_session` 是否有效。' },
  login_failed: { zh: '用户名/密码校验失败，或因连续失败触发登录速率限制。', advice: '提示用户核对凭据；若返回 `too many login attempts` 需等待限流窗口结束。' },
  local_auth_disabled: { zh: '当前未启用本地账号密码认证（可能处于开发环境无认证或仅 OIDC 模式）。', advice: '改用 OIDC 单点登录或检查控制面认证启动参数。' },
  bad_login_request: { zh: '登录请求体 JSON 解析失败或缺少用户名/密码字段。', advice: '确认 Content-Type 为 `application/json` 且包含 `username`、`password`。' },
  oidc_disabled: { zh: '未启用 OIDC 单点登录认证。', advice: '改用本地登录或确认服务端 OIDC 参数已正确配置。' },
  oidc_login_failed: { zh: 'OIDC 单点登录回调校验失败（state、nonce、签名或用户信息无效）。', advice: '重新发起 `/api/v1/auth/oidc/start` 登录流程并检查 IdP 时钟与回调地址。' },
  permission_denied: { zh: '当前登录角色缺少目标接口所需的 RBAC 细粒度权限。', advice: '根据 `message` 中的 `required permission` 确认角色权限矩阵，切勿绕过服务端校验。' },
  csrf_failed: { zh: '写请求缺少 `X-CSRF-Token` 请求头或与当前会话不匹配。', advice: '从 `/api/v1/auth/login` 或 `/api/v1/session` 获取 `csrf_token` 并在写请求头携带。' },
  cors_forbidden: { zh: '请求的 `Origin` 不在控制面允许的跨域白名单中。', advice: '使用同源入口访问或将合规管理端域名加入跨域允许列表。' },
  read_only: { zh: '控制面处于全局只读熔断模式（`--read-only`），当前写操作被安全策略阻断。', advice: '仅允许本地只读观察与显式放行的组织/授权/局部维护入口；确认运维窗口后方可关闭只读开关。' },
  license_required: { zh: '系统未获得有效深澜 License 授权（未激活、已过期或触发时钟回拨保护），业务接口被拦截（HTTP 402）。', advice: '管理员前往 `/settings/license` 或调用 `/api/v1/license/activate` 完成离线/在线激活。' },
  license_unavailable: { zh: 'License 授权管理器尚未初始化或存储暂不可用。', advice: '检查 PostgreSQL 连接及 `/readyz` 状态。' },
  license_activate_failed: { zh: 'License 激活或同步失败（签名为空、验签失败、机器码不匹配或已过期）。', advice: '核对 DMI UUID 机器码与 RSA 离线授权文本后重新提交。' },
  not_found: { zh: '请求的 API 路径或目标资源不存在。', advice: '核对接口版本前缀 `/api/v1` 及资源 ID。' },
  method_not_allowed: { zh: 'HTTP 请求方法不被该接口支持。', advice: '对照接口参考文档改用正确的 GET/POST/PUT/DELETE 方法。' },
  invalid_json: { zh: '请求体不是合法的 JSON 格式，或超出大小限制。', advice: '校验请求体 JSON 语法及字段类型后重发。' },
  idempotency_key_required: { zh: '请求头缺少必需的 `Idempotency-Key` 幂等键。', advice: '为每次独立业务提交生成并携带稳定的 `Idempotency-Key`（重试保持同值）。' },
  idempotency_required: { zh: '缺少 `Idempotency-Key` 请求头（本地释放观察预览接口）。', advice: '补充唯一 `Idempotency-Key` 请求头后重试。' },
  idempotency_conflict: { zh: '同一 `Idempotency-Key` 对应的请求体与历史提交不一致，拒绝重复覆盖。', advice: '若是新业务动作请更换新的 `Idempotency-Key`；重试原请求须保持请求体完全一致。' },

  // 动作、连接器与 4K 处置
  action_master_key_required: { zh: '未配置后端 `PROXY_SENTINEL_ACTION_MASTER_KEY`，无法加密保存北向连接器或 4K 凭据。', advice: '在 `0600` 权限的环境文件中配置至少 32 字节的 `PROXY_SENTINEL_ACTION_MASTER_KEY` 并重启控制面。' },
  shadow_gate_required: { zh: '真实处置模式尚未通过准入验收（需满足至少 7 天影子复核、准确率 ≥95% 且保护对象零误处置）。', advice: '保持 `mode=shadow`（仅记录、未执行）继续积累验证，严禁强行绕过门禁。' },
  callback_signature_invalid: { zh: '北向动作异步回调签名（`X-Proxy-Sentinel-Signature`）或时间戳校验失败。', advice: '核对 `HMAC-SHA256(secret, timestamp + "." + raw_body)` 算法与 5 分钟时间戳偏差窗口。' },
  native_connector_secret_not_supported: { zh: '原生深澜 4K 连接器使用授权数据库与北向 API 鉴权，不支持传入 HMAC `secret`。', advice: '移除 `secret` 字段，改由 4K 接入配置维护授权库与 API 凭据。' },
  timed_disable_not_reversible: { zh: '4K 定时禁用已提交，将按 `disable_time` 到期自动恢复；当前北向 SDK 无提前恢复接口。', advice: '向运营人员提示到期自动恢复时间，切勿伪造“已恢复”状态。' },
  disconnect_not_reversible: { zh: '强制下线属于一次性断开当前会话动作，无法撤销。', advice: '无需撤销操作，终端重新认证即可重新上线。' },
  notification_not_retractable: { zh: '通知消息已进入投递或已发送，无法撤回。', advice: '仅支持审计留痕，不支持撤回已发送通知。' },
  whitelist_suppressed: { zh: '目标账号、IP 或终端命中生效中的白名单，策略执行已被自动抑制。', advice: '如需解除抑制，请核查对应白名单条目有效期或作用域。' },
  subject_cooldown_active: { zh: '目标账号处于 5 分钟处置冷却期内，禁止重复下发断开动作。', advice: '等待冷却期结束后再刷新复核状态。' },
  explicit_confirmation_required: { zh: '执行动作前必须完成显式二次确认。', advice: '先调用预览接口获取确认摘要与令牌，经人工确认后再提交。' },

  // 策略与延迟错峰执行
  builtin_policy_read_only: { zh: '内置默认观察策略只读保护，不允许删除或修改核心保护语义。', advice: '如需自定义规则请新建自定义策略或调整允许配置的参数项。' },
  policy_changed: { zh: '策略修订版本已发生变化（乐观锁冲突）。', advice: '重新拉取最新策略详情与 `revision` 后再提交更新。' },
  approval_changed: { zh: '待确认的会话、策略或证据快照已发生变化。', advice: '重新调用 `approval-preview` 获取最新确认上下文后再提交审批。' },

  // 4K 同步与桥接
  srun4k_secure_connection_required: { zh: '提交或配置 4K 敏感凭据时必须通过 HTTPS 或本机回环安全通道访问。', advice: '通过 HTTPS 入口或 SSH 本地端口转发访问控制面。' },
  srun4k_host_conflict: { zh: '4K 接入目标主机地址冲突或与既有来源配置不兼容。', advice: '检查是否与其他 4K 接入或托管桥接配置冲突。' },
  four_k_identity_snapshot_stale: { zh: '4K 在线身份快照已超过允许新鲜度窗口，暂阻断高风险自动动作。', advice: '检查 4K 在线 Redis 连通性及身份同步任务运行状态。' },
  four_k_product_snapshot_stale: { zh: '4K 产品与控制目录快照已过期。', advice: '触发 4K 目录同步或排查目录 Redis（16382）连通性。' },
  identity_inbox_full: { zh: '认证身份事件入箱队列已满，触发背压保护（HTTP 429）。', advice: '按响应头 `Retry-After` 退避重试，保留原批次与 `Idempotency-Key`。' },
  identity_inbox_unavailable: { zh: '认证身份入箱存储暂不可用。', advice: '保留原批次与 `Idempotency-Key` 并在退避后重试（切勿丢弃批次）。' },
  identity_inbox_paused: { zh: '当前身份范围入箱通道已暂停。', advice: '检查身份接入范围启用状态或控制面维护状态。' },
  identity_cutover_not_active: { zh: '当前身份来源尚未完成激活切换（cutover），暂不接收增量批次。', advice: '先完成身份来源激活或检查来源绑定配置。' },
  identity_batch_conflict: { zh: '相同 `Idempotency-Key` 提交了内容哈希不同的身份事件批次。', advice: '核对上游重发逻辑，确保重试使用完全一致的原始批次载荷。' },
  mixed_identity_scope: { zh: '同一身份批次中混入了多个不同的校区（campus_id）或接入域（access_domain）。', advice: '按单一完整授权作用域拆分批次后分别投递。' },
  identity_source_not_registered: { zh: '请求携带的身份来源未在控制面登记或已被停用。', advice: '在后台或配置文件核对 `identity-sources.json` 来源登记信息。' },
  identity_source_cancelled: { zh: '身份来源归属校验请求被取消。', advice: '保留当前批次并在网络稳定后重试。' },
  identity_source_timeout: { zh: '身份来源归属校验超时。', advice: '检查 PostgreSQL 延迟并按原批次重试。' },
  identity_source_unavailable: { zh: '身份来源权威配置存储暂不可用。', advice: '检查 PostgreSQL 连通性并退避重试。' },

  // 任务与导出
  task_queue_full: { zh: '异步任务队列已满（HTTP 429），系统拒绝接收新任务以保护稳定性。', advice: '等待现有任务完成后再重试提交。' },
  task_forbidden: { zh: '无权操作其他用户创建的异步任务。', advice: '使用任务创建者账号或管理员账号操作。' },
  task_committing: { zh: '规则激活任务正在提交生效阶段，不允许取消。', advice: '等待提交完成后再检查规则状态。' },
  task_terminal: { zh: '异步任务已处于终态（完成/失败/已取消），无法再次取消。', advice: '直接查询任务最终状态即可。' },
  export_not_ready: { zh: '导出文件尚未生成完毕，暂不可下载。', advice: '轮询 `/api/v1/exports/{export_id}` 直至 `status=completed`。' },
  export_forbidden: { zh: '无权访问或下载其他用户的导出任务。', advice: '由导出创建者本人或管理员获取。' },
  export_terminal: { zh: '导出任务已处于终态，不能取消。', advice: '无需继续取消，可按需新建导出任务。' },
  offline_update_required: { zh: '当前节点启用了离线特征库模式（`--device-fingerprint-auto-update=false`），禁止在线联网更新。', advice: '请使用本地校验通过的离线特征包通过 `/api/v1/device-fingerprint-library/import` 导入。' },
}

const DOMAIN_FILE_MAP = [
  { match: /^server\.go$/, domain: '认证、鉴权与核心查询' },
  { match: /^license\.go$/, domain: '授权与许可管理' },
  { match: /^actions?.*\.go$/, domain: '北向处置与连接器' },
  { match: /^authorization_database\.go$|^four_k_.*\.go$|^srun4k_.*\.go$|^native_.*\.go$|^managed_.*\.go$/, domain: '深澜 4K 集成与原生对接' },
  { match: /^identity_.*\.go$|^bridge_catalog\.go$/, domain: '身份接入与事件入箱' },
  { match: /^policies.*\.go$|^policy_.*\.go$|^product_policy_.*\.go$|^whitelist\.go$|^exceptions\.go$/, domain: '防代理策略、白黑名单与例外' },
  { match: /^shared_.*\.go$|^violation_.*\.go$/, domain: '共享上网排查与违规观察' },
  { match: /^discovery.*\.go$|^router_observations\.go$/, domain: '网络发现与路由器观察' },
  { match: /^device_.*\.go$|^endpoint_.*\.go$|^fingerprint_.*\.go$/, domain: '终端档案、设备指纹与实名登记' },
  { match: /^stream_risk_.*\.go$|^ip_traffic_observations_api\.go$|^auxiliary_pagination\.go$/, domain: '风险快照、流量观察与分页' },
  { match: /^ai_relay\.go$|^applications\.go$/, domain: 'AI 中转与 DPI 应用观测' },
  { match: /^behavior_.*\.go$|^destination_targets\.go$/, domain: '异常上网行为与外发报告' },
  { match: /^cases_.*\.go$|^case_.*\.go$|^operations\.go$|^organization_.*\.go$/, domain: '案件运营与组织架构' },
  { match: /^exports\.go$|^tasks\.go$|^audit_seek\.go$|^users\.go$|^notifications\.go$|^statistics_cache\.go$|^defense_reports\.go$/, domain: '异步任务、导出、审计、通知与系统报表' },
]

const TOKEN_ZH = {
  access: '接入', account: '账号', accounts: '账号', action: '处置动作', actions: '处置动作', activity: '活动态势',
  actor: '操作人', ai: 'AI', anomaly: '异常行为', anomalies: '异常行为',
  api: 'API 接口', application: '应用', applications: '应用观测', apply: '应用执行',
  approval: '人工审批', as: '作为', asof: '截止时间', assignee: '处理人',
  audit: '审计日志', auth: '认证', authentication: '身份认证', authorization: '授权',
  bad: '参数或格式无效', batch: '批次', batches: '批次', behavior: '异常行为',
  blacklist: '黑名单', body: '正文', bridge: '认证桥接', building: '楼栋',
  builtin: '内置', bundle: '特征包', callback: '异步回调', campus: '校园',
  cancel: '取消', cancellable: '可取消', cancelled: '已取消', candidate: '候选',
  candidates: '候选', capacity: '容量上限', case: '案件', cases: '案件',
  catalog: '目录', certificate: '证书', changed: '已变更', channel: '通道',
  chassis: '机框', check: '校验', chunk: '分片', cidr: 'CIDR 网段',
  clear: '清除', closed: '已关闭', comment: '评论', commit: '提交',
  committing: '提交中', conclusion: '复核结论', confidence: '置信度',
  config: '配置', configuration: '配置', confirmation: '二次确认',
  confirmed: '已确认', conflict: '版本或状态冲突', conflicts: '冲突',
  connector: '北向连接器', cooldown: '冷却期', cors: '跨域',
  count: '计数', coverage: '识别覆盖率', create: '创建', credential: '凭据',
  current: '当前态', cursor: '分页游标', cutover: '切换', database: '数据库',
  decision: '判定', decisions: '判定', delete: '删除', destination: '目标地址',
  detail: '详情', device: '终端设备', devices: '终端设备', diagnostic: '诊断',
  diagnostics: '诊断', directory: '目录', disable: '禁用', disabled: '已停用',
  disconnect: '强制下线', discovery: '设备发现', disposition: '处置结论',
  domain: '域名', dpi: '深度包检测', ecosystem: '生态协议', emergency: '紧急停止',
  empty: '空值', encode: '编码', encryption: '加密', endpoint: '端点',
  endpoints: '端点', error: '错误', errors: '错误', event: '事件',
  events: '事件', evidence: '取证', exception: '例外', exceptions: '例外',
  execution: '执行', executions: '执行', exists: '已存在', expired: '已过期',
  explicit: '显式', export: '导出', exports: '导出', failed: '失败',
  file: '文件', filter: '筛选条件', fingerprint: '设备指纹', flow: '流量',
  flows: '流量', forbidden: '权限不足', four: '深澜 4K', fourk: '深澜 4K',
  '4k': '深澜 4K', from: '起始时间', full: '已满', group: '分组',
  handshake: '握手', health: '健康检查', heartbeat: '心跳', history: '历史记录',
  host: '主机地址', id: '标识 ID', idempotency: '幂等键', identity: '身份',
  import: '导入', inbox: '入箱队列', incomplete: '不完整', index: '索引',
  indicator: '特征指标', ingest: '采集入库', input: '输入',
  integration: '外部集成', invalid: '格式或取值无效', inventory: '终端库存',
  ip: 'IP 地址', job: '作业', journal: '日志流水', json: 'JSON 请求体',
  k: '', key: '密钥或键', kind: '类别', label: '标注标签',
  legacy: '历史兼容', level: '级别', license: '授权许可', likely: '高概率',
  limit: '分页上限', list: '列表', load: '加载', local: '本地',
  login: '登录', logs: '日志', lookup: '检索', mac: 'MAC 地址',
  managed: '托管', management: '管理', map: '映射', master: '主密钥',
  materializer: '物化器', mcp: 'MCP 工具', method: 'HTTP 方法',
  metadata: '元数据', min: '最小阈值', mixed: '混杂', mode: '运行模式',
  name: '名称', native: '原生', network: '网络', no: '无',
  node: '节点', nonce: '一次性随机数', not: '未', note: '备注',
  notification: '通知', notifications: '通知', observation: '观察记录',
  observations: '观察记录', observe: '观察', of: '', offset: '偏移量',
  offline: '离线', oidc: 'OIDC 单点登录', only: '仅限', open: '开放状态',
  operation: '操作', organization: '组织架构', out: '超出', outbox: '发件箱',
  overflow: '溢出', overview: '总览', owned: '归属', page: '分页参数',
  pagination: '分页参数', parent: '上级节点', passive: '被动识别',
  password: '密码', path: '路径', paused: '已暂停', pending: '待处理',
  permission: '权限', persist: '持久化', plan: '执行计划', point: '点',
  policies: '策略', policy: '策略', poll: '轮询', port: '端口',
  position: '定位游标', preview: '预览', prior: '历史前置', priority: '优先级',
  probe: '探活', product: '产品', profile: '画像', profiles: '画像',
  projection: '读模型投影', protocol: '协议', proxy: '代理',
  publication: '发布清单', publish: '发布', quarantine: '隔离',
  query: '查询', queue: '队列', quota: '配额', range: '范围',
  read: '读取', readonly: '只读', ready: '就绪', reason: '原因',
  receipt: '回执', recognition: '识别', reconciliation: '对账同步',
  record: '记录', ref: '引用', refresh: '刷新', register: '注册',
  registered: '已登记', registration: '实名登记', relay: '中转站', reload: '热加载',
  replay: '重放', replayable: '可重放', report: '报告', reports: '报告',
  request: '请求', required: '缺少必填项', response: '响应',
  result: '结果', retained: '保留期', retryable: '可重试', review: '人工复核',
  reviews: '人工复核', revocable: '可撤销', revoke: '撤销', risk: '风险',
  risks: '风险', role: '角色', route: '路由', router: '路由器',
  rule: '规则', rules: '规则', run: '运行批次', runs: '运行批次',
  runtime: '运行态', save: '保存', scan: '扫描', schedule: '调度计划',
  scope: '作用域', search: '搜索', secret: '密钥', secure: '安全通道',
  session: '会话', shadow: '影子模式', shadowruns: '影子运行记录',
  shared: '共享上网', signal: '信号', signals: '信号', signature: '签名',
  simulation: '策略模拟', snapshot: '快照', source: '来源', sources: '来源',
  srun4k: '深澜 4K', stale: '已过期或陈旧', state: '状态',
  statistics: '统计', status: '状态', stop: '停止', storage: '存储',
  stream: '流式', subject: '主体', summary: '汇总', suppressed: '已抑制',
  sync: '同步', target: '目标', targets: '目标', task: '异步任务',
  template: '模板', terminal: '终态', test: '连通测试', time: '时间',
  timed: '定时', timeout: '超时', to: '结束时间', traffic: '流量',
  transition: '状态流转', trend: '趋势', trends: '趋势', trial: '试扫',
  trigger: '触发条件', type: '类型', unavailable: '服务或存储暂不可用',
  uncertain: '状态不确定', unknown: '未知', unreachable: '不可达',
  unsupported: '不支持', update: '更新', upload: '上传', url: 'URL 地址',
  usage: '使用记录', user: '用户', users: '用户', validate: '校验',
  version: '版本', violation: '违规观察', waiting: '等待中',
  whitelist: '白名单', window: '时间窗口', writable: '可写', zone: '区域',
}

function classifyErrorDomain(code, files) {
  const firstFile = (files[0] || '').split(':')[0]
  for (const rule of DOMAIN_FILE_MAP) {
    if (rule.match.test(firstFile)) return rule.domain
  }
  if (code.includes('license')) return '授权与许可管理'
  if (code.includes('whitelist') || code.includes('blacklist') || code.includes('policy')) return '防代理策略、白黑名单与例外'
  if (code.includes('shared') || code.includes('violation')) return '共享上网排查与违规观察'
  if (code.includes('4k') || code.includes('srun4k')) return '深澜 4K 集成与原生对接'
  return '系统与通用接口'
}

function tokensToZh(tokens) {
  const out = []
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i] === 'not' && tokens[i + 1] === 'found') {
      out.push('不存在')
      i++
      continue
    }
    if (tokens[i] === 'out' && tokens[i + 1] === 'of' && tokens[i + 2] === 'range') {
      out.push('超出范围')
      i += 2
      continue
    }
    if (tokens[i] === '4k' || (tokens[i] === 'four' && tokens[i + 1] === 'k')) {
      out.push('深澜 4K')
      if (tokens[i] === 'four') i++
      continue
    }
    const t = Object.prototype.hasOwnProperty.call(TOKEN_ZH, tokens[i]) ? TOKEN_ZH[tokens[i]] : tokens[i]
    if (t) out.push(t)
  }
  return out.join('')
}

function translateErrorCodeToZh(code, statuses, rawMsgs) {
  if (ERROR_EXACT_ZH[code]) {
    return ERROR_EXACT_ZH[code]
  }
  const cleanRawMsgs = rawMsgs
    .map((m) => m.replace(/^"|"$/g, '').trim())
    .filter((m) => m && !m.includes('err.Error()') && /[\u4e00-\u9fa5]/.test(m))

  const tokens = code.split('_').filter(Boolean)
  let patternZh = ''
  if (tokens[0] === 'bad' && tokens.length > 1) {
    patternZh = `${tokensToZh(tokens.slice(1))}参数或格式无效`
  } else if (tokens[0] === 'invalid' && tokens.length > 1) {
    patternZh = `${tokensToZh(tokens.slice(1))}格式或取值无效`
  } else if (tokens[0] === 'unsupported' && tokens.length > 1) {
    patternZh = `不支持的${tokensToZh(tokens.slice(1))}`
  } else if (tokens.length >= 2 && tokens[tokens.length - 2] === 'not' && tokens[tokens.length - 1] === 'found') {
    patternZh = `${tokensToZh(tokens.slice(0, -2))}不存在`
  } else if (tokens.length >= 2 && tokens[tokens.length - 2] === 'not') {
    patternZh = `${tokensToZh(tokens.slice(0, -2))}未处于${tokensToZh(tokens.slice(-1))}状态`
  } else if (tokens.length > 1 && tokens[tokens.length - 1] === 'unavailable') {
    patternZh = `${tokensToZh(tokens.slice(0, -1))}服务或存储暂不可用`
  } else if (tokens.length > 1 && tokens[tokens.length - 1] === 'failed') {
    patternZh = `${tokensToZh(tokens.slice(0, -1))}失败`
  } else if (tokens.length > 1 && tokens[tokens.length - 1] === 'required') {
    patternZh = `缺少必需的${tokensToZh(tokens.slice(0, -1))}`
  } else if (tokens.length > 1 && tokens[tokens.length - 1] === 'conflict') {
    patternZh = `${tokensToZh(tokens.slice(0, -1))}版本或状态冲突`
  } else if (tokens.length > 1 && tokens[tokens.length - 1] === 'exists') {
    patternZh = `${tokensToZh(tokens.slice(0, -1))}已存在`
  } else if (tokens.length > 1 && tokens[tokens.length - 1] === 'disabled') {
    patternZh = `${tokensToZh(tokens.slice(0, -1))}已停用`
  } else {
    patternZh = tokensToZh(tokens)
  }

  let zhSummary
  if (cleanRawMsgs.length > 0) {
    const rawText = cleanRawMsgs[0].replace(/[。；;]+$/, '')
    zhSummary = `${rawText}（${patternZh}）。`
  } else {
    zhSummary = `${patternZh}。`
  }

  const stSet = new Set(statuses)
  let advice = '核对接口文档与请求参数后重试。'
  if (stSet.has('400') || stSet.has('422')) {
    advice = '检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。'
  } else if (stSet.has('401')) {
    advice = '检查会话 Cookie 或外部集成 Bearer/HMAC 鉴权凭据是否有效。'
  } else if (stSet.has('403')) {
    advice = '核对当前账号 RBAC 权限、CSRF Token 或全局只读/白名单策略限制。'
  } else if (stSet.has('404')) {
    advice = '确认资源 ID 与请求路径拼写无误且对象尚未被删除。'
  } else if (stSet.has('409')) {
    advice = '刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。'
  } else if (stSet.has('408') || stSet.has('429')) {
    advice = '缩小查询时间窗或遵循 `Retry-After` 退避重试。'
  } else if (stSet.has('502') || stSet.has('503') || stSet.has('500')) {
    advice = '检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。'
  }
  return { zh: zhSummary, advice }
}

function normalizeStatus(rawStatus) {
  if (HTTP_STATUS_MAP[rawStatus]) return HTTP_STATUS_MAP[rawStatus]
  if (/^\d{3}$/.test(rawStatus)) return rawStatus
  if (rawStatus === 'code' || rawStatus === 'status') return '动态(4xx/5xx)'
  return rawStatus
}

function extractGoErrorCodes() {
  const files = readdirSync(CONTROLPLANE_DIR)
    .filter((f) => f.endsWith('.go') && !f.endsWith('_test.go'))
    .sort()

  const map = new Map()
  const addCode = (code, status, loc, msg) => {
    if (!code) return
    let entry = map.get(code)
    if (!entry) {
      entry = { code, statuses: new Set(), locs: [], rawMsgs: [] }
      map.set(code, entry)
    }
    entry.statuses.add(normalizeStatus(status))
    if (!entry.locs.includes(loc) && entry.locs.length < 3) entry.locs.push(loc)
    if (msg && !entry.rawMsgs.includes(msg) && entry.rawMsgs.length < 2) entry.rawMsgs.push(msg)
  }

  for (const file of files) {
    const content = readFileSync(path.join(CONTROLPLANE_DIR, file), 'utf8')
    const lines = content.split(/\r?\n/)

    // 1. 逐行扫描 writeError / writeQueryOrStorageError
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      const m = line.match(/writeError\(\s*[^,]+,\s*([^,]+?),\s*"([^"]+)"\s*,\s*(.+?)\)\s*$/)
      if (m) {
        addCode(m[2].trim(), m[1].trim(), `${file}:${i + 1}`, m[3].trim())
      }
      const m2 = line.match(/writeQueryOrStorageError\(\s*[^,]+,\s*"([^"]+)"\s*,\s*"([^"]+)"/)
      if (m2) {
        addCode(m2[1].trim(), '400', `${file}:${i + 1}`, '')
        addCode(m2[2].trim(), '503', `${file}:${i + 1}`, '')
      }
    }

    // 2. 跨行 writeError 扫描（防止格式化换行漏检）
    const multiRe = /writeError\(\s*[^,]+,\s*([^,]+?),\s*"([^"]+)"\s*,/gs
    let mm
    while ((mm = multiRe.exec(content)) !== null) {
      const lineNo = content.slice(0, mm.index).split(/\r?\n/).length
      addCode(mm[2].trim(), mm[1].trim(), `${file}:${lineNo}`, '')
    }
  }

  // 3. 补充辅助写入函数与动态结构定义的真实错误码
  const dynamicExtras = [
    ['bad_limit', '400', 'server.go:3514', '分页 limit 参数无效'],
    ['bad_cursor', '400', 'server.go:3516', '游标 cursor 参数无效'],
    ['bad_port', '400', 'server.go:3520', '端口参数无效'],
    ['bad_event_query', '400', 'server.go:3522', '事件查询参数无效'],
    ['identity_source_cancelled', '408', 'identity_authority.go:135', '身份来源校验已取消，请重试'],
    ['identity_source_timeout', '408', 'identity_authority.go:137', '身份来源校验超时，请重试'],
    ['identity_source_unavailable', '503', 'identity_authority.go:139', '身份来源配置暂不可用，请重试'],
    ['identity_source_not_registered', '403', 'identity_authority.go:141', '身份来源未注册或未授权'],
    ['license_required', '402', 'license.go:151', '系统未获得有效授权，请先前往授权管理页面激活'],
    ['read_audit_logs_failed', '503', 'audit_seek.go:30', '读取审计日志失败'],
    ['whitelist_unavailable', '503', 'whitelist.go:326', '白名单读取或保存失败'],
    ['bad_whitelist', '400', 'whitelist.go:326', '请提交有效的白名单配置'],
    ['whitelist_not_found', '404', 'whitelist.go:326', '白名单记录或接口不存在'],
    ['whitelist_conflict', '409', 'whitelist.go:326', '白名单版本冲突或重复条目'],
    ['blacklist_unavailable', '503', 'whitelist.go:327', '黑名单读取或保存失败'],
    ['bad_blacklist', '400', 'whitelist.go:327', '请提交有效的黑名单配置'],
    ['blacklist_not_found', '404', 'whitelist.go:327', '黑名单记录或接口不存在'],
    ['blacklist_conflict', '409', 'whitelist.go:327', '黑名单版本冲突或重复条目'],
  ]
  for (const [code, status, loc, msg] of dynamicExtras) {
    addCode(code, status, loc, msg)
  }

  const list = []
  for (const entry of map.values()) {
    const statuses = Array.from(entry.statuses).sort()
    const domain = classifyErrorDomain(entry.code, entry.locs)
    const { zh, advice } = translateErrorCodeToZh(entry.code, statuses, entry.rawMsgs)
    list.push({
      code: entry.code,
      statuses: statuses.join(' / '),
      domain,
      zh: zh.replace(/\|/g, '\\|'),
      advice: advice.replace(/\|/g, '\\|'),
      locs: entry.locs.join(', '),
    })
  }
  list.sort((a, b) => a.domain.localeCompare(b.domain, 'zh-CN') || a.code.localeCompare(b.code))
  return list
}

// ============================================================================
// 4. 文档生成区块渲染与块级精确比对
// ============================================================================

function renderOpenAPIGeneratedBlock(spec, ops) {
  const version = spec.info?.version || '1.0.0'
  const schemasCount = Object.keys(spec.components?.schemas || {}).length
  const responsesCount = Object.keys(spec.components?.responses || {}).length
  const lines = []

  lines.push(`- **OpenAPI 契约版本**：\`${version}\`（OpenAPI \`${spec.openapi || '3.1.0'}\`）`)
  lines.push(`- **服务基础路径**：\`${spec.servers?.[0]?.url || '/api/v1'}\``)
  lines.push(`- **对外接口总数**：\`${ops.length}\` 个 HTTP 操作`)
  lines.push(`- **公共 Schema / 响应组件数**：\`${schemasCount}\` 个模型定义，\`${responsesCount}\` 个公共错误响应`)
  lines.push('')

  // 分组目录汇总
  const byGroup = new Map()
  for (const op of ops) {
    if (!byGroup.has(op.group)) byGroup.set(op.group, [])
    byGroup.get(op.group).push(op)
  }

  lines.push('### 业务域接口规模汇总')
  lines.push('')
  lines.push('| 业务域 | 接口数量 | 说明 |')
  lines.push('| --- | ---: | --- |')
  for (const [group, items] of byGroup.entries()) {
    const rule = DOMAIN_RULES.find((r) => r.group === group)
    lines.push(`| ${group} | ${items.length} | ${rule?.desc || '控制面扩展接口'} |`)
  }
  lines.push('')

  lines.push('### 全量接口契约清单（与 `schemas/control-plane-v1.openapi.yaml` 同步）')
  lines.push('')
  for (const [group, items] of byGroup.entries()) {
    lines.push(`#### ${group}（${items.length}）`)
    lines.push('')
    lines.push('| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |')
    lines.push('| --- | --- | --- | --- | --- | --- | --- |')
    for (const op of items) {
      lines.push(`| \`${op.method}\` | \`${op.path}\` | \`${op.operationId}\` | ${op.params} | ${op.requestBody} | ${op.responses} | ${op.description} |`)
    }
    lines.push('')
  }

  const schemaNames = Object.keys(spec.components?.schemas || {}).sort()
  lines.push(`### OpenAPI 核心数据模型索引（共 ${schemaNames.length} 个）`)
  lines.push('')
  lines.push('| 模型名称（`#/components/schemas/`） | 类型 | 必填字段 | 主要属性摘要 |')
  lines.push('| --- | --- | --- | --- |')
  for (const name of schemaNames) {
    const s = spec.components.schemas[name] || {}
    const typeLabel = s.type || (s.oneOf ? 'oneOf' : s.anyOf ? 'anyOf' : 'object')
    const req = Array.isArray(s.required) && s.required.length ? s.required.map((r) => `\`${r}\``).join(', ') : '-'
    const props = s.properties ? Object.keys(s.properties) : []
    const propPreview = props.length
      ? props.slice(0, 8).map((p) => `\`${p}\``).join(', ') + (props.length > 8 ? ` 等 ${props.length} 项` : '')
      : (Array.isArray(s.enum) ? `枚举: ${s.enum.map((e) => `\`${e}\``).join(', ')}` : '-')
    lines.push(`| \`${name}\` | \`${typeLabel}\` | ${req} | ${propPreview} |`)
  }

  return lines.join('\n')
}

function renderErrorCodesGeneratedBlock(errors) {
  const lines = []
  const byDomain = new Map()
  for (const item of errors) {
    if (!byDomain.has(item.domain)) byDomain.set(item.domain, [])
    byDomain.get(item.domain).push(item)
  }

  lines.push(`- **覆盖错误码总数**：\`${errors.length}\` 个唯一业务/系统错误码（自动扫描自 \`internal/controlplane/*.go\`）`)
  lines.push(`- **业务域分类数**：\`${byDomain.size}\` 类`)
  lines.push('')
  lines.push('### 错误码域分布汇总')
  lines.push('')
  lines.push('| 业务域 | 错误码数量 |')
  lines.push('| --- | ---: |')
  for (const [domain, items] of byDomain.entries()) {
    lines.push(`| ${domain} | ${items.length} |`)
  }
  lines.push('')
  lines.push('### 全量错误码中英文映射明细表')
  lines.push('')

  for (const [domain, items] of byDomain.entries()) {
    lines.push(`#### ${domain}（${items.length}）`)
    lines.push('')
    lines.push('| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |')
    lines.push('| --- | --- | --- | --- | --- |')
    for (const e of items) {
      lines.push(`| \`${e.code}\` | \`${e.statuses}\` | ${e.zh} | ${e.advice} | \`${e.locs}\` |`)
    }
    lines.push('')
  }

  return lines.join('\n')
}

function replaceGeneratedBlock(docContent, blockName, newInner) {
  const startTag = `<!-- BEGIN GENERATED: ${blockName} -->`
  const endTag = `<!-- END GENERATED: ${blockName} -->`
  const startIdx = docContent.indexOf(startTag)
  const endIdx = docContent.indexOf(endTag)
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
    throw new Error(`文档缺少有效生成区块标记: ${startTag} ... ${endTag}`)
  }
  const before = docContent.slice(0, startIdx + startTag.length)
  const after = docContent.slice(endIdx)
  return `${before}\n${newInner.trim()}\n${after}`
}

function extractGeneratedBlock(docContent, blockName) {
  const startTag = `<!-- BEGIN GENERATED: ${blockName} -->`
  const endTag = `<!-- END GENERATED: ${blockName} -->`
  const startIdx = docContent.indexOf(startTag)
  const endIdx = docContent.indexOf(endTag)
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
    return null
  }
  return docContent.slice(startIdx + startTag.length, endIdx).trim()
}

// ============================================================================
// 5. 主流程（--write / --check）
// ============================================================================

function main() {
  const args = new Set(process.argv.slice(2))
  const writeMode = args.has('--write') || args.has('-w')

  const openapiRaw = readFileSync(OPENAPI_PATH, 'utf8')
  const spec = parseYAML(openapiRaw)
  const ops = collectOpenAPIOperations(spec)
  const errors = extractGoErrorCodes()

  const expectedApiBlock = renderOpenAPIGeneratedBlock(spec, ops).trim()
  const expectedErrBlock = renderErrorCodesGeneratedBlock(errors).trim()

  if (writeMode) {
    if (!existsSync(API_REF_DOC_PATH) || !existsSync(ERROR_DOC_PATH)) {
      console.error('目标文档尚未初始化，请先创建基础文档骨架后再执行 --write。')
      process.exit(1)
    }
    const updatedApiDoc = replaceGeneratedBlock(readFileSync(API_REF_DOC_PATH, 'utf8'), 'OPENAPI_REFERENCE', expectedApiBlock)
    const updatedErrDoc = replaceGeneratedBlock(readFileSync(ERROR_DOC_PATH, 'utf8'), 'ERROR_CODES_TABLE', expectedErrBlock)
    writeFileSync(API_REF_DOC_PATH, updatedApiDoc, 'utf8')
    writeFileSync(ERROR_DOC_PATH, updatedErrDoc, 'utf8')
    console.log(`已刷新文档: OpenAPI v${spec.info?.version || '1.0.0'} (${ops.length} 个接口) 与 ${errors.length} 个错误码。`)
    return
  }

  // --check 校验模式
  const failures = []
  if (!existsSync(API_REF_DOC_PATH)) {
    failures.push(`缺少版本化 API 文档: ${path.relative(ROOT_DIR, API_REF_DOC_PATH)}`)
  } else {
    const apiDoc = readFileSync(API_REF_DOC_PATH, 'utf8')
    const actualApiBlock = extractGeneratedBlock(apiDoc, 'OPENAPI_REFERENCE')
    if (actualApiBlock === null) {
      failures.push('API 文档缺少 <!-- BEGIN GENERATED: OPENAPI_REFERENCE --> 生成区块标记')
    } else if (actualApiBlock !== expectedApiBlock) {
      failures.push('API 文档中的 OpenAPI 生成区块与 schemas/control-plane-v1.openapi.yaml 不一致，请运行: node scripts/export-api-reference.mjs --write')
    }
    for (const op of ops) {
      const marker = `| \`${op.method}\` | \`${op.path}\` |`
      if (!apiDoc.includes(marker)) {
        failures.push(`API 文档遗漏 OpenAPI 接口: ${op.method} ${op.path}`)
        break
      }
    }
  }

  if (!existsSync(ERROR_DOC_PATH)) {
    failures.push(`缺少错误码中文映射表: ${path.relative(ROOT_DIR, ERROR_DOC_PATH)}`)
  } else {
    const errDoc = readFileSync(ERROR_DOC_PATH, 'utf8')
    const actualErrBlock = extractGeneratedBlock(errDoc, 'ERROR_CODES_TABLE')
    if (actualErrBlock === null) {
      failures.push('错误码文档缺少 <!-- BEGIN GENERATED: ERROR_CODES_TABLE --> 生成区块标记')
    } else if (actualErrBlock !== expectedErrBlock) {
      failures.push('错误码映射表与 internal/controlplane/*.go 不一致，请运行: node scripts/export-api-reference.mjs --write')
    }
    for (const e of errors) {
      if (!errDoc.includes(`\`${e.code}\``)) {
        failures.push(`错误码映射表遗漏 Go 错误码: ${e.code}`)
        break
      }
      if (!e.zh || e.zh.trim() === '' || e.zh === '。') {
        failures.push(`错误码缺少中文说明: ${e.code}`)
        break
      }
    }
  }

  if (failures.length > 0) {
    for (const msg of failures) {
      console.error(`[FAIL] ${msg}`)
    }
    process.exit(1)
  }

  console.log(`[OK] OpenAPI v${spec.info?.version || '1.0.0'} (${ops.length} operations, ${Object.keys(spec.components?.schemas || {}).length} schemas) 与 Go 错误码 (${errors.length} codes) 校验一致。`)
}

main()
