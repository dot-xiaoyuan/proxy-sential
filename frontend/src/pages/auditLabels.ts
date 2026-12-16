export type AuditActionDisplay = {
  label: string
  color: string
}

export type AuditOutcomeDisplay = {
  label: string
  color: string
}

const EXACT_ACTIONS: Record<string, AuditActionDisplay> = {
  'security.login': { label: '账号登录', color: 'blue' },
  'security.logout': { label: '退出登录', color: 'default' },
  'security.oidc_login': { label: '统一认证登录', color: 'blue' },
  'security.user_created': { label: '新增账号', color: 'blue' },
  'security.user_profile': { label: '修改账号信息', color: 'blue' },
  'security.user_password': { label: '重置账号密码', color: 'blue' },
  'security.user_disable': { label: '禁用账号', color: 'orange' },
  'security.user_enable': { label: '启用账号', color: 'green' },

  'license.activate': { label: '激活系统授权', color: 'geekblue' },
  'license.sync': { label: '在线同步授权', color: 'geekblue' },
  'api_token.create': { label: '签发 API Token', color: 'geekblue' },
  'api_token.revoke': { label: '吊销 API Token', color: 'orange' },
  'api_token.delete': { label: '删除 API Token', color: 'default' },

  'policies.write': { label: '保存防代理策略', color: 'purple' },
  'policies.approve': { label: '审批策略执行', color: 'purple' },
  'policies.execute': { label: '触发策略执行', color: 'orange' },
  'policies.revoke': { label: '撤销策略执行', color: 'orange' },
  'policies.cancel': { label: '取消策略执行', color: 'default' },
  'shared_access.scoring_config.update': { label: '更新共享评分规则', color: 'purple' },
  'shared_access.scoring_config.reset': { label: '重置共享评分规则', color: 'purple' },

  'enforcement.execute': { label: '执行处置动作', color: 'orange' },
  'enforcement.revoke': { label: '撤销处置动作', color: 'orange' },
  'enforcement.emergency_stop': { label: '全局紧急停止', color: 'red' },
  'enforcement.connector.save': { label: '保存处置连接器', color: 'cyan' },
  'enforcement.connector.test': { label: '测试连接器连通', color: 'cyan' },
  'enforcement.4k_database.save': { label: '保存 4K 数据库配置', color: 'cyan' },
  'enforcement.4k_database.test': { label: '测试 4K 数据库连通', color: 'cyan' },
  'enforcement.4k_directory.sync': { label: '同步 4K 目录', color: 'cyan' },
  'enforcement.native_cancel': { label: '取消原生处置', color: 'orange' },

  'integration.identity_bridge.configure': { label: '配置身份桥接', color: 'cyan' },
  'integration.identity_bridge.catalog': { label: '同步 4K 身份目录', color: 'cyan' },
  'identity_bridge.quarantine.clear': { label: '清理桥接隔离队列', color: 'cyan' },
  'identity.batch_replayed': { label: '重放身份同步批次', color: 'cyan' },

  'organization.update': { label: '更新组织架构', color: 'blue' },
  'device_name_note': { label: '修改设备备注', color: 'default' },
  'export.create': { label: '发起数据导出', color: 'default' },
  'export.complete': { label: '完成数据导出', color: 'green' },
  'export.cancel': { label: '取消数据导出', color: 'default' },
  'export.persist_failed': { label: '数据导出失败', color: 'red' },

  'behavior_anomaly.scan': { label: '异常行为巡检', color: 'cyan' },
  'behavior_anomaly.review': { label: '复核异常行为', color: 'purple' },
  'behavior_anomaly.config': { label: '更新异常检测配置', color: 'purple' },
  'behavior_anomaly.config_update': { label: '更新异常检测配置', color: 'purple' },
  'behavior_anomaly.rules_import': { label: '导入异常检测规则', color: 'purple' },
  'behavior_anomaly.rule_delete': { label: '删除异常检测规则', color: 'purple' },

  'applications.update': { label: '更新应用规则库', color: 'cyan' },
  'discovery.source.configure': { label: '配置资产发现源', color: 'cyan' },
  'discovery.poll': { label: '触发资产采集', color: 'cyan' },
  'discovery.stop': { label: '停止资产采集', color: 'orange' },
  'discovery.scan.configure': { label: '配置资产扫描任务', color: 'cyan' },
  'discovery.scan.trial': { label: '发起资产试扫', color: 'cyan' },
  'discovery.scan.schedule': { label: '更新资产扫描计划', color: 'cyan' },
  'risk.exception_created': { label: '新增风险例外', color: 'purple' },
  'risk.exception_disabled': { label: '停用风险例外', color: 'default' },
  'policy-imports.preview': { label: '预览策略导入', color: 'purple' },
  'policy-imports.publish': { label: '发布策略导入', color: 'purple' },
  'shared_access.review.conclude': { label: '保存共享复核结论', color: 'purple' },
  'shared_access.disconnect.confirm': { label: '确认指定账号下线', color: 'orange' },
  'shared_access.task.submit': { label: '提交共享核查任务', color: 'default' },
  'device-fingerprint-library.update': { label: '更新设备特征库', color: 'cyan' },
  'device-fingerprint-library.import': { label: '导入设备特征库', color: 'cyan' },

  'ai_relay.indicator_created': { label: '新增 AI 域名规则', color: 'purple' },
  'ai_relay.indicator_updated': { label: '更新 AI 域名规则', color: 'purple' },
  'ai_relay.indicator_deleted': { label: '删除 AI 域名规则', color: 'purple' },
  'destination_target.rule_created': { label: '新增目标地址规则', color: 'purple' },
  'destination_target.rule_updated': { label: '更新目标地址规则', color: 'purple' },
  'destination_target.rule_deleted': { label: '删除目标地址规则', color: 'purple' },
  'proxy_protocol.process': { label: '代理协议识别处理', color: 'default' },
}

/** 将后端英文点分操作标识映射为可读中文名称与语义配色 */
export function formatAuditAction(raw?: string): AuditActionDisplay {
  const action = (raw ?? '').trim()
  if (!action) return { label: '—', color: 'default' }
  if (EXACT_ACTIONS[action]) return EXACT_ACTIONS[action]
  if (action.startsWith('policy.whitelist.') || action.startsWith('whitelist.'))
    return { label: '白名单管理', color: 'green' }
  if (action.startsWith('policy.blacklist.') || action.startsWith('blacklist.'))
    return { label: '黑名单管理', color: 'red' }
  if (action.startsWith('campus_exception.')) return { label: '校园例外管理', color: 'purple' }
  if (action.startsWith('integration.srun4k.') || action.startsWith('srun4k.'))
    return { label: 'Srun 4K 认证对接', color: 'cyan' }
  if (action.startsWith('notification.')) return { label: '通知通道配置', color: 'cyan' }
  if (action.startsWith('behavior_report.')) return { label: '违规上报配置', color: 'cyan' }
  if (
    action.startsWith('case.') ||
    action.startsWith('shared_review.') ||
    action.startsWith('shared_access.')
  )
    return { label: '案件与复核处理', color: 'purple' }
  if (
    action.startsWith('fingerprint.') ||
    action.startsWith('device_fingerprint.') ||
    action.startsWith('device-fingerprint-library.')
  )
    return { label: '设备特征库维护', color: 'cyan' }
  if (action.startsWith('discovery.')) return { label: '资产发现配置', color: 'cyan' }
  if (action.startsWith('security.user_')) return { label: '账号管理', color: 'blue' }
  if (action.startsWith('enforcement.')) return { label: '处置动作记录', color: 'orange' }
  if (action.startsWith('policies.') || action.startsWith('policy-imports.'))
    return { label: '策略管理', color: 'purple' }
  if (action.startsWith('task.')) return { label: '后台任务', color: 'default' }
  return { label: action, color: 'default' }
}

/** 将操作者标识转换为更清晰的可读名称 */
export function formatAuditActor(raw?: string): string {
  const actor = (raw ?? '').trim()
  if (!actor) return '—'
  if (actor === 'system') return '系统自动'
  if (actor === 'identity-bridge') return '身份同步服务'
  if (actor === 'anonymous') return '未登录访客'
  return actor
}

const API_TOKEN_SCOPE_LABELS: Record<string, string> = {
  'open-api:read': '开放查询 API',
  'mcp:read': 'MCP 服务',
}

function parseKeyValueMeta(raw?: string): Record<string, string> {
  const result: Record<string, string> = {}
  for (const part of (raw ?? '').split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const key = part.slice(0, idx).trim()
    const val = part.slice(idx + 1).trim()
    if (key) result[key] = val
  }
  return result
}

/** 将操作对象结合动作与结果上下文格式化为更易读的中文描述 */
export function formatAuditTarget(action?: string, target?: string, outcome?: string): string {
  const cleanTarget = (target ?? '').trim()
  const cleanAction = (action ?? '').trim()
  if (cleanAction.startsWith('api_token.')) {
    const meta = parseKeyValueMeta(outcome)
    const name = meta.name
    const scopes = (meta.scopes ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => API_TOKEN_SCOPE_LABELS[s] ?? s)
    if (name && scopes.length > 0) {
      return `凭证「${name}」（${scopes.join('、')}）`
    }
    if (name) {
      return `凭证「${name}」`
    }
    return cleanTarget ? `凭证 ${cleanTarget}` : '—'
  }
  if (!cleanTarget) return '—'
  return cleanTarget
}

/** 将操作结果码转换为可读中文状态与配色 */
export function formatAuditOutcome(raw?: string, action?: string): AuditOutcomeDisplay {
  const outcome = (raw ?? '').trim()
  const cleanAction = (action ?? '').trim()
  if (cleanAction === 'api_token.create' && outcome.startsWith('name=')) {
    return { label: '已签发', color: 'green' }
  }
  if (cleanAction === 'api_token.revoke' && outcome.startsWith('name=')) {
    return { label: '已吊销', color: 'orange' }
  }
  if (!outcome) return { label: '—', color: 'default' }
  const lower = outcome.toLowerCase()
  if (lower === 'succeeded' || lower === 'success' || lower === 'completed' || lower === 'ok') {
    return { label: '成功', color: 'green' }
  }
  if (lower.startsWith('completed:')) {
    return { label: '已完成', color: 'green' }
  }
  if (lower === 'saved' || lower === 'updated' || lower === 'persisted') {
    return { label: '已保存', color: 'green' }
  }
  if (lower === 'saved-disabled') {
    return { label: '已保存（停用）', color: 'default' }
  }
  if (lower.startsWith('updated:')) {
    const detail = outcome.slice(8).trim()
    return { label: detail ? `已更新（${detail}）` : '已更新', color: 'green' }
  }
  if (lower === 'deleted') {
    return { label: '已删除', color: 'default' }
  }
  if (
    lower === 'accepted' ||
    lower.startsWith('accepted:') ||
    lower === 'queued' ||
    lower === 'requested' ||
    lower === 'pending'
  ) {
    return { label: '已提交', color: 'blue' }
  }
  if (lower === 'cancelled' || lower === 'canceled') {
    return { label: '已取消', color: 'default' }
  }
  if (lower === 'confirmed') {
    return { label: '确有问题', color: 'red' }
  }
  if (lower === 'false_positive') {
    return { label: '已忽略', color: 'default' }
  }
  if (lower === 'whitelisted') {
    return { label: '已加白', color: 'green' }
  }
  if (lower === 'open') {
    return { label: '待核实', color: 'blue' }
  }
  if (lower.startsWith('findings:')) {
    return { label: `发现 ${outcome.slice(9).trim()} 条异常`, color: 'blue' }
  }
  if (lower.startsWith('source=')) {
    return { label: '已触发同步', color: 'blue' }
  }
  if (lower.startsWith('version=')) {
    return { label: `已保存（版本 ${outcome.slice(8).trim()}）`, color: 'green' }
  }
  if (lower === 'local_processing_timeout') {
    return { label: '本地处理超时', color: 'red' }
  }
  if (lower.startsWith('receipt_conflict:')) {
    return { label: '回执状态冲突', color: 'orange' }
  }
  if (lower.startsWith('dispatch stopped')) {
    return { label: '已停止下发', color: 'orange' }
  }
  if (lower.includes('read_only_succeeded')) {
    return { label: '连通正常', color: 'green' }
  }
  if (lower.startsWith('activated:')) {
    return { label: '激活成功', color: 'green' }
  }
  if (lower.startsWith('synced:')) {
    return { label: '同步成功', color: 'green' }
  }
  if (lower.startsWith('degraded:')) {
    return { label: '离线降级', color: 'gold' }
  }
  if (lower === 'enabled=true') {
    return { label: '已开启', color: 'orange' }
  }
  if (lower === 'enabled=false') {
    return { label: '已关闭', color: 'default' }
  }
  if (lower === 'failed' || lower.startsWith('failed:') || lower.includes('_failed')) {
    const detail = outcome.includes(':') ? outcome.slice(outcome.indexOf(':') + 1).trim() : ''
    return { label: detail ? `失败（${detail}）` : '失败', color: 'red' }
  }
  if (lower.startsWith('imported:')) {
    const val = outcome.slice(9).trim()
    return { label: /^\d+$/.test(val) ? `已导入 ${val} 条` : `已导入（${val}）`, color: 'green' }
  }
  if (lower.startsWith('cleared=')) {
    return { label: `已清理 ${outcome.slice(8).trim()} 条`, color: 'green' }
  }
  if (outcome.startsWith('{') && outcome.endsWith('}')) {
    return { label: '已生效', color: 'green' }
  }
  return { label: outcome, color: 'default' }
}
