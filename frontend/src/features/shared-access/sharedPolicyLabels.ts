// 共享策略名称与判定原因文案映射（供 features 与 pages 共用，避免 FSD 反向与循环依赖）。

const reasons: Record<string, string> = {
  authenticated_router_access: '认证出口的设备承担路由器角色',
  whitelist_suppressed: '命中有效白名单',
  feature_value_limit: '特征数量达到采集上限',
  kernel_drops: '内核采集丢包',
  parse_truncated: '报文解析截断',
  output_truncated: '采集输出裁剪',
  gateway_ownership_unavailable: '网关 MAC 没有覆盖完整事件窗口的有效地址租约',
  gateway_ownership_conflicting: '同一 IP 对应多个网关，地址归属存在冲突',
  legacy_association_without_coverage: '接入关联摘要缺少有效的逐段采集覆盖证明',
  association_same_time_conflict: '相同观测时间的接入快照内容冲突',
  association_payload_invalid: '接入关联报文结构不完整',
  confirmed_shared_observation: '共享证据已确认，事件窗口内账号归责可靠',
  shared_identity_mapping_unavailable: '观察窗口没有唯一且全程有效的身份范围映射',
  shared_identity_unknown_or_conflicting: '事件窗口内账号缺失或存在冲突',
  shared_identity_changed_within_window: '事件窗口内 IP 已更换使用账号',
  shared_session_generation_missing: '认证会话缺少可核对的代次标识',
  shared_session_generation_changed_within_window: '观察窗口内认证会话发生换代',
  shared_observation_conflict: '采集覆盖或证据存在冲突',
  router_forwarding_not_verified: '接入关系可见，但缺少路由 / NAT 转发证据，不记共享命中',
  confirmed_shared_observation_required: '当前证据未达到确认共享标准',
  incomplete_shared_observation_window: '观察窗口覆盖不完整',
  stale_or_invalid_shared_window: '共享证据已过期或时间窗口无效',
  shared_evidence_expired: '证据已过期，保留历史记录，不代表恢复正常',
  identity_source_unregistered: '身份源未注册',
  identity_source_interrupted: '身份源中断',
  identity_window_uncovered: '事件窗口前缺少完整身份快照，等待快照之后的新观察窗口',
  identity_snapshot_index_pending: '身份快照索引尚未就绪，等待新快照',
  identity_processing_pending: '身份变化仍在处理，稍后复核',
  legacy_summary_without_timing: '旧摘要缺少逐特征时间，只作为线索',
  shared_anchor_not_verified: '强证据复核未通过',
}

export function sharedReason(value: string) {
  if (value.startsWith('capture_interval_incomplete:'))
    return `采集时间段覆盖不足：${value.split(':')[1]}`
  if (value.startsWith('capture_unlocated_loss:'))
    return `采集丢包或裁剪影响本窗口：${value.split(':')[1]}`
  if (value.startsWith('capture_source_unregistered:'))
    return `采集来源未注册：${value.split(':')[1]}`
  return reasons[value] || value
}

const sharedPolicyNames: Record<string, string> = {
  'builtin:shared-access-observe': '共享上网检测策略',
  'builtin:shared-access': '共享上网防代理策略',
  'mock:dorm-4stage-record-only': '宿舍区防代理四级分级策略',
}

export function sharedPolicyLabel(policyId?: string, _revision?: number) {
  if (!policyId) return '共享上网防代理策略'
  return (
    sharedPolicyNames[policyId] ??
    (policyId.startsWith('builtin:shared-access') ? '共享上网防代理策略' : policyId)
  )
}
