import type { Permission, Session } from '../api/types'

export const roleLabels: Record<string, string> = {
  viewer: '只读查看',
  reviewer: '风险复核',
  operator: '运营处置',
  admin: '系统管理员',
}

export function formatRoleLabel(role?: string): string {
  if (!role) return ''
  return roleLabels[role] ?? role
}

export function can(session: Session | undefined, permission: Permission) {
  return session?.permissions.includes(permission) ?? false
}

export function canReadLicense(session: Session | undefined): boolean {
  return can(session, 'risks:read') || can(session, 'users:manage')
}

export function canManageLicense(session: Session | undefined): boolean {
  return can(session, 'users:manage')
}
