import { roleHas, type Permission } from '@token-vault/shared';
import type { AdminContext } from '../types/express';

/** The request's permission: its role's, narrowed by a management key's permission list (admin SDK). */
export function ctxHas(ctx: Pick<AdminContext, 'role' | 'managementKey'> | undefined, permission: Permission): boolean {
  if (!ctx || !roleHas(ctx.role, permission)) return false;
  const only = ctx.managementKey?.permissions;
  return !only || only.includes(permission);
}

/** Who owns what the request creates: the person, or for a management key the person who created it. */
export const ownerIdOf = (ctx: Pick<AdminContext, 'user' | 'managementKey'>): string => ctx.managementKey?.createdBy ?? ctx.user.id;
