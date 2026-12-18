import type { KeyHygieneState } from './alerts';
import type { Permission } from './rbac';
import type { DualControlKind, ISODate, Role } from './types';

/**
 * Management keys (admin SDK): an organization's own platform manages Token Vault through the admin
 * API (/api/v1) with a key instead of a person's console session.
 *
 * Format: tvmk_<keyId>_<secret>. The key id is public (lookup); the whole key is checked against a
 * scrypt hash. Shown once when created or rotated.
 */
export const MANAGEMENT_KEY_PREFIX = 'tvmk_';

/** Roles a management key can have. Owner is a person's role: keys never manage members, SSO or other keys. */
export const MANAGEMENT_KEY_ROLES = ['VAULT_ADMIN', 'SECURITY_ADMIN', 'DEVELOPER', 'AUDITOR'] as const satisfies readonly Role[];
export type ManagementKeyRole = (typeof MANAGEMENT_KEY_ROLES)[number];

/**
 * Actions a management key never performs on its own: the request is held (202 DUAL_CONTROL_REQUIRED)
 * until a person approves it under Settings → Admin approvals, whether or not the organization has
 * turned dual control on for people.
 */
export const MANAGEMENT_KEY_APPROVAL_KINDS = ['reveal_production', 'grant_production', 'weaken_policy'] as const satisfies readonly DualControlKind[];

export const MANAGEMENT_KEY_LIMITS = {
  NAME_MAX: 80,
  DESCRIPTION_MAX: 300,
  /** Most keys an organization can have active at once. */
  MAX_ACTIVE: 50,
  /** Longest grace period for the previous key after a rotation. */
  MAX_GRACE_MINUTES: 7 * 24 * 60,
} as const;

export type ManagementKeyStatus = 'ACTIVE' | 'REVOKED';

/** A management key as the console and the API show it: never the key itself. */
export interface ManagementKey {
  id: string;
  name: string;
  description: string;
  role: ManagementKeyRole;
  /** Narrows the role: only these of the role's permissions apply. Null: all of the role's permissions. */
  permissions: Permission[] | null;
  status: ManagementKeyStatus;
  maskedKey: string;
  keyId: string;
  issuedAt: ISODate;
  lastUsedAt: ISODate | null;
  lastUsedIp: string | null;
  /** A rotated key still accepted until this time; null when none. */
  previousKeyExpiresAt: ISODate | null;
  createdBy: { id: string; name: string };
  createdAt: ISODate;
  revokedAt: ISODate | null;
  revokedBy: string | null;
  keyHygiene: KeyHygieneState;
}

/** Returned once, when a key is created or rotated. */
export interface IssuedManagementKey {
  key: ManagementKey;
  /** The full key. Store it now: Token Vault keeps only a hash. */
  managementKey: string;
}
