import type { ManagementKeyRole, Organization, Permission, Role } from '@token-vault/shared';
import type { SessionRecord, UserRecord } from '../store/types';

export interface AdminContext {
  session: SessionRecord;
  user: UserRecord;
  org: Organization | null;
  role: Role | null;
  /**
   * Set when the request came with a management key (admin SDK) instead of a console session. `user`
   * and `session` then stand for the key (user.id is the key's id), so audit and approvals name it.
   */
  managementKey?: ManagementKeyPrincipal;
}

export interface ManagementKeyPrincipal {
  id: string;
  name: string;
  keyId: string;
  role: ManagementKeyRole;
  /** Narrows the role; null: all of the role's permissions. */
  permissions: Permission[] | null;
  /** The person who created the key: owner of the agents it registers. */
  createdBy: string;
}

declare global {
  namespace Express {
    interface Request {
      ctx?: AdminContext;
    }
  }
}
