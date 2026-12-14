import { LessThan } from 'typeorm';
import { db, type Executor } from '../../databases/client';
import { UserLoginsEntity } from '../../entities';
import { sha256Hex } from '../../lib/crypto';
import type { SessionRecord } from '../types';
import { deleteBy, insertRow, oneBy, updateBy } from './orm';

/**
 * Admin sessions (template: user_logins) persisted in Postgres so they survive restarts. The
 * token is a JWT; only its SHA-256 is stored, so a database dump does not contain usable sessions.
 */
const hash = (token: string) => sha256Hex(token);

export async function createSession(
  token: string,
  userId: string,
  organizationId: string | null,
  ttlMs: number,
  extra: { mfaPending?: boolean; sourceIp?: string | null; userAgent?: string | null; ssoConnectionId?: string | null; ssoIdpMfa?: boolean } = {},
  ex: Executor = db,
): Promise<SessionRecord> {
  const now = new Date();
  const tokenHash = hash(token);
  return insertRow(
    ex,
    UserLoginsEntity,
    { tokenHash, id: tokenHash.slice(0, 16), userId, organizationId, createdAt: now.toISOString(), expiresAt: new Date(now.getTime() + ttlMs).toISOString(), mfaPending: extra.mfaPending ?? false, mfaVerifiedAt: extra.ssoIdpMfa ? now.toISOString() : null, lastSeenAt: now.toISOString(), sourceIp: extra.sourceIp ?? null, userAgent: extra.userAgent?.slice(0, 300) ?? null, ssoConnectionId: extra.ssoConnectionId ?? null, ssoIdpMfa: extra.ssoIdpMfa ?? false },
    { tokenHash },
  );
}

/** Second factor entered: the session is complete, and fresh for step-up. */
export async function markMfaVerified(tokenHash: string, ex: Executor = db) {
  await updateBy(ex, UserLoginsEntity, { tokenHash }, { mfaPending: false, mfaVerifiedAt: new Date().toISOString() });
}

export async function touchSession(tokenHash: string, ex: Executor = db) {
  await updateBy(ex, UserLoginsEntity, { tokenHash }, { lastSeenAt: new Date().toISOString() });
}

export async function sessionsForUser(userId: string, ex: Executor = db): Promise<SessionRecord[]> {
  return ex.find(UserLoginsEntity, { where: { userId }, order: { createdAt: 'DESC' } });
}

/** Ends one of a user's sessions by its public id. */
export async function deleteUserSession(userId: string, id: string, ex: Executor = db): Promise<boolean> {
  const r = await ex.delete(UserLoginsEntity, { userId, id });
  return (r.affected ?? 0) > 0;
}

/** Ends every session of a user except one (by token hash). */
export async function deleteOtherSessions(userId: string, keepTokenHash: string | null, ex: Executor = db): Promise<number> {
  const q = ex.createQueryBuilder().delete().from(UserLoginsEntity).where('user_id = :userId', { userId });
  if (keepTokenHash) q.andWhere('token_hash <> :keep', { keep: keepTokenHash });
  return (await q.execute()).affected ?? 0;
}

/** Hardening H1c: ends every session that came from a single sign-on connection (it was changed or removed). */
export async function deleteSsoSessions(connectionId: string, ex: Executor = db): Promise<number> {
  return (await ex.delete(UserLoginsEntity, { ssoConnectionId: connectionId })).affected ?? 0;
}

export async function deleteSessionByHash(tokenHash: string, ex: Executor = db) {
  await deleteBy(ex, UserLoginsEntity, { tokenHash });
}

export async function getSession(token: string, ex: Executor = db): Promise<SessionRecord | null> {
  return oneBy(ex, UserLoginsEntity, { tokenHash: hash(token) });
}

export async function getSessionByHash(tokenHash: string, ex: Executor = db): Promise<SessionRecord | null> {
  return oneBy(ex, UserLoginsEntity, { tokenHash });
}

export async function setSessionOrganization(tokenHash: string, organizationId: string, ex: Executor = db) {
  await updateBy(ex, UserLoginsEntity, { tokenHash }, { organizationId });
}

export async function deleteSession(token: string, ex: Executor = db) {
  await deleteBy(ex, UserLoginsEntity, { tokenHash: hash(token) });
}

export async function purgeExpiredSessions(ex: Executor = db) {
  await ex.delete(UserLoginsEntity, { expiresAt: LessThan(new Date().toISOString()) });
}
