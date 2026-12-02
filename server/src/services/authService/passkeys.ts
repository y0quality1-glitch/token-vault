import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse, type AuthenticationResponseJSON, type RegistrationResponseJSON } from '@simplewebauthn/server';
import type { ConsolePasskey } from '@token-vault/shared';
import { config } from '../../config';
import { db } from '../../databases/client';
import { UserLoginsEntity, UserPasskeyEntity } from '../../entities';
import { HttpError, notFound } from '../../lib/errors';
import type { SessionRecord, UserRecord } from '../../store/types';

/**
 * Passkeys (WebAuthn) as a second factor (hardening H1b). A passkey is a key pair kept by the user's
 * device, security key or password manager; Token Vault stores the public key and checks a signature
 * over a fresh challenge. The challenge is kept on the session (one at a time, 5 minutes, single use),
 * bound to the console's relying-party id and origins (WEBAUTHN_RP_ID, WEBAUTHN_ORIGINS).
 */
const CHALLENGE_MS = 5 * 60_000;
const MAX_PASSKEYS = 10;

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');

export async function listPasskeys(userId: string): Promise<UserPasskeyEntity[]> {
  return db.find(UserPasskeyEntity, { where: { userId }, order: { createdAt: 'ASC' } });
}

export async function countPasskeys(userId: string): Promise<number> {
  return db.count(UserPasskeyEntity, { where: { userId } });
}

export const passkeyView = (p: UserPasskeyEntity): ConsolePasskey => ({ id: p.id, name: p.name, deviceType: p.deviceType, backedUp: p.backedUp, createdAt: p.createdAt, lastUsedAt: p.lastUsedAt });

async function setChallenge(session: SessionRecord, challenge: string | null) {
  await db.update(UserLoginsEntity, { tokenHash: session.tokenHash }, { webauthnChallenge: challenge, webauthnChallengeExpiresAt: challenge ? new Date(Date.now() + CHALLENGE_MS).toISOString() : null });
}

/** Takes the session's pending challenge (single use). */
async function takeChallenge(session: SessionRecord): Promise<string> {
  const row = await db.findOneBy(UserLoginsEntity, { tokenHash: session.tokenHash });
  await setChallenge(session, null);
  if (!row?.webauthnChallenge || !row.webauthnChallengeExpiresAt || Date.parse(row.webauthnChallengeExpiresAt) < Date.now()) throw new HttpError(400, 'PASSKEY_CHALLENGE_EXPIRED', 'The passkey request expired; try again');
  return row.webauthnChallenge;
}

/** Options for navigator.credentials.create(): a new passkey for this user. */
export async function registrationOptions(user: UserRecord, session: SessionRecord) {
  const existing = await listPasskeys(user.id);
  if (existing.length >= MAX_PASSKEYS) throw new HttpError(409, 'PASSKEY_LIMIT', `At most ${MAX_PASSKEYS} passkeys; remove one first`);
  const options = await generateRegistrationOptions({
    rpName: 'Token Vault',
    rpID: config.webauthnRpId,
    userName: user.email,
    userDisplayName: user.fullName,
    userID: new TextEncoder().encode(user.id),
    attestationType: 'none',
    excludeCredentials: existing.map((p) => ({ id: p.id, transports: p.transports })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
  });
  await setChallenge(session, options.challenge);
  return options;
}

/** Verifies a new passkey and stores it. */
export async function registerPasskey(user: UserRecord, session: SessionRecord, response: RegistrationResponseJSON, name: string): Promise<UserPasskeyEntity> {
  const expectedChallenge = await takeChallenge(session);
  let verified;
  try {
    verified = await verifyRegistrationResponse({ response, expectedChallenge, expectedOrigin: config.webauthnOrigins, expectedRPID: config.webauthnRpId, requireUserVerification: false });
  } catch (e) {
    throw new HttpError(400, 'PASSKEY_INVALID', `The passkey could not be verified: ${(e as Error).message}`);
  }
  if (!verified.verified) throw new HttpError(400, 'PASSKEY_INVALID', 'The passkey could not be verified');
  const info = verified.registrationInfo;
  if (await db.findOneBy(UserPasskeyEntity, { id: info.credential.id })) throw new HttpError(409, 'PASSKEY_EXISTS', 'This passkey is already registered');
  const row = Object.assign(new UserPasskeyEntity(), {
    id: info.credential.id,
    userId: user.id,
    name: name.trim().slice(0, 60) || 'Passkey',
    publicKey: b64u(info.credential.publicKey),
    counter: info.credential.counter,
    transports: info.credential.transports ?? [],
    deviceType: info.credentialDeviceType,
    backedUp: info.credentialBackedUp,
    aaguid: info.aaguid ?? null,
    createdAt: new Date().toISOString(),
    lastUsedAt: null,
  });
  await db.insert(UserPasskeyEntity, row);
  return row;
}

/** Options for navigator.credentials.get(): sign in or step up with one of this user's passkeys. */
export async function authenticationOptions(user: UserRecord, session: SessionRecord) {
  const keys = await listPasskeys(user.id);
  if (!keys.length) throw new HttpError(409, 'PASSKEY_NONE', 'You have no passkey; use your authenticator app or a recovery code');
  const options = await generateAuthenticationOptions({ rpID: config.webauthnRpId, allowCredentials: keys.map((p) => ({ id: p.id, transports: p.transports })), userVerification: 'preferred' });
  await setChallenge(session, options.challenge);
  return options;
}

/** Checks a passkey signature over the session's challenge; updates the counter. False when it does not verify. */
export async function verifyPasskey(user: UserRecord, session: SessionRecord, response: AuthenticationResponseJSON): Promise<boolean> {
  const expectedChallenge = await takeChallenge(session);
  const key = typeof response?.id === 'string' ? await db.findOneBy(UserPasskeyEntity, { id: response.id, userId: user.id }) : null;
  if (!key) return false;
  try {
    const r = await verifyAuthenticationResponse({
      response,
      expectedChallenge,
      expectedOrigin: config.webauthnOrigins,
      expectedRPID: config.webauthnRpId,
      credential: { id: key.id, publicKey: new Uint8Array(Buffer.from(key.publicKey, 'base64url')), counter: key.counter, transports: key.transports },
      requireUserVerification: false,
    });
    if (!r.verified) return false;
    await db.update(UserPasskeyEntity, { id: key.id }, { counter: r.authenticationInfo.newCounter, backedUp: r.authenticationInfo.credentialBackedUp, lastUsedAt: new Date().toISOString() });
    return true;
  } catch {
    // A bad signature, a wrong origin, or a counter that went backwards (a cloned key): refused.
    return false;
  }
}

export async function renamePasskey(userId: string, id: string, name: string) {
  const r = await db.update(UserPasskeyEntity, { id, userId }, { name: name.trim().slice(0, 60) || 'Passkey' });
  if (!r.affected) throw notFound('Passkey');
}

export async function deletePasskey(userId: string, id: string) {
  const r = await db.delete(UserPasskeyEntity, { id, userId });
  if (!r.affected) throw notFound('Passkey');
}

export async function deleteAllPasskeys(userId: string) {
  await db.delete(UserPasskeyEntity, { userId });
}
