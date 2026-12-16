import { ROLE_LABELS, SSO_ROLE_ORDER, type Role, type SsoRoleMapping, type SsoSettings, type SsoSettingsInput } from '@token-vault/shared';
import { config } from '../../config';
import { db, transaction } from '../../databases/client';
import { OrganizationEntity, SsoConnectionEntity, SsoIdentityEntity } from '../../entities';
import { HttpError } from '../../lib/errors';
import { newId } from '../../lib/ids';
import { OidcError, discover, issuerProblem } from '../../lib/oidc';
import { seal } from '../../lib/secret-box';
import { sessionRepo } from '../../store/repos';
import { recordEvent, userActor } from '../auditService/auditService.service';
import type { OrgContext } from '../baseService';

export const ssoRedirectUri = () => `${config.consolePublicUrl}/api/v1/auth/sso/callback`;

const ROLES = SSO_ROLE_ORDER;
const DOMAIN = /^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const CLAIM = /^[A-Za-z0-9_:./-]{1,100}$/;
const SCOPE = /^[\x21\x23-\x5B\x5D-\x7E]{1,100}$/;
const BASE_SCOPES = ['openid', 'email', 'profile'];

export function settingsView(c: SsoConnectionEntity | null, org: Pick<OrganizationEntity, 'ssoOnly'>): SsoSettings {
  return {
    enabled: c?.enabled ?? false,
    issuer: c?.issuer ?? '',
    clientId: c?.clientId ?? '',
    clientSecretSet: !!c?.clientSecret,
    extraScopes: c?.extraScopes ?? '',
    emailDomains: c?.emailDomains ?? [],
    groupsClaim: c?.groupsClaim ?? 'groups',
    roleMappings: c?.roleMappings ?? [],
    defaultRole: c?.defaultRole ?? null,
    jitProvisioning: c?.jitProvisioning ?? false,
    ssoOnly: !!org.ssoOnly,
    trustIdpMfa: c?.trustIdpMfa ?? false,
    requireVerifiedEmail: c?.requireVerifiedEmail ?? true,
    redirectUri: ssoRedirectUri(),
    updatedAt: c?.updatedAt ?? null,
    updatedBy: c?.updatedBy ? { id: c.updatedBy, name: c.updatedByName ?? '' } : null,
    lastSignInAt: c?.lastSignInAt ?? null,
  };
}

/** Checks and normalizes what the console sends; throws a 400 naming each bad field. */
export function parseSsoSettings(body: unknown, hasSecret: boolean): SsoSettingsInput {
  const b = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  const fields: Record<string, string> = {};
  const str = (k: string) => (typeof b[k] === 'string' ? (b[k] as string).trim() : '');
  const bool = (k: string, d: boolean) => (b[k] === undefined ? d : b[k] === true);

  const enabled = bool('enabled', false);
  const issuer = str('issuer').replace(/\/+$/, '');
  if (!issuer) fields.issuer = 'Enter the issuer, e.g. https://example.okta.com or https://login.microsoftonline.com/<tenant id>/v2.0';
  else if (issuer.length > 300) fields.issuer = 'At most 300 characters';
  else {
    const p = issuerProblem(issuer);
    if (p) fields.issuer = p;
  }
  const clientId = str('clientId');
  if (!clientId) fields.clientId = 'Enter the client id the provider gave this application';
  else if (clientId.length > 300) fields.clientId = 'At most 300 characters';
  const clientSecret = typeof b.clientSecret === 'string' ? b.clientSecret.trim() : '';
  if (!clientSecret && !hasSecret) fields.clientSecret = 'Enter the client secret';
  else if (clientSecret.length > 2000) fields.clientSecret = 'At most 2000 characters';

  const scopes = str('extraScopes').split(/\s+/).filter(Boolean).filter((s) => !BASE_SCOPES.includes(s));
  if (scopes.length > 10 || scopes.some((s) => !SCOPE.test(s))) fields.extraScopes = 'Up to ten scopes, separated by spaces';

  const domains = [...new Set((Array.isArray(b.emailDomains) ? b.emailDomains : []).map((d) => String(d).trim().toLowerCase().replace(/^@/, '')).filter(Boolean))];
  if (!domains.length) fields.emailDomains = 'Add at least one email domain (e.g. example.com)';
  else if (domains.length > 50) fields.emailDomains = 'At most 50 domains';
  else {
    const bad = domains.find((d) => !DOMAIN.test(d));
    if (bad) fields.emailDomains = `"${bad}" is not a domain name`;
  }

  const groupsClaim = str('groupsClaim') || 'groups';
  if (!CLAIM.test(groupsClaim)) fields.groupsClaim = 'A claim name (letters, digits, _ : . / -)';

  const raw = Array.isArray(b.roleMappings) ? b.roleMappings : [];
  const roleMappings: SsoRoleMapping[] = [];
  const seen = new Set<string>();
  raw.forEach((m, i) => {
    const group = String((m as { group?: unknown })?.group ?? '').trim();
    const role = (m as { role?: unknown })?.role as Role;
    if (!group || group.length > 300) fields[`roleMappings.${i}.group`] = 'A group (at most 300 characters)';
    else if (seen.has(group)) fields[`roleMappings.${i}.group`] = 'This group is mapped twice';
    if (!ROLES.includes(role)) fields[`roleMappings.${i}.role`] = 'Choose a role';
    seen.add(group);
    roleMappings.push({ group, role });
  });
  if (raw.length > 200) fields.roleMappings = 'At most 200 mappings';

  const defaultRole = b.defaultRole === null || b.defaultRole === undefined || b.defaultRole === '' ? null : (b.defaultRole as Role);
  if (defaultRole !== null && !ROLES.includes(defaultRole)) fields.defaultRole = 'Choose a role, or none';
  if (defaultRole === 'OWNER') fields.defaultRole = 'Owners come from a group mapping, not the default';

  const ssoOnly = bool('ssoOnly', false);
  if (ssoOnly && !enabled) fields.ssoOnly = 'Turn single sign-on on first';
  const jitProvisioning = bool('jitProvisioning', false);
  if (jitProvisioning && !defaultRole && !roleMappings.length) fields.jitProvisioning = 'New members need a role: map a group or choose a default role';

  if (Object.keys(fields).length) throw new HttpError(400, 'VALIDATION_ERROR', 'Check the single sign-on settings', { fields });
  return { enabled, issuer, clientId, clientSecret: clientSecret || undefined, extraScopes: scopes.join(' '), emailDomains: domains, groupsClaim, roleMappings, defaultRole, jitProvisioning, ssoOnly, trustIdpMfa: bool('trustIdpMfa', false), requireVerifiedEmail: bool('requireVerifiedEmail', true) };
}

const rank = (r: Role | null) => (r ? ROLES.length - ROLES.indexOf(r) : 0);

/**
 * What a change opens up (for dual control): a new way in or a more trusting one. Turning single
 * sign-on off, or narrowing it, is not. Null when it opens nothing.
 */
export function ssoSettingsRelaxed(before: SsoSettings, after: SsoSettingsInput): string | null {
  const parts: string[] = [];
  const on = after.enabled;
  if (on && !before.enabled) parts.push(`turn single sign-on on with ${after.issuer}`);
  else if (on) {
    if (after.issuer !== before.issuer || after.clientId !== before.clientId) parts.push(`switch the provider to ${after.issuer} (${after.clientId})`);
    else if (after.clientSecret) parts.push('replace the client secret');
    const added = after.emailDomains.filter((d) => !before.emailDomains.includes(d));
    if (added.length) parts.push(`add the domains ${added.join(', ')}`);
    for (const m of after.roleMappings) {
      const old = before.roleMappings.find((x) => x.group === m.group);
      if (!old || rank(m.role) > rank(old.role)) parts.push(`map "${m.group}" to ${ROLE_LABELS[m.role]}`);
    }
    if (rank(after.defaultRole) > rank(before.defaultRole)) parts.push(`give everyone else ${ROLE_LABELS[after.defaultRole!]}`);
    if (after.jitProvisioning && !before.jitProvisioning) parts.push('add members on their first sign-in');
    if (after.trustIdpMfa && !before.trustIdpMfa) parts.push('trust the provider’s multi-factor sign-in');
    if (!after.requireVerifiedEmail && before.requireVerifiedEmail) parts.push('accept unverified email addresses');
  }
  if (before.ssoOnly && !after.ssoOnly) parts.push('allow password sign-in again');
  return parts.length ? `Single sign-on: ${parts.join('; ')}` : null;
}

/** Settings → Single sign-on (hardening H1c). */
export default class SsoService {
  private async load(orgId: string) {
    const [conn, org] = await Promise.all([db.findOneBy(SsoConnectionEntity, { organizationId: orgId }), db.findOneByOrFail(OrganizationEntity, { id: orgId })]);
    return { conn, org };
  }

  async settings(orgId: string): Promise<SsoSettings> {
    const { conn, org } = await this.load(orgId);
    return settingsView(conn, org);
  }

  /** For dual control: the change as the service would apply it, against the stored settings. */
  async relaxation(orgId: string, body: unknown): Promise<string | null> {
    const { conn, org } = await this.load(orgId);
    try {
      return ssoSettingsRelaxed(settingsView(conn, org), parseSsoSettings(body, !!conn?.clientSecret));
    } catch {
      return null; // invalid: the service answers 400
    }
  }

  async save(ctx: OrgContext, body: unknown): Promise<SsoSettings> {
    const { conn: existing, org } = await this.load(ctx.org.id);
    const input = parseSsoSettings(body, !!existing?.clientSecret);
    if (input.enabled) {
      // The provider must answer before anyone depends on it.
      try {
        await discover(input.issuer, { refresh: true });
      } catch (e) {
        if (e instanceof OidcError) throw new HttpError(400, 'VALIDATION_ERROR', 'Check the single sign-on settings', { fields: { issuer: e.message } });
        throw e;
      }
    }
    // Turning single sign-on on for everyone would lock out whoever cannot use it yet: keep a way back.
    if (input.ssoOnly && !org.ssoOnly && ctx.role !== 'OWNER') throw new HttpError(409, 'SSO_ONLY_NEEDS_OWNER', 'Only an Owner can require single sign-on (Owners keep their password as a way back in)');
    const before = settingsView(existing, org);
    const now = new Date().toISOString();
    const providerChanged = !!existing && (existing.issuer !== input.issuer || existing.clientId !== input.clientId);
    let ended = 0;
    const saved = await transaction(async (tx) => {
      const row = {
        enabled: input.enabled,
        issuer: input.issuer,
        clientId: input.clientId,
        clientSecret: input.clientSecret ? seal(input.clientSecret, ctx.org.id) : existing!.clientSecret,
        extraScopes: input.extraScopes,
        emailDomains: input.emailDomains,
        groupsClaim: input.groupsClaim,
        roleMappings: input.roleMappings,
        defaultRole: input.defaultRole,
        jitProvisioning: input.jitProvisioning,
        trustIdpMfa: input.trustIdpMfa,
        requireVerifiedEmail: input.requireVerifiedEmail,
        updatedBy: ctx.user.id,
        updatedByName: ctx.user.fullName,
        updatedAt: now,
      };
      let id = existing?.id;
      if (existing) await tx.update(SsoConnectionEntity, { id: existing.id }, row);
      else {
        id = newId('sso');
        await tx.insert(SsoConnectionEntity, { ...row, id, organizationId: ctx.org.id, createdAt: now, lastSignInAt: null });
      }
      await tx.update(OrganizationEntity, { id: ctx.org.id }, { ssoOnly: input.ssoOnly, updatedAt: now });
      // Another provider's subjects mean nothing to this one.
      if (providerChanged) await tx.delete(SsoIdentityEntity, { connectionId: id });
      // Sessions from a provider that is now off or replaced end.
      if (existing && (providerChanged || !input.enabled)) ended = await sessionRepo.deleteSsoSessions(existing.id, tx);
      const relaxed = ssoSettingsRelaxed(before, input);
      const changed = (Object.keys(row) as (keyof typeof row)[]).filter((k) => !['updatedBy', 'updatedByName', 'updatedAt', 'clientSecret'].includes(k) && JSON.stringify(row[k]) !== JSON.stringify((existing as unknown as Record<string, unknown> | null)?.[k] ?? null));
      await recordEvent(
        {
          orgId: ctx.org.id,
          actor: userActor(ctx),
          eventType: 'sso.settings_updated',
          target: { type: 'organization', id: ctx.org.id, name: ctx.org.name },
          severity: relaxed || (before.ssoOnly && !input.ssoOnly) ? 'warning' : 'info',
          metadata: { enabled: input.enabled, issuer: input.issuer, clientId: input.clientId, changed: [...changed, ...(input.clientSecret ? ['clientSecret'] : []), ...(before.ssoOnly !== input.ssoOnly ? ['ssoOnly'] : [])], ssoOnly: input.ssoOnly, relaxed, sessionsEnded: ended },
        },
        tx,
      );
      return tx.findOneByOrFail(SsoConnectionEntity, { id });
    });
    return settingsView(saved, { ssoOnly: input.ssoOnly });
  }

  /** Removes the connection: its links to provider accounts go, its sessions end, passwords work again. */
  async remove(ctx: OrgContext): Promise<SsoSettings> {
    const existing = await db.findOneBy(SsoConnectionEntity, { organizationId: ctx.org.id });
    if (!existing) throw new HttpError(404, 'NOT_FOUND', 'Single sign-on is not set up');
    await transaction(async (tx) => {
      const ended = await sessionRepo.deleteSsoSessions(existing.id, tx);
      await tx.delete(SsoConnectionEntity, { id: existing.id });
      await tx.update(OrganizationEntity, { id: ctx.org.id }, { ssoOnly: false, updatedAt: new Date().toISOString() });
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'sso.removed', target: { type: 'organization', id: ctx.org.id, name: ctx.org.name }, severity: 'warning', metadata: { issuer: existing.issuer, clientId: existing.clientId, sessionsEnded: ended } }, tx);
    });
    return settingsView(null, { ssoOnly: false });
  }
}
