import { In, type EntityManager } from 'typeorm';
import { BUILTIN_SECRET_TYPES, canonicalJson, githubDefinition, validateProviderDefinition, validateSecretTypeDefinition, type CatalogKind, type ProviderDefinitionInput, type SecretTypeDefinitionInput } from '@token-vault/shared';
import { SEED_MODE } from '../config';
import { hashPassword, newId, signDefinition } from '../core/Crypto';
import AppDatabase from '../databases/database';
import { ApplicationEntity } from '../entities/applicationEntity';
import { UserEntity } from '../entities/userEntity';
import { VersionEntity } from '../entities/versionEntity';
import { SYSTEM_ACTOR, audit } from '../services/auditService/auditService.service';
import { registerActiveKey, signPublishedWithActiveKey } from '../services/signingService/signingService.service';
import { SAAS_DEFINITIONS } from '@token-vault/shared/saas-catalog';
import { CATALOG_DEFINITIONS } from './seedCatalog';

/** Local demo accounts (development only). */
export const DEMO_PASSWORD = 'TokenVault-Demo-2026';
export const SEED_USERS = [
  { id: 'cmsu_editor', email: 'editor@cms.test', fullName: 'Elena Editor', role: 'EDITOR' as const },
  { id: 'cmsu_publisher', email: 'publisher@cms.test', fullName: 'Priya Publisher', role: 'PUBLISHER' as const },
  { id: 'cmsu_admin', email: 'admin@cms.test', fullName: 'Ada Admin', role: 'ADMIN' as const },
];

/** Catalog entries seeded besides GitHub: Slack, Google Workspace and OpenAI, and the thirty SaaS applications. */
const CATALOG_SEED = () => [...CATALOG_DEFINITIONS, ...SAAS_DEFINITIONS];

/** Definitions published at seed time: GitHub (bundled with Token Vault) and the catalog entries. */
const SEEDED = () => [githubDefinition, ...CATALOG_SEED()];

const db = () => AppDatabase.getInstance();

/** Seeds the demo users and the seeded definitions (published and signed), as the system. */
export async function seed() {
  await db().executeInTransaction(async (m) => {
    const t = new Date().toISOString();
    const hash = hashPassword(DEMO_PASSWORD);
    await m.insert(
      UserEntity,
      SEED_USERS.map((u) => ({ id: u.id, email: u.email, full_name: u.fullName, role: u.role, password_hash: hash, created_at: t })),
    );
    await registerActiveKey(m);
    await publishSeeded(m, SEEDED(), t);
    await publishSeeded(m, BUILTIN_SECRET_TYPES, t, 'secret_type');
  });
}

/** Publishes seeded definitions as the system (signed with the active key). */
async function publishSeeded(m: EntityManager, inputs: (ProviderDefinitionInput | SecretTypeDefinitionInput)[], t: string, kind: CatalogKind = 'provider') {
  for (const input of inputs) {
    const def = kind === 'provider' ? validateProviderDefinition(input) : validateSecretTypeDefinition(input);
    const app = { id: newId('app'), key: def.key, kind, name: def.name, description: def.description, created_by: 'System', created_at: t, updated_at: t, archived_at: null };
    await m.insert(ApplicationEntity, app);
    const signed = signDefinition(def, kind);
    await m.insert(VersionEntity, {
      id: newId('ver'),
      application_id: app.id,
      version: def.version,
      status: 'PUBLISHED',
      definition: def,
      digest: signed.digest,
      signature: signed.signature,
      key_id: signed.keyId,
      created_by: 'System',
      created_at: t,
      updated_at: t,
      authors: [],
      reviewed_by: 'system',
      reviewed_at: t,
      review_note: kind === 'secret_type' ? 'Predefined secret type (spec 4.9.3)' : def.key === 'github' ? 'Imported from the bundled GitHub definition' : `Seeded catalog entry (${(def as { catalog: { availability: string } }).catalog.availability === 'coming_soon' ? 'coming soon' : 'available'})`,
      published_at: t,
      host_change_acknowledged: true,
    });
    await audit(m, SYSTEM_ACTOR, 'version.published', { key: def.key, version: def.version }, { kind, digest: signed.digest, keyId: signed.keyId, seeded: true });
  }
  await signPublishedWithActiveKey(m);
}

/**
 * Existing databases: publish seeded catalog entries whose application key does not exist
 * yet. An entry an admin archived or changed keeps its key, so it is never re-added.
 */
async function seedMissingCatalogEntries() {
  await db().executeInTransaction(async (m) => {
    const existing = new Set((await m.find(ApplicationEntity, { select: { key: true } })).map((a) => a.key));
    const missing = CATALOG_SEED().filter((d) => !existing.has(d.key));
    if (missing.length) {
      await registerActiveKey(m);
      await publishSeeded(m, missing, new Date().toISOString());
      console.log(`[cms] added catalog entries: ${missing.map((d) => d.key).join(', ')}`);
    }
    // Predefined secret types (an archived or edited one keeps its key, so it is never re-added).
    const missingTypes = BUILTIN_SECRET_TYPES.filter((d) => !existing.has(d.key));
    if (missingTypes.length) {
      await registerActiveKey(m);
      await publishSeeded(m, missingTypes, new Date().toISOString(), 'secret_type');
      console.log(`[cms] added ${missingTypes.length} predefined secret type(s)`);
    }
    await addGithubCatalogListing(m);
    await upgradeSeededCatalogEntries(m);
    await upgradePredefinedSecretTypes(m);
  });
}

/**
 * Seeded catalog entries whose bundled definition changed (Slack became available, with more
 * operations). An entry still exactly as the system published it, with nothing open, gets the
 * bundled definition as its next version (audited). An entry anyone has edited is left alone.
 */
async function upgradeSeededCatalogEntries(m: EntityManager, inputs: ProviderDefinitionInput[] = CATALOG_SEED()) {
  const t = new Date().toISOString();
  let upgraded = 0;
  for (const input of inputs) {
    const app = await m.findOneBy(ApplicationEntity, { key: input.key, kind: 'provider' });
    const row = app && !app.archived_at ? await m.findOneBy(VersionEntity, { application_id: app.id, status: 'PUBLISHED' }) : null;
    if (!app || !row || row.reviewed_by !== 'system' || row.authors.length) continue;
    const bundled = validateProviderDefinition({ ...input, version: row.version });
    if (canonicalJson(bundled) === canonicalJson(row.definition)) continue;
    if (await m.existsBy(VersionEntity, { application_id: app.id, status: In(['DRAFT', 'IN_REVIEW']) })) continue;
    const def = validateProviderDefinition({ ...input, version: row.version + 1 });
    const signed = signDefinition(def, 'provider');
    await m.update(VersionEntity, { id: row.id }, { status: 'SUPERSEDED', updated_at: t });
    await m.insert(VersionEntity, {
      id: newId('ver'),
      application_id: app.id,
      version: def.version,
      status: 'PUBLISHED',
      definition: def,
      digest: signed.digest,
      signature: signed.signature,
      key_id: signed.keyId,
      created_by: 'System',
      created_at: t,
      updated_at: t,
      authors: [],
      reviewed_by: 'system',
      reviewed_at: t,
      review_note: `Upgrade of a seeded catalog entry to the bundled definition (${def.catalog.availability === 'coming_soon' ? 'coming soon' : 'available'})`,
      published_at: t,
      host_change_acknowledged: true,
    });
    await audit(m, SYSTEM_ACTOR, 'version.published', { key: def.key, version: def.version }, { digest: signed.digest, keyId: signed.keyId, supersedes: row.version, upgrade: 'seeded catalog entry' });
    upgraded++;
  }
  if (upgraded) {
    await registerActiveKey(m);
    await signPublishedWithActiveKey(m);
    console.log(`[cms] upgraded ${upgraded} seeded catalog entr${upgraded === 1 ? 'y' : 'ies'} to the bundled definition`);
  }
  return upgraded;
}

/** Runs the seeded-entry upgrade on its own (tests: with changed bundled definitions). */
export const upgradeSeededCatalog = (inputs?: ProviderDefinitionInput[]) => db().executeInTransaction((m) => upgradeSeededCatalogEntries(m, inputs));

/**
 * Predefined secret types that gained something in a later bundled version (version 2: fields
 * the webhook can generate). A type still exactly as the system published it, at an older
 * version and with nothing open, is upgraded to the bundled version (audited). A type anyone
 * has edited is left alone: its editors decide.
 */
async function upgradePredefinedSecretTypes(m: EntityManager) {
  const t = new Date().toISOString();
  let upgraded = 0;
  for (const input of BUILTIN_SECRET_TYPES) {
    const app = await m.findOneBy(ApplicationEntity, { key: input.key, kind: 'secret_type' });
    const row = app && !app.archived_at ? await m.findOneBy(VersionEntity, { application_id: app.id, status: 'PUBLISHED' }) : null;
    if (!app || !row || row.version >= input.version || row.reviewed_by !== 'system' || row.authors.length) continue;
    if (await m.existsBy(VersionEntity, { application_id: app.id, status: In(['DRAFT', 'IN_REVIEW']) })) continue;
    const def = validateSecretTypeDefinition(input);
    const signed = signDefinition(def, 'secret_type');
    await m.update(VersionEntity, { id: row.id }, { status: 'SUPERSEDED', updated_at: t });
    await m.insert(VersionEntity, {
      id: newId('ver'),
      application_id: app.id,
      version: def.version,
      status: 'PUBLISHED',
      definition: def,
      digest: signed.digest,
      signature: signed.signature,
      key_id: signed.keyId,
      created_by: 'System',
      created_at: t,
      updated_at: t,
      authors: [],
      reviewed_by: 'system',
      reviewed_at: t,
      review_note: `Upgrade of a predefined secret type to version ${def.version}`,
      published_at: t,
      host_change_acknowledged: true,
    });
    await audit(m, SYSTEM_ACTOR, 'version.published', { key: def.key, version: def.version }, { kind: 'secret_type', digest: signed.digest, keyId: signed.keyId, supersedes: row.version, upgrade: 'predefined secret type' });
    upgraded++;
  }
  if (upgraded) {
    await registerActiveKey(m);
    await signPublishedWithActiveKey(m);
    console.log(`[cms] upgraded ${upgraded} predefined secret type(s) to their bundled version`);
  }
}

/**
 * Databases seeded before catalog listings existed hold GitHub v1 without one. If that
 * version is still the untouched system seed, publish the next version with only the
 * bundled catalog listing added (audited). A GitHub definition anyone has changed is left alone.
 */
async function addGithubCatalogListing(m: EntityManager) {
  const app = await m.findOneBy(ApplicationEntity, { key: 'github' });
  const row = app ? await m.findOneBy(VersionEntity, { application_id: app.id, status: 'PUBLISHED' }) : null;
  const current = row?.definition as { catalog?: unknown; version: number } | undefined;
  if (!app || !row || current?.catalog || row.reviewed_by !== 'system' || row.authors.length) return;
  if (await m.existsBy(VersionEntity, { application_id: app.id, status: In(['DRAFT', 'IN_REVIEW']) })) return;
  const t = new Date().toISOString();
  const def = validateProviderDefinition({ ...(row.definition as object), version: row.version + 1, catalog: githubDefinition.catalog });
  const signed = signDefinition(def, 'provider');
  await m.update(VersionEntity, { id: row.id }, { status: 'SUPERSEDED', updated_at: t });
  await m.insert(VersionEntity, {
    id: newId('ver'),
    application_id: app.id,
    version: def.version,
    status: 'PUBLISHED',
    definition: def,
    digest: signed.digest,
    signature: signed.signature,
    key_id: signed.keyId,
    created_by: 'System',
    created_at: t,
    updated_at: t,
    authors: [],
    reviewed_by: 'system',
    reviewed_at: t,
    review_note: 'Upgrade: catalog listing added (category, icon, docs link); nothing else changed',
    published_at: t,
    host_change_acknowledged: false,
  });
  await registerActiveKey(m);
  await signPublishedWithActiveKey(m);
  await audit(m, SYSTEM_ACTOR, 'version.published', { key: 'github', version: def.version }, { digest: signed.digest, keyId: signed.keyId, supersedes: row.version, upgrade: 'catalog listing' });
  console.log(`[cms] published GitHub v${def.version}: catalog listing added`);
}

export async function resetDatabase() {
  // TRUNCATE does not fire the row-level append-only / immutability triggers (test and e2e reset only).
  await db().executeExternalQuery('TRUNCATE cms_audit_events, cms_sessions, cms_version_signatures, cms_signing_keys, application_versions, applications, cms_users RESTART IDENTITY CASCADE');
  await seed();
}

export async function initData() {
  if (SEED_MODE === 'reset') {
    await resetDatabase();
    console.log('[cms] database reset and reseeded (SEED_MODE=reset)');
    return;
  }
  const count = await db().manager.count(UserEntity);
  if (count === 0) {
    await seed();
    console.log('[cms] seeded demo users, the GitHub definition, the catalog entries and the predefined secret types');
  } else {
    await seedMissingCatalogEntries();
  }
}
