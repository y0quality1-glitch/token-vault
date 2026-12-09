import { appendFile, readFile } from 'node:fs/promises';
import { GetObjectCommand, GetObjectLockConfigurationCommand, ListObjectsV2Command, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import type { AnchorSource, AuditAnchor, AuditChainTable } from '@token-vault/shared';
import { config } from '../../config';
import { db, transaction, type Executor } from '../../databases/client';
import { AuditAnchorEntity, type AnchorPublications } from '../../entities/auditAnchorEntity';
import { auditAnchorSignatureValid, parseAuditAnchor, parseAuditReset, signAuditAnchor, signAuditReset, type AuditReset } from '../../lib/audit-anchor';
import { newId } from '../../lib/ids';
import { enqueueAnchorNotifications } from '../notificationService/notificationService.service';
import type { AnchorInput } from './chain';

/**
 * Audit anchoring (hardening H4b). The job signs the head of every organization's audit chains
 * (when a chain grew), keeps the anchor in `audit_anchors`, and publishes it outside the database:
 * an append-only file (AUDIT_ANCHOR_FILE), an S3 bucket with Object Lock (AUDIT_ANCHOR_S3_BUCKET),
 * and the organization's notification channels that chose "Audit anchor". Verification checks the
 * chain against every anchor in the database and every outside copy it can read.
 *
 * The job refuses to anchor a chain that no longer holds its previous anchor (shorter, or a
 * different record at that position): anchoring it would cover up the change. It logs the refusal;
 * verification reports the problem.
 */
export const ANCHOR_TABLES: AuditChainTable[] = ['audit_events', 'access_requests'];

type Outside = 'file' | 's3';

const anchorOf = (r: AuditAnchorEntity): AuditAnchor => ({ v: 1, type: 'token-vault.audit-anchor', org: r.organizationId, table: r.tableName, seq: r.seq, hash: r.hash, at: r.anchoredAt, kid: r.kid, sig: r.signature });

export const anchorInput = (a: AuditAnchor, source: AnchorSource, id: string): AnchorInput => ({ id, seq: a.seq, hash: a.hash, at: a.at, source, signatureValid: auditAnchorSignatureValid(a) });

// ── destinations outside the database ───────────────────────────

interface Destination {
  name: Outside;
  publish(a: AuditAnchor): Promise<void>;
  publishReset(r: AuditReset): Promise<void>;
  /**
   * Outside copies for a chain worth checking: the file holds them all; S3 is asked only for those
   * beyond the chain's head. Anchors from before the organization's newest valid reset marker describe
   * a history that was deliberately replaced, and are left out.
   */
  copies(org: string, table: AuditChainTable, headSeq: number): Promise<AuditAnchor[]>;
}

/** The newest valid reset marker's time, or '' (ISO timestamps compare as text). */
const newestReset = (resets: AuditReset[]) => resets.reduce((t, r) => (r.at > t ? r.at : t), '');

const appendLine = (value: unknown) => appendFile(config.auditAnchorFile, `${JSON.stringify(value)}\n`, { mode: 0o600 });

const fileDestination: Destination = {
  name: 'file',
  publish: appendLine,
  publishReset: appendLine,
  async copies(org, table) {
    let text: string;
    try {
      text = await readFile(config.auditAnchorFile, 'utf8');
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw e;
    }
    const out: AuditAnchor[] = [];
    const resets: AuditReset[] = [];
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      let value: unknown;
      try {
        value = JSON.parse(line);
      } catch {
        continue;
      }
      const a = parseAuditAnchor(value);
      if (a && a.org === org && a.table === table) out.push(a);
      const r = parseAuditReset(value);
      if (r && r.org === org) resets.push(r);
    }
    const since = newestReset(resets);
    return out.filter((a) => a.at > since);
  },
};

let s3Client: S3Client | null = null;
const s3 = () =>
  (s3Client ??= new S3Client({
    region: config.auditAnchorS3.region || 'us-east-1',
    ...(config.auditAnchorS3.endpoint ? { endpoint: config.auditAnchorS3.endpoint, forcePathStyle: true } : {}),
  }));

/** Object keys sort by position: <prefix><org>/<table>/<seq, 15 digits>.json */
const s3Dir = (org: string, table: AuditChainTable) => `${config.auditAnchorS3.prefix}${org}/${table}/`;
const s3Key = (org: string, table: AuditChainTable, seq: number) => `${s3Dir(org, table)}${String(seq).padStart(15, '0')}.json`;

const s3ResetDir = (org: string) => `${config.auditAnchorS3.prefix}${org}/resets/`;

async function s3Put(key: string, body: unknown): Promise<void> {
  const { bucket, lockMode, retentionDays } = config.auditAnchorS3;
  await s3().send(
    new PutObjectCommand({
      Bucket: bucket,
      Key: key,
      Body: JSON.stringify(body),
      ContentType: 'application/json',
      ChecksumAlgorithm: 'SHA256',
      ObjectLockMode: lockMode,
      ObjectLockRetainUntilDate: new Date(Date.now() + retentionDays * 86_400_000),
    }),
  );
}

async function s3Keys(prefix: string, startAfter?: string): Promise<string[]> {
  const keys: string[] = [];
  let token: string | undefined;
  do {
    const page = await s3().send(new ListObjectsV2Command({ Bucket: config.auditAnchorS3.bucket, Prefix: prefix, StartAfter: startAfter, ContinuationToken: token }));
    for (const o of page.Contents ?? []) if (o.Key) keys.push(o.Key);
    token = page.IsTruncated ? page.NextContinuationToken : undefined;
  } while (token);
  return keys.sort();
}

async function s3Json(key: string): Promise<unknown> {
  const obj = await s3().send(new GetObjectCommand({ Bucket: config.auditAnchorS3.bucket, Key: key }));
  try {
    return JSON.parse((await obj.Body?.transformToString()) ?? '');
  } catch {
    return null;
  }
}

const s3Destination: Destination = {
  name: 's3',
  publish: (a) => s3Put(s3Key(a.org, a.table, a.seq), a),
  publishReset: (r) => s3Put(`${s3ResetDir(r.org)}${r.at}.json`, r),
  async copies(org, table, headSeq) {
    // Reset markers are few, and their keys sort by time: the newest valid one decides which anchors count.
    const resets: AuditReset[] = [];
    for (const key of (await s3Keys(s3ResetDir(org))).slice(-5)) {
      const r = parseAuditReset(await s3Json(key));
      if (r && r.org === org) resets.push(r);
    }
    const since = newestReset(resets);
    // Beyond the head, one anchor proves deletion: read the newest few, not all of them.
    const out: AuditAnchor[] = [];
    for (const key of (await s3Keys(s3Dir(org, table), s3Key(org, table, headSeq))).slice(-3)) {
      const a = parseAuditAnchor(await s3Json(key));
      if (a && a.org === org && a.table === table && a.at > since) out.push(a);
    }
    return out;
  },
};

function destinations(): Destination[] {
  return [...(config.auditAnchorFile ? [fileDestination] : []), ...(config.auditAnchorS3.bucket ? [s3Destination] : [])];
}

/** Checks the bucket has Object Lock on (start-up). Without it, an anchor in S3 can be deleted. */
export async function checkAnchorDestinations(): Promise<void> {
  if (!config.auditAnchorS3.bucket) return;
  try {
    const r = await s3().send(new GetObjectLockConfigurationCommand({ Bucket: config.auditAnchorS3.bucket }));
    if (r.ObjectLockConfiguration?.ObjectLockEnabled !== 'Enabled') console.warn(`[anchor] S3 bucket ${config.auditAnchorS3.bucket} has no Object Lock: anchors there can be deleted. Create the bucket with Object Lock enabled.`);
  } catch (e) {
    console.warn(`[anchor] S3 bucket ${config.auditAnchorS3.bucket}: cannot read its Object Lock setting (${(e as Error).name}). Anchors are retried each run.`);
  }
}

// ── anchoring ───────────────────────────────────────────────────

async function chainHead(table: AuditChainTable, org: string, ex: Executor): Promise<{ seq: number; hash: string } | null> {
  const [row]: { seq: string; hash: string }[] = await ex.query(`SELECT seq, hash FROM ${table} WHERE organization_id = $1 AND seq IS NOT NULL ORDER BY seq DESC LIMIT 1`, [org]);
  return row ? { seq: Number(row.seq), hash: row.hash } : null;
}

async function hashAt(table: AuditChainTable, org: string, seq: number, ex: Executor): Promise<string | null> {
  const [row]: { hash: string }[] = await ex.query(`SELECT hash FROM ${table} WHERE organization_id = $1 AND seq = $2`, [org, seq]);
  return row?.hash ?? null;
}

export async function latestAnchor(org: string, table: AuditChainTable, ex: Executor = db): Promise<AuditAnchorEntity | null> {
  return ex.findOne(AuditAnchorEntity, { where: { organizationId: org, tableName: table }, order: { seq: 'DESC' } });
}

const warned = new Set<string>();

/**
 * Anchors the head of each chain that grew since its last anchor. Returns the new anchors.
 * `orgId`: one organization (the demo control), else all.
 */
export async function anchorChains(orgId?: string): Promise<AuditAnchor[]> {
  const orgs = orgId ? [orgId] : ((await db.query('SELECT id FROM organizations ORDER BY id')) as { id: string }[]).map((r) => r.id);
  const created: AuditAnchor[] = [];
  for (const org of orgs) {
    for (const table of ANCHOR_TABLES) {
      const head = await chainHead(table, org, db);
      if (!head) continue;
      const last = await latestAnchor(org, table);
      if (last) {
        // The chain must still hold the last anchored record; else a new anchor would cover up the change.
        const holdsLast = head.seq >= last.seq && (await hashAt(table, org, last.seq, db)) === last.hash;
        if (!holdsLast) {
          if (!warned.has(last.id)) console.warn(`[anchor] ${table} of ${org} no longer matches its anchor of ${last.anchoredAt} (record #${last.seq}); not anchoring it. Verify the audit chain.`);
          warned.add(last.id); // once per anchor and process, not every run
          continue;
        }
        if (head.seq === last.seq) continue; // nothing new
      }
      const a = signAuditAnchor(org, table, head.seq, head.hash);
      const inserted = await transaction(async (tx) => {
        const rows: { id: string }[] = await tx.query(
          `INSERT INTO audit_anchors (id, organization_id, table_name, seq, hash, anchored_at, kid, signature)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (organization_id, table_name, seq) DO NOTHING RETURNING id`,
          [newId('anc'), org, table, a.seq, a.hash, a.at, a.kid, a.sig],
        );
        if (!rows.length) return false; // another instance anchored this position
        await enqueueAnchorNotifications(a, tx);
        return true;
      });
      if (inserted) created.push(a);
    }
  }
  await publishPendingAnchors();
  return created;
}

/** Publishes anchors not yet written to every configured destination (retried each run). */
export async function publishPendingAnchors(limit = 100): Promise<number> {
  const dests = destinations();
  if (!dests.length) return 0;
  const missing = dests.map((d) => `NOT (published ? '${d.name}')`).join(' OR ');
  const rows = await db.createQueryBuilder(AuditAnchorEntity, 'a').where(missing).orderBy('a.anchored_at', 'ASC').limit(limit).getMany();
  let done = 0;
  for (const row of rows) {
    const published: AnchorPublications = { ...row.published };
    for (const d of dests) {
      if (published[d.name]) continue;
      try {
        await d.publish(anchorOf(row));
        published[d.name] = new Date().toISOString();
        done++;
      } catch (e) {
        console.warn(`[anchor] could not publish anchor ${row.id} to ${d.name}: ${(e as Error).name}: ${(e as Error).message}`.slice(0, 300));
      }
    }
    await db.update(AuditAnchorEntity, { id: row.id }, { published });
  }
  return done;
}

/**
 * The anchors to check a chain against: every one in the database, and the outside copies.
 * `unavailable`: destinations that could not be read (verification says so rather than pass silently).
 */
export async function anchorsFor(org: string, table: AuditChainTable, headSeq: number): Promise<{ anchors: AnchorInput[]; unavailable: Outside[] }> {
  const rows = await db.find(AuditAnchorEntity, { where: { organizationId: org, tableName: table }, order: { seq: 'ASC' } });
  const anchors = rows.map((r) => anchorInput(anchorOf(r), 'database', r.id));
  const unavailable: Outside[] = [];
  for (const d of destinations()) {
    try {
      for (const a of await d.copies(org, table, headSeq)) anchors.push(anchorInput(a, d.name, `${d.name}:${a.seq}`));
    } catch (e) {
      console.warn(`[anchor] could not read anchors from ${d.name}: ${(e as Error).name}: ${(e as Error).message}`.slice(0, 300));
      unavailable.push(d.name);
    }
  }
  return { anchors, unavailable };
}

/**
 * After a deliberate reset of the audit history (demo reset, SEED_MODE=reset): publishes a signed reset
 * marker for each organization to every outside destination, so their older anchors stop counting.
 * A failure is logged; verification then still reports the old anchors, which errs on the safe side.
 */
export async function publishAuditResets(): Promise<void> {
  const dests = destinations();
  if (!dests.length) return;
  const orgs = ((await db.query('SELECT id FROM organizations ORDER BY id')) as { id: string }[]).map((r) => r.id);
  for (const org of orgs) {
    const r = signAuditReset(org);
    for (const d of dests) {
      await d.publishReset(r).catch((e: Error) => console.warn(`[anchor] could not publish the reset marker for ${org} to ${d.name}: ${e.name}: ${e.message}`.slice(0, 300)));
    }
  }
}

let running = false;
/** Starts the anchoring job (AUDIT_ANCHOR_INTERVAL_MS; 0 turns it off); also runs once at start. */
export function startAuditAnchoring(): NodeJS.Timeout | null {
  if (!config.auditAnchorIntervalMs) return null;
  const tick = () => {
    if (running) return;
    running = true;
    void anchorChains()
      .catch((e) => console.warn(`[anchor] anchoring failed: ${(e as Error).message}`))
      .finally(() => (running = false));
  };
  void checkAnchorDestinations().finally(tick);
  return setInterval(tick, config.auditAnchorIntervalMs);
}
