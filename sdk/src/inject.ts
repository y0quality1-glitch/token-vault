import { chmod, mkdir, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { SecretRef, TokenVault } from './client';
import { TokenVaultError } from './errors';

/**
 * Secret injection (spec 4.9.15): fetch secrets once, at start-up, and write each value to a file,
 * the way Kubernetes mounts a Secret. Meant for an init container that shares an in-memory volume
 * (emptyDir, medium Memory) with the application: the application reads files, never holds a
 * Token Vault credential, and the values never reach the pod spec, etcd or a Kubernetes Secret.
 *
 * A mapping is `NAME=secret#field`: the file NAME gets that field of that secret. `secret` is a
 * secret's name or id (sec_…); `#field` may be left out for a secret with a single field.
 */
export interface InjectMapping {
  /** File name (also usable as the environment variable name): letters, digits and _ . -. */
  name: string;
  secret: string;
  field?: string;
}

export interface InjectOptions {
  /** Directory the files are written to (created if missing). */
  dir: string;
  /** Narrow secret names to a project, workspace or environment. */
  project?: string;
  workspace?: string;
  environment?: 'development' | 'staging' | 'production';
  /** Recorded in the audit log with each retrieval. */
  reason?: string;
  /** Also write `<dir>/<envFile>` with NAME=value lines (values single-quoted for shells). */
  envFile?: string;
  /** File mode (default 0o400: readable only by the same user). */
  mode?: number;
}

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;

/** Parses `NAME=secret#field`. */
export function parseMapping(spec: string): InjectMapping {
  const m = /^([^=]+)=([^#]+)(?:#(.+))?$/.exec(spec.trim());
  if (!m || !NAME.test(m[1]!)) throw new TokenVaultError(`"${spec}" is not NAME=secret#field (NAME: letters, digits, _ . -)`, { code: 'INVALID_MAPPING' });
  return { name: m[1]!, secret: m[2]!.trim(), ...(m[3] ? { field: m[3].trim() } : {}) };
}

/** Writes a file so a reader never sees it half-written. */
async function writeAtomic(path: string, content: string, mode: number) {
  const tmp = `${path}.${process.pid}.tmp`;
  await writeFile(tmp, content, { mode });
  await chmod(tmp, mode);
  await rename(tmp, path);
}

const shellQuote = (v: string) => `'${v.replace(/'/g, `'\\''`)}'`;

/**
 * Retrieves every mapped field (one retrieval per secret) and writes the files. Returns what was
 * written (names only, never values). Fails without writing anything when a secret is refused.
 */
export async function injectSecrets(tv: TokenVault, mappings: InjectMapping[], options: InjectOptions): Promise<{ written: string[] }> {
  if (!mappings.length) throw new TokenVaultError('Nothing to inject: give at least one NAME=secret#field', { code: 'INVALID_MAPPING' });
  const names = new Set<string>();
  for (const m of mappings) {
    if (names.has(m.name)) throw new TokenVaultError(`${m.name} is mapped twice`, { code: 'INVALID_MAPPING' });
    names.add(m.name);
  }
  const bySecret = new Map<string, InjectMapping[]>();
  for (const m of mappings) bySecret.set(m.secret, [...(bySecret.get(m.secret) ?? []), m]);

  const values = new Map<string, string>();
  for (const [secret, ms] of bySecret) {
    const ref: SecretRef = secret.startsWith('sec_') ? secret : { name: secret, project: options.project, workspace: options.workspace, environment: options.environment };
    const fields = ms.every((m) => m.field) ? [...new Set(ms.map((m) => m.field!))] : undefined;
    const got = await tv.secrets.get(ref, { ...(fields ? { fields } : {}), ...(options.reason ? { reason: options.reason } : {}) });
    const payload = got.payload as Record<string, unknown>;
    for (const m of ms) {
      let field = m.field;
      if (!field) {
        const keys = Object.keys(payload);
        if (keys.length !== 1) throw new TokenVaultError(`${secret} has fields ${keys.join(', ')}: name one (${m.name}=${secret}#<field>)`, { code: 'FIELD_REQUIRED' });
        field = keys[0]!;
      }
      const v = payload[field];
      if (v === undefined || v === null) throw new TokenVaultError(`${secret} has no field ${field} (or this workload may not read it)`, { code: 'FIELD_MISSING' });
      values.set(m.name, typeof v === 'string' ? v : JSON.stringify(v));
    }
  }

  const mode = options.mode ?? 0o400;
  await mkdir(options.dir, { recursive: true });
  for (const [name, v] of values) await writeAtomic(join(options.dir, name), v, mode);
  if (options.envFile) await writeAtomic(join(options.dir, options.envFile), [...values].map(([k, v]) => `${k}=${shellQuote(v)}`).join('\n') + '\n', mode);
  return { written: [...values.keys()] };
}
