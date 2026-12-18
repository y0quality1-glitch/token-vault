// Builds the documentation site (Mintlify) from what the provider CMS publishes.
//
//   npm run docs:build                  fetch, verify, write docs-site/
//   npm run docs:dev                    the same, then keep it in sync and run `mint dev` (http://localhost:3000)
//   npm run docs:build -- --no-openapi  skip the API reference
//
// Every page comes from the CMS's public, signed catalog: docs pages (/catalog/v1/docs), the
// integration catalog (/definitions) and secret types (/secret-types). Each entry is checked
// against the pinned CMS public key before it is used, as the control plane does, so the site
// shows only content that went through the CMS's review and publishing.
//
// Settings (environment, else server/.env, else the local defaults):
//   CMS_CATALOG_URL   http://localhost:4200/catalog/v1
//   CMS_PUBLIC_KEY    the pinned CMS public key(s), PEM
//   DOCS_API_URL      the API server shown in the API reference (http://localhost:4000)
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildSite, siteAssets, type SiteFile } from '../../shared/src/docs/site';
import type { SignedDefinition } from '../../shared/src/providers/canonical';
import { validateDocsPageDefinition } from '../../shared/src/docs/schema';
import { validateProviderDefinition } from '../../shared/src/providers/schema';
import { parsePinnedKeys, verifyEnvelope, type PinnedKeys } from '../../shared/src/providers/signing';
import type { CatalogKind } from '../../shared/src/providers/canonical';
import { validateSecretTypeDefinition } from '../../shared/src/secrets/schema';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const outDir = resolve(root, 'docs-site');
const args = new Set(process.argv.slice(2));
const watch = args.has('--watch');
const serve = args.has('--serve');
const withOpenapi = !args.has('--no-openapi');

/** A setting from the environment, else from server/.env (where `npm run setup` pins the CMS key). */
function setting(name: string): string | undefined {
  if (process.env[name]) return process.env[name];
  const file = resolve(root, 'server/.env');
  if (!existsSync(file)) return undefined;
  const m = readFileSync(file, 'utf8').match(new RegExp(`^${name}=(.*)$`, 'm'));
  return m?.[1]?.trim().replace(/^"|"$/g, '').replace(/\\n/g, '\n');
}

const catalogUrl = (setting('CMS_CATALOG_URL') ?? 'http://localhost:4200/catalog/v1').replace(/\/$/, '');
const pem = setting('CMS_PUBLIC_KEY');
if (!pem) {
  console.error('[docs] No pinned CMS public key: set CMS_PUBLIC_KEY, or run `npm run setup` (it pins the key in server/.env).');
  process.exit(1);
}
const pinned: PinnedKeys = parsePinnedKeys(pem);

type Listing<K extends string> = Record<K, SignedDefinition[]>;
const etags = new Map<string, string>();
const cache = new Map<string, unknown>();

/** GETs a catalog listing; with `changedOnly`, null when nothing changed since the last fetch (ETag). */
async function fetchListing<K extends string>(path: string, field: K, changedOnly = false): Promise<SignedDefinition[] | null> {
  const headers: Record<string, string> = {};
  const etag = etags.get(path);
  if (etag) headers['if-none-match'] = etag;
  const res = await fetch(`${catalogUrl}${path}`, { headers });
  if (res.status === 304) return changedOnly ? null : (cache.get(path) as SignedDefinition[]);
  if (!res.ok) throw new Error(`GET ${catalogUrl}${path}: HTTP ${res.status}`);
  const body = (await res.json()) as Listing<K>;
  const items = body[field] ?? [];
  const next = res.headers.get('etag');
  if (next) etags.set(path, next);
  cache.set(path, items);
  return items;
}

/**
 * Verifies every entry. A bad signature stops the build (it would be content the CMS did not
 * publish). An entry this version cannot read (a newer schema) is left out with a warning, as
 * the control plane's catalog sync does.
 */
function verifyAll<T>(label: string, kind: CatalogKind, items: SignedDefinition[], validate: (raw: unknown) => T): T[] {
  const out: T[] = [];
  for (const e of items) {
    const key = (e.definition as { key?: string })?.key ?? '?';
    let raw: unknown;
    try {
      raw = verifyEnvelope(e, pinned, kind);
    } catch (err) {
      throw new Error(`${label} "${key}" failed signature verification: ${(err as Error).message}`);
    }
    try {
      out.push(validate(raw));
    } catch (err) {
      console.warn(`[docs] skipped ${label} "${key}": ${(err as Error).message.slice(0, 300)}`);
    }
  }
  return out;
}

/** Writes the files that changed and removes the ones a previous build wrote that are gone now. */
function writeSite(files: SiteFile[]): { written: number; removed: number } {
  const manifestPath = join(outDir, '.generated.json');
  const before: string[] = existsSync(manifestPath) ? JSON.parse(readFileSync(manifestPath, 'utf8')) : [];
  let written = 0;
  for (const f of files) {
    const p = join(outDir, f.path);
    if (existsSync(p) && readFileSync(p, 'utf8') === f.content) continue;
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, f.content);
    written++;
  }
  const now = new Set(files.map((f) => f.path));
  let removed = 0;
  for (const old of before) {
    if (!now.has(old) && existsSync(join(outDir, old))) {
      rmSync(join(outDir, old));
      removed++;
    }
  }
  writeFileSync(manifestPath, JSON.stringify([...now].sort(), null, 2) + '\n');
  return { written, removed };
}

function writeOpenapi(): boolean {
  if (!withOpenapi) return false;
  const tsx = resolve(root, 'node_modules/.bin', process.platform === 'win32' ? 'tsx.cmd' : 'tsx');
  // The server compiles with its own settings (decorators), so the spec is built from its directory.
  // Windows runs .cmd files through a shell: one quoted command line.
  const q = (s: string) => `"${s}"`;
  const r =
    process.platform === 'win32'
      ? spawnSync([tsx, '../scripts/docs/openapi.mts', join(outDir, 'openapi.json')].map(q).join(' '), { cwd: resolve(root, 'server'), stdio: 'inherit', shell: true })
      : spawnSync(tsx, ['../scripts/docs/openapi.mts', join(outDir, 'openapi.json')], { cwd: resolve(root, 'server'), stdio: 'inherit' });
  if (r.status !== 0) throw new Error('could not build the OpenAPI description (see above)');
  return true;
}

async function build(changedOnly: boolean, openapi: boolean): Promise<boolean> {
  const [pages, definitions, types] = await Promise.all([fetchListing('/docs', 'pages', changedOnly), fetchListing('/definitions', 'definitions', changedOnly), fetchListing('/secret-types', 'secret_types', changedOnly)]);
  if (changedOnly && !pages && !definitions && !types) return false;
  const site = buildSite({
    pages: verifyAll('docs page', 'docs_page', pages ?? (cache.get('/docs') as SignedDefinition[]), validateDocsPageDefinition),
    integrations: verifyAll('definition', 'provider', definitions ?? (cache.get('/definitions') as SignedDefinition[]), validateProviderDefinition),
    secretTypes: verifyAll('secret type', 'secret_type', types ?? (cache.get('/secret-types') as SignedDefinition[]), validateSecretTypeDefinition),
    openapi,
  });
  const files = [...site, ...siteAssets(), { path: '.mintignore', content: '.generated.json\n' }];
  if (openapi) files.push({ path: 'openapi.json', content: readFileSync(join(outDir, 'openapi.json'), 'utf8') });
  const { written, removed } = writeSite(files);
  const count = site.filter((f) => f.path.endsWith('.mdx')).length;
  console.log(`[docs] ${count} pages (${pages?.length ?? 'unchanged'} docs, ${definitions?.length ?? 'unchanged'} integrations, ${types?.length ?? 'unchanged'} secret types): ${written} written, ${removed} removed`);
  return true;
}

mkdirSync(outDir, { recursive: true });
let openapi = false;
try {
  openapi = writeOpenapi();
  await build(false, openapi);
} catch (e) {
  console.error(`[docs] ${(e as Error).message}`);
  if ((e as { cause?: { code?: string } }).cause?.code === 'ECONNREFUSED') console.error(`[docs] Is the CMS running? (npm run dev, or npm run dev -w cms/api) Catalog: ${catalogUrl}`);
  process.exit(1);
}

if (serve) {
  // Mintlify's CLI, from npm on first use. Local preview only: nothing is published.
  const mint = spawn(process.platform === 'win32' ? 'npx --yes mint@latest dev --no-open' : 'npx', process.platform === 'win32' ? [] : ['--yes', 'mint@latest', 'dev', '--no-open'], { cwd: outDir, stdio: 'inherit', shell: process.platform === 'win32' });
  mint.on('exit', (code) => process.exit(code ?? 0));
  process.on('SIGINT', () => mint.kill('SIGINT'));
}
if (watch) {
  console.log(`[docs] watching ${catalogUrl} for published changes (every 5 s)`);
  setInterval(() => {
    build(true, openapi).catch((e) => console.error(`[docs] ${(e as Error).message}`));
  }, 5000);
}
