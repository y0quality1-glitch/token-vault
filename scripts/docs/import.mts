// Loads the repository's Markdown documentation into the provider CMS as docs pages.
//
//   npm run docs:import                 create or update drafts (review them in the CMS)
//   npm run docs:import -- --submit     ... and submit each changed page for review
//   npm run docs:import -- --publish    ... and publish each changed page directly (CMS administrators)
//   npm run docs:import -- --only=admin-sdk,security
//
// Which files become which pages is in scripts/docs/pages.json. Each page goes through the
// CMS's normal workflow (draft, review or direct publication, signing, audit log), signed in
// as a CMS user. A page whose published version already matches the file is left alone, and
// an open draft is updated in place. After the first import the CMS is the source of truth.
//
// Settings (environment; the defaults are the local demo accounts from docs/CMS.md):
//   CMS_API_URL        http://localhost:4200/api/v1
//   CMS_DOCS_EMAIL     admin@cms.test
//   CMS_DOCS_PASSWORD  the demo password
import { existsSync, readFileSync } from 'node:fs';
import { dirname, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from '../../shared/src/providers/canonical';
import { plainText, proseLines, rewriteMarkdownLinks, splitMarkdownTitle, validateDocsPageDefinition, type DocsPageDefinitionInput, type DocsSection } from '../../shared/src/docs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const api = (process.env.CMS_API_URL ?? 'http://localhost:4200/api/v1').replace(/\/$/, '');
const flags = process.argv.slice(2);
const mode = flags.includes('--publish') ? 'publish' : flags.includes('--submit') ? 'submit' : 'draft';
const only = flags.find((f) => f.startsWith('--only='))?.slice('--only='.length).split(',');

interface Entry {
  file: string;
  key: string;
  section: DocsSection;
  order: number;
  title?: string;
  description?: string;
  icon?: string;
}
const manifest = JSON.parse(readFileSync(resolve(root, 'scripts/docs/pages.json'), 'utf8')) as { pages: Entry[] };
const byFile = new Map(manifest.pages.map((e) => [e.file, e]));

// ── Markdown file → page ──────────────────────────────────────────

/** The first sentence of a paragraph, within `max` characters. */
function firstSentence(text: string, max = 300): string {
  const m = /^(.+?[.!?])(\s|$)/.exec(text);
  const s = m ? m[1]! : text;
  return s.length <= max ? s : s.slice(0, max - 1).replace(/\s+\S*$/, '') + '…';
}

/** Links to other imported files become site paths; other relative links (source files) become plain text. */
function rewriteLinks(markdown: string, file: string): string {
  return rewriteMarkdownLinks(markdown, (href) => {
    if (/^(https?:|mailto:|#)/.test(href)) return href;
    const [path = '', anchor] = href.split('#');
    const target = posix.normalize(posix.join(posix.dirname(file), path));
    const entry = byFile.get(target);
    if (entry) return `/${entry.key}${anchor ? `#${anchor}` : ''}`;
    return null;
  });
}

/** A body with no top-level headings: if the document has more, every heading moves down a level. */
function withoutH1(body: string): string {
  if (!proseLines(body).some((l) => /^#\s/.test(l.text))) return body;
  const prose = new Set(proseLines(body).map((l) => l.line));
  return body
    .split('\n')
    .map((l, i) => (prose.has(i + 1) && /^#{1,5}\s/.test(l) ? `#${l}` : l))
    .join('\n');
}

function pageFor(e: Entry): DocsPageDefinitionInput {
  const raw = readFileSync(resolve(root, e.file), 'utf8').replace(/\r\n?/g, '\n');
  const { title, lead, body } = splitMarkdownTitle(raw);
  let text = body;
  let description = e.description;
  const leadText = lead ? plainText(lead) : '';
  if (!description && leadText && leadText.length <= 300) {
    // A short first paragraph is the page's description: shown once, under the title.
    description = leadText;
    // splitMarkdownTitle's body starts with that paragraph.
    const end = text.indexOf('\n\n');
    const first = end === -1 ? text : text.slice(0, end);
    if (plainText(first.replace(/\n/g, ' ')) === leadText) text = end === -1 ? '' : text.slice(end + 2);
  } else if (!description && leadText) description = firstSentence(leadText);
  return {
    key: e.key,
    version: 1,
    title: e.title ?? title ?? e.key,
    description: description ?? '',
    section: e.section,
    order: e.order,
    ...(e.icon ? { icon: e.icon } : {}),
    body: withoutH1(rewriteLinks(text, e.file)).trim() + '\n',
  };
}

// ── CMS admin API ─────────────────────────────────────────────────

type Envelope<T> = { status: string; msg: string; error: string | null; code?: string; details: T };
let cookie = '';

async function call<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<{ http: number; env: Envelope<T> }> {
  const res = await fetch(`${api}${path}`, { method, headers: { cookie, ...(body === undefined ? {} : { 'content-type': 'application/json' }) }, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  return { http: res.status, env: (text ? JSON.parse(text) : {}) as Envelope<T> };
}
async function ok<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
  const r = await call<T>(method, path, body);
  if (r.env.status !== '10000') throw new Error(`${path}: ${r.env.error ?? r.env.msg ?? `HTTP ${r.http}`}${(r.env.details as { issues?: string[] })?.issues ? ` (${(r.env.details as { issues: string[] }).issues.join('; ')})` : ''}`);
  return r.env.details;
}

async function login() {
  const email = process.env.CMS_DOCS_EMAIL ?? 'admin@cms.test';
  const res = await fetch(`${api}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password: process.env.CMS_DOCS_PASSWORD ?? 'TokenVault-Demo-2026' }) });
  if (!res.ok) throw new Error(`Could not sign in to the CMS as ${email} (HTTP ${res.status}). Set CMS_DOCS_EMAIL and CMS_DOCS_PASSWORD.`);
  cookie = res.headers.get('set-cookie')!.split(';')[0]!;
  console.log(`[docs] signed in to ${api} as ${email}`);
}

type Detail = { key: string; publishedVersion: number | null; openVersion: { version: number; status: 'DRAFT' | 'IN_REVIEW' } | null; archived: boolean };
type VersionDetail = { version: number; definition: Record<string, unknown>; issues: string[]; status: string };

const comparable = (d: Record<string, unknown>) => canonicalJson({ ...d, key: undefined, version: undefined });

/** Brings one page in the CMS up to date with its file. Returns what happened. */
async function importPage(e: Entry): Promise<string> {
  const page = pageFor(e);
  // Fail early, with the file name, rather than leaving an invalid draft.
  validateDocsPageDefinition(page);
  const found = await call<Detail>('GET', `/docsPage/getbyid/${e.key}`);
  let version: number;
  let action: string;
  if (found.env.status !== '10000') {
    if (found.http !== 404) throw new Error(`/docsPage/getbyid/${e.key}: ${found.env.error ?? found.env.msg}`);
    await ok('POST', '/docsPage/save', { key: e.key, name: page.title.slice(0, 60), description: page.description });
    version = 1;
    action = 'created';
  } else {
    const app = found.env.details;
    if (app.archived) return 'skipped (archived in the CMS)';
    if (app.openVersion) {
      version = app.openVersion.version;
      if (app.openVersion.status === 'IN_REVIEW') {
        const v = await ok<VersionDetail>('POST', '/version/getdatabyid', { key: e.key, version });
        if (comparable(v.definition) === comparable(validateDocsPageDefinition({ ...page, version }))) return `unchanged (v${version} in review)`;
        await ok('POST', '/version/withdraw', { key: e.key, version });
      }
      action = `updated draft v${version}`;
    } else {
      const published = await ok<VersionDetail>('POST', '/version/getdatabyid', { key: e.key, version: app.publishedVersion! });
      if (comparable(published.definition) === comparable(validateDocsPageDefinition({ ...page, version: app.publishedVersion! }))) return `unchanged (v${app.publishedVersion} published)`;
      version = (await ok<{ version: number }>('POST', '/docsPage/newversion', { key: e.key })).version;
      action = `new draft v${version}`;
    }
  }
  const saved = await ok<VersionDetail>('POST', '/version/save', { key: e.key, version, definition: { ...page, version } });
  if (saved.issues.length) return `${action}, but it has problems: ${saved.issues.join('; ')}`;
  if (mode === 'submit') {
    await ok('POST', '/version/submit', { key: e.key, version });
    return `${action}, submitted for review`;
  }
  if (mode === 'publish') {
    await ok('POST', '/version/publish', { key: e.key, version, note: `Imported from ${e.file}`, acknowledgeHostChange: false });
    return `${action}, published`;
  }
  return action;
}

const entries = manifest.pages.filter((e) => !only || only.includes(e.key));
const missing = entries.filter((e) => !existsSync(resolve(root, e.file)));
for (const e of missing) console.warn(`[docs] ${e.file} does not exist; skipping ${e.key}`);
try {
  await login();
} catch (e) {
  console.error(`[docs] ${(e as Error).message}`);
  if ((e as { cause?: { code?: string } }).cause?.code === 'ECONNREFUSED') console.error(`[docs] Is the CMS running? (npm run dev) API: ${api}`);
  process.exit(1);
}
let failed = 0;
for (const e of entries.filter((x) => !missing.includes(x))) {
  try {
    console.log(`[docs] ${e.key.padEnd(24)} ${await importPage(e)}`);
  } catch (err) {
    failed++;
    console.error(`[docs] ${e.key.padEnd(24)} FAILED: ${(err as Error).message}`);
  }
}
console.log(`[docs] ${entries.length - missing.length - failed} pages imported${failed ? `, ${failed} failed` : ''} (${mode === 'draft' ? 'drafts: review and publish them in the CMS' : mode === 'submit' ? 'submitted for review' : 'published'})`);
process.exit(failed ? 1 : 0);
