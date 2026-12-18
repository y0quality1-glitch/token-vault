import type { ProviderDefinition } from '../providers/schema';
import { orderedFields, SECRET_CATEGORIES, SECRET_CATEGORY_LABELS, type SecretTypeDefinition } from '../secrets/schema';
import { frontmatter, markdownToMdx, plainText, tableCell } from './mdx';
import { DOCS_SECTION_LABELS, DOCS_SECTIONS, type DocsPageDefinition } from './schema';

/**
 * The Mintlify site, built from what the CMS publishes: docs pages, provider definitions
 * (the integration catalog) and secret types. Pure functions: the caller fetches and
 * verifies the catalog and writes the files.
 */

export interface SiteFile {
  /** Path relative to the site root, with forward slashes. */
  path: string;
  content: string;
}

export interface SiteInput {
  pages: DocsPageDefinition[];
  integrations: ProviderDefinition[];
  secretTypes: SecretTypeDefinition[];
  /** Adds the API reference tab (the caller writes openapi.json). */
  openapi: boolean;
}

/** Where each kind of page lives on the site (no extension, as Mintlify navigation takes it). */
export const sitePath = {
  page: (key: string) => key,
  integration: (key: string) => `integrations/${key}`,
  secretType: (key: string) => `secret-types/${key}`,
};

/** Catalog icons (Lucide names, as the consoles draw them) → Font Awesome names for the site. */
const FA_ICON: Record<string, string> = {
  plug: 'plug',
  github: 'github',
  mail: 'envelope',
  calendar: 'calendar',
  'message-square': 'message',
  bot: 'robot',
  ticket: 'ticket',
  database: 'database',
  cloud: 'cloud',
  'file-text': 'file-lines',
  'credit-card': 'credit-card',
  users: 'users',
  shield: 'shield',
  'git-branch': 'code-branch',
  briefcase: 'briefcase',
  'bar-chart': 'chart-bar',
};

const byTitle = (a: { title: string }, b: { title: string }) => a.title.localeCompare(b.title);
const yesNo = (b: boolean) => (b ? 'Yes' : 'No');
/** Inline code; pipes escaped, since it is used in table cells. */
const code = (s: string) => '`' + s.replace(/`/g, "'").replace(/\|/g, '\\|') + '`';

export function docsPageMdx(page: DocsPageDefinition): string {
  return frontmatter({ title: page.title, description: page.description, icon: page.icon }) + '\n' + markdownToMdx(page.body).trim() + '\n';
}

const RISK_LABEL: Record<string, string> = { read: 'Read', write: 'Write', destructive: 'Destructive (approval per request)' };
const AUTH_LABEL: Record<string, string> = { bearer: 'Bearer token', header: 'API key header', basic: 'Basic auth', plugin: 'Provider app', oauth2: 'OAuth 2.0 (PKCE)' };

export function integrationMdx(def: ProviderDefinition): string {
  const out: string[] = [frontmatter({ title: def.name, description: plainText(def.description) || `Connect ${def.name} to Token Vault.`, icon: FA_ICON[def.catalog.icon] ?? 'plug' }), ''];
  if (def.catalog.availability === 'coming_soon') {
    out.push('<Note>', `${markdownToMdx(def.name)} is listed in the catalog but cannot be connected yet.`, '</Note>', '');
  }
  out.push('## At a glance', '', '| | |', '| --- | --- |');
  out.push(`| Key | ${code(def.key)} |`);
  out.push(`| Category | ${tableCell(def.catalog.category)} |`);
  out.push(`| Availability | ${def.catalog.availability === 'available' ? 'Available' : 'Coming soon'} |`);
  out.push(`| API | ${code(def.api.baseUrl)} |`);
  out.push(`| Credentials sent only to | ${def.api.allowedHosts.map(code).join(', ')} |`);
  out.push(`| Definition version | ${def.version} |`);
  if (def.catalog.docsUrl) out.push(`| Provider documentation | [${tableCell(new URL(def.catalog.docsUrl).host)}](${def.catalog.docsUrl}) |`);
  if (def.catalog.tags.length) out.push(`| Tags | ${def.catalog.tags.map(tableCell).join(', ')} |`);
  out.push('');

  out.push('## Connecting', '', 'An administrator connects the integration in the console under **Integrations**, with one of these methods. The credential is stored by your customer webhook, never by Token Vault.', '');
  out.push('| Method | Kind | Notes |', '| --- | --- | --- |');
  for (const a of def.auth) {
    const notes = [a.description, a.secretHint, a.kind === 'oauth2' && a.oauth?.scopes.length ? `Scopes: ${a.oauth.scopes.join(', ')}` : ''].filter(Boolean).join('. ');
    out.push(`| ${tableCell(a.label)} | ${AUTH_LABEL[a.kind] ?? a.kind} | ${tableCell(notes) || ' '} |`);
  }
  out.push('');

  out.push('## Resources', '', `Grants are scoped to a ${tableCell(def.resource.label.toLowerCase())}.`, '');
  out.push('| Field | Label | Example |', '| --- | --- | --- |');
  out.push(`| ${code(def.resource.name)} | ${tableCell(def.resource.label)} | ${def.resource.example ? code(def.resource.example) : ' '} |`);
  for (const [name, f] of Object.entries(def.resourceFields)) out.push(`| ${code(name)} | ${tableCell(f.label)} | ${f.example ? code(f.example) : ' '} |`);
  out.push('');

  out.push('## Operations', '', 'Agents call these through Token Vault. Each one needs a grant; destructive ones also need a human approval for every request.', '');
  out.push('| Operation | Description | Risk | Request |', '| --- | --- | --- | --- |');
  for (const op of def.operations) {
    out.push(`| ${tableCell(op.label)}<br />${code(op.id)} | ${tableCell(op.description) || ' '} | ${RISK_LABEL[op.risk]} | ${code(`${op.request.method} ${op.request.path}`)} |`);
  }
  out.push('');
  return out.join('\n');
}

export function secretTypeMdx(def: SecretTypeDefinition): string {
  const out: string[] = [frontmatter({ title: def.name, description: plainText(def.description) || `The ${def.name} secret type.`, icon: 'key' }), ''];
  out.push('## At a glance', '', '| | |', '| --- | --- |');
  out.push(`| Key | ${code(def.key)} |`);
  out.push(`| Category | ${SECRET_CATEGORY_LABELS[def.category]} |`);
  out.push(`| Definition version | ${def.version} |`);
  if (def.tags.length) out.push(`| Tags | ${def.tags.map(tableCell).join(', ')} |`);
  out.push('');

  out.push('## Fields', '', 'Every field is encrypted by your customer webhook. Sensitive fields are masked everywhere and returned only by an authorized retrieval.', '');
  out.push('| Field | Label | Kind | Required | Sensitive | Description |', '| --- | --- | --- | --- | --- | --- |');
  for (const [name, f] of orderedFields(def.fields)) {
    const generated = f.generate ? ` Can be generated (${f.generate.bytes} random bytes, ${f.generate.encoding}).` : '';
    out.push(`| ${code(name)} | ${tableCell(f.label)} | ${f.kind} | ${yesNo(f.required)} | ${yesNo(f.sensitive)} | ${tableCell(f.description + generated) || ' '} |`);
  }
  out.push('');

  const meta = orderedFields(def.metadata);
  if (meta.length) {
    out.push('## Metadata', '', 'Descriptive attributes kept with the secret in Token Vault. Never sensitive.', '');
    out.push('| Field | Label | Kind | Required | Description |', '| --- | --- | --- | --- | --- |');
    for (const [name, f] of meta) out.push(`| ${code(name)} | ${tableCell(f.label)} | ${f.kind} | ${yesNo(f.required)} | ${tableCell(f.description) || ' '} |`);
    out.push('');
  }

  out.push('## Lifecycle', '', '| Operation | Supported |', '| --- | --- |');
  out.push(`| Versioning | ${yesNo(def.lifecycle.versioning)} |`, `| Rotation | ${yesNo(def.lifecycle.rotation)} |`, `| Expiration | ${yesNo(def.lifecycle.expiration)} |`, `| Dynamic credentials | ${yesNo(def.lifecycle.dynamic)} |`);
  const d = def.defaults;
  const defaults = [d.rotationIntervalDays ? `rotate every ${d.rotationIntervalDays} days` : '', d.expiresInDays ? `expire after ${d.expiresInDays} days` : '', `warn ${d.expiryWarningDays} days before expiry`].filter(Boolean);
  out.push('', `Defaults: ${defaults.join(', ')}.`);
  if (def.identifiedBy.length) out.push('', `A secret of this type is identified by ${def.identifiedBy.map(code).join(' and ')}.`);
  out.push('');
  return out.join('\n');
}

function catalogOverview(title: string, description: string, intro: string, groups: [string, { title: string; path: string; icon: string; description: string }[]][]): string {
  const out = [frontmatter({ title, description }), '', intro, ''];
  for (const [group, items] of groups) {
    out.push(`## ${markdownToMdx(group)}`, '', '<Columns cols={2}>');
    for (const it of items) out.push(`  <Card title=${JSON.stringify(it.title)} icon=${JSON.stringify(it.icon)} href=${JSON.stringify('/' + it.path)}>`, `    ${markdownToMdx(plainText(it.description)) || ' '}`, '  </Card>');
    out.push('</Columns>', '');
  }
  return out.join('\n');
}

/** Every file of the site except openapi.json and the static assets. */
export function buildSite(input: SiteInput): SiteFile[] {
  const files: SiteFile[] = [];
  const pages = [...input.pages].sort((a, b) => a.order - b.order || byTitle(a, b));
  for (const p of pages) files.push({ path: `${sitePath.page(p.key)}.mdx`, content: docsPageMdx(p) });

  const integrations = [...input.integrations].map((d) => ({ ...d, title: d.name })).sort(byTitle);
  const integrationGroups = groupBy(integrations, (d) => d.catalog.category);
  for (const d of integrations) files.push({ path: `${sitePath.integration(d.key)}.mdx`, content: integrationMdx(d) });
  if (integrations.length) {
    files.push({
      path: 'integrations/overview.mdx',
      content: catalogOverview(
        'Integration catalog',
        'Every application Token Vault can broker access to.',
        'Each integration is a provider definition published and signed by the Token Vault CMS. Connect one in the console under **Integrations**; agents then call its operations through Token Vault with a grant.',
        integrationGroups.map(([g, items]) => [g, items.map((d) => ({ title: d.name, path: sitePath.integration(d.key), icon: FA_ICON[d.catalog.icon] ?? 'plug', description: d.catalog.availability === 'coming_soon' ? `Coming soon. ${d.description}` : d.description }))]),
      ),
    });
  }

  const types = [...input.secretTypes].map((d) => ({ ...d, title: d.name })).sort(byTitle);
  const typeGroups = groupBy(types, (d) => SECRET_CATEGORY_LABELS[d.category], SECRET_CATEGORIES.map((c) => SECRET_CATEGORY_LABELS[c]));
  for (const t of types) files.push({ path: `${sitePath.secretType(t.key)}.mdx`, content: secretTypeMdx(t) });
  if (types.length) {
    files.push({
      path: 'secret-types/overview.mdx',
      content: catalogOverview(
        'Secret types',
        'The kinds of secrets Token Vault stores, and the fields each one holds.',
        'A secret type decides a secret’s fields, which of them are sensitive, the metadata kept with it, and the lifecycle operations it supports. Types are published and signed by the Token Vault CMS.',
        typeGroups.map(([g, items]) => [g, items.map((t) => ({ title: t.name, path: sitePath.secretType(t.key), icon: 'key', description: t.description }))]),
      ),
    });
  }

  const tabs: Record<string, unknown>[] = [];
  const sections = DOCS_SECTIONS.map((s) => [s, pages.filter((p) => p.section === s)] as const).filter(([, ps]) => ps.length);
  if (sections.length) tabs.push({ tab: 'Documentation', groups: sections.map(([s, ps]) => ({ group: DOCS_SECTION_LABELS[s], pages: ps.map((p) => sitePath.page(p.key)) })) });
  if (integrations.length) {
    tabs.push({
      tab: 'Integrations',
      groups: [{ group: 'Overview', pages: ['integrations/overview'] }, ...integrationGroups.map(([g, items]) => ({ group: g, pages: items.map((d) => sitePath.integration(d.key)) }))],
    });
  }
  if (types.length) {
    tabs.push({ tab: 'Secret types', groups: [{ group: 'Overview', pages: ['secret-types/overview'] }, ...typeGroups.map(([g, items]) => ({ group: g, pages: items.map((t) => sitePath.secretType(t.key)) }))] });
  }
  if (input.openapi) tabs.push({ tab: 'API reference', openapi: 'openapi.json' });

  const docsJson = {
    $schema: 'https://mintlify.com/docs.json',
    theme: 'mint',
    version: 2,
    name: 'Token Vault',
    description: 'Identity-aware credential authorization and brokering for applications and AI agents.',
    colors: { primary: '#4F46E5', light: '#818CF8', dark: '#4338CA' },
    logo: { light: '/logo/light.svg', dark: '/logo/dark.svg' },
    favicon: '/favicon.svg',
    navigation: { tabs },
    ...(input.openapi ? { api: { playground: { display: 'simple' } } } : {}),
  };
  files.push({ path: 'docs.json', content: JSON.stringify(docsJson, null, 2) + '\n' });
  return files;
}

/** Groups items by a label: in `order` when given, then alphabetically. */
function groupBy<T>(items: T[], label: (t: T) => string, order: string[] = []): [string, T[]][] {
  const groups = new Map<string, T[]>();
  for (const it of items) {
    const g = label(it);
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g)!.push(it);
  }
  const rank = (g: string) => (order.includes(g) ? order.indexOf(g) : order.length);
  return [...groups.entries()].sort(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b));
}

/** The site's logo and favicon: a key-shaped mark, in the site's colors. */
export function siteAssets(): SiteFile[] {
  const mark = (fill: string) =>
    `<path d="M14 4a8 8 0 0 0-7.6 10.5L2 18.9V22h3.1l.9-.9v-2h2v-2h2l1.5-1.5A8 8 0 1 0 14 4Zm2.5 4a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3Z" fill="${fill}"/>`;
  const logo = (text: string, fill: string) =>
    `<svg xmlns="http://www.w3.org/2000/svg" width="150" height="26" viewBox="0 0 150 26">${mark('#4F46E5')}<text x="30" y="19" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="17" font-weight="600" fill="${fill}">${text}</text></svg>\n`;
  return [
    { path: 'logo/light.svg', content: logo('Token Vault', '#111827') },
    { path: 'logo/dark.svg', content: logo('Token Vault', '#F9FAFB') },
    { path: 'favicon.svg', content: `<svg xmlns="http://www.w3.org/2000/svg" width="26" height="26" viewBox="0 0 26 26">${mark('#4F46E5')}</svg>\n` },
  ];
}
