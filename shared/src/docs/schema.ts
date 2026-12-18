import { z } from 'zod';

/**
 * Docs pages: the documentation site's content, kept in the provider CMS like provider
 * definitions and secret types (draft → review → publish, signed). A page is Markdown plus
 * the few facts the site needs to place it. The site generator turns published pages into
 * MDX for Mintlify (see ./mdx.ts and ./site.ts).
 */

/** Sections of the site, in navigation order. */
export const DOCS_SECTIONS = ['get-started', 'user-guide', 'guides', 'sdks', 'security', 'operations', 'reference'] as const;
export type DocsSection = (typeof DOCS_SECTIONS)[number];

export const DOCS_SECTION_LABELS: Record<DocsSection, string> = {
  'get-started': 'Get started',
  'user-guide': 'User guide',
  guides: 'Guides',
  sdks: 'SDKs and tools',
  security: 'Security',
  operations: 'Operations',
  reference: 'Reference',
};

/** Page keys share the CMS key space with applications and secret types. */
export const DOCS_PAGE_KEY = /^[a-z][a-z0-9-]{1,30}$/;

/**
 * Keys a page cannot take, because the site uses these paths for generated pages
 * (integrations, secret types, the API reference) and its own files.
 */
export const RESERVED_DOCS_KEYS = ['integrations', 'secret-types', 'api-reference', 'images', 'logo', 'snippets', 'index'] as const;

/** Upper bound for a page body (the CMS API accepts request bodies up to 256 KB). */
export const MAX_DOCS_BODY_LENGTH = 120_000;

/** Font Awesome icon names, as Mintlify takes them (e.g. "key", "shield-halved"). */
const ICON = /^[a-z0-9]+(-[a-z0-9]+)*$/;

export const docsPageDefinitionSchema = z
  .object({
    key: z.string().regex(DOCS_PAGE_KEY, 'lower-case letters, digits and dashes; starts with a letter (2-31 characters)'),
    version: z.number().int().positive(),
    title: z.string().trim().min(1).max(80),
    /** One sentence; the site shows it under the title and in search results. */
    description: z.string().trim().max(300).default(''),
    section: z.enum(DOCS_SECTIONS),
    /** Position within the section (ascending; ties by title). */
    order: z.number().int().min(0).max(1000).default(100),
    icon: z.string().regex(ICON, 'a Font Awesome icon name such as "key"').max(40).optional(),
    /** GitHub-flavored Markdown. The title is the page heading, so the body starts at ##. */
    body: z.string().min(1).max(MAX_DOCS_BODY_LENGTH),
  })
  .strict();

export type DocsPageDefinition = z.infer<typeof docsPageDefinitionSchema>;
export type DocsPageDefinitionInput = z.input<typeof docsPageDefinitionSchema>;

export class DocsPageError extends Error {
  constructor(public issues: string[]) {
    super(`Invalid docs page: ${issues.join('; ')}`);
  }
}

/** Parses and checks a docs page. Throws DocsPageError with every problem found. */
export function validateDocsPageDefinition(raw: unknown): DocsPageDefinition {
  const parsed = docsPageDefinitionSchema.safeParse(raw);
  if (!parsed.success) throw new DocsPageError(parsed.error.issues.map((i) => `${i.path.join('.') || 'definition'}: ${i.message}`));
  const def = parsed.data;
  const issues: string[] = [];
  if ((RESERVED_DOCS_KEYS as readonly string[]).includes(def.key)) issues.push(`key: "${def.key}" is used by the site itself; choose another key`);
  const lines = proseLines(def.body);
  const h1 = lines.findIndex((l) => /^#\s/.test(l.text));
  if (h1 !== -1) issues.push(`body: line ${lines[h1]!.line} is a top-level heading; the title is the page heading, so start sections at ##`);
  if (/<script\b/i.test(lines.map((l) => l.text).join('\n'))) issues.push('body: script tags are not allowed');
  if (issues.length) throw new DocsPageError(issues);
  return def;
}

/** Lines of Markdown outside fenced code blocks, with their 1-based line numbers. */
export function proseLines(markdown: string): { line: number; text: string }[] {
  const out: { line: number; text: string }[] = [];
  let fence: string | null = null;
  markdown.split(/\r?\n/).forEach((text, i) => {
    const m = /^\s{0,3}(`{3,}|~{3,})/.exec(text);
    if (m) {
      const marker = m[1]!;
      if (fence === null) fence = marker;
      else if (marker[0] === fence[0] && marker.length >= fence.length && text.trim() === marker) fence = null;
      return;
    }
    if (fence === null) out.push({ line: i + 1, text });
  });
  return out;
}

/** A starting point for a new page. */
export function starterDocsPage(key: string, title: string, description: string): DocsPageDefinitionInput {
  return {
    key,
    version: 1,
    title,
    description,
    section: 'guides',
    order: 100,
    body: '## Overview\n\nWhat this page helps the reader do.\n\n## Steps\n\n1. First step.\n2. Second step.\n',
  };
}
