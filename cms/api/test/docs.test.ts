import { describe, expect, it } from 'vitest';
import {
  BUILTIN_SECRET_TYPES,
  DocsPageError,
  buildSite,
  githubDefinition,
  markdownToMdx,
  rewriteMarkdownLinks,
  splitMarkdownTitle,
  validateDocsPageDefinition,
  validateProviderDefinition,
  validateSecretTypeDefinition,
  type DocsPageDefinition,
} from '@token-vault/shared';
import { diffDocsPages } from '../src/services/definitionService/definitionService.service';

/** Docs pages: validation, Markdown → MDX, and the generated Mintlify site (no database). */

const page = (over: Partial<DocsPageDefinition> = {}): DocsPageDefinition =>
  validateDocsPageDefinition({ key: 'rotating-secrets', version: 1, title: 'Rotating secrets', description: 'How rotation works.', section: 'guides', body: '## Why\n\nBecause.\n', ...over });

describe('docs page validation', () => {
  it('accepts a page and applies defaults', () => {
    expect(page()).toMatchObject({ order: 100, section: 'guides' });
  });

  it('rejects reserved keys, top-level headings outside code and script tags', () => {
    const issues = (raw: unknown) => {
      try {
        validateDocsPageDefinition(raw);
        return [];
      } catch (e) {
        return (e as DocsPageError).issues;
      }
    };
    const base = { key: 'integrations', version: 1, title: 'T', section: 'guides', body: '# Title\n\ntext\n\n<script>alert(1)</script>' };
    const found = issues(base);
    expect(found.some((i) => i.startsWith('key:'))).toBe(true);
    expect(found).toContain('body: line 1 is a top-level heading; the title is the page heading, so start sections at ##');
    expect(found).toContain('body: script tags are not allowed');
    // A "#" line inside a code block is a comment, not a heading.
    expect(issues({ ...base, key: 'shell-tips', body: '```bash\n# install\nnpm i\n```\n' })).toEqual([]);
    expect(issues({ ...base, key: 'shell-tips', section: 'nowhere' }).some((i) => i.startsWith('section:'))).toBe(true);
  });
});

describe('Markdown → MDX', () => {
  it('escapes what MDX would read as code, outside code only', () => {
    const md = ['Use {id} and <tenant> here.', '', 'export TOKEN=x is shell', '', '`{inline}` and `<b>`', '', '```json', '{ "a": "<b>" }', '```', '<!-- hidden -->', 'See <https://example.com>.'].join('\n');
    const mdx = markdownToMdx(md);
    expect(mdx).toContain('Use &#123;id&#125; and &lt;tenant> here.');
    expect(mdx).toContain('&#101;xport TOKEN=x is shell');
    expect(mdx).toContain('`{inline}` and `<b>`');
    expect(mdx).toContain('{ "a": "<b>" }');
    expect(mdx).not.toContain('hidden');
    expect(mdx).toContain('See [https://example.com](https://example.com).');
  });

  it('escapes pipes inside inline code in table rows only', () => {
    expect(markdownToMdx('| a | `{x | y}` |\n\n`a | b` in prose')).toBe('| a | `{x \\| y}` |\n\n`a | b` in prose');
  });

  it('keeps code blocks with longer fences and unclosed fences intact', () => {
    expect(markdownToMdx('````md\n```\n{x}\n```\n````\nafter {y}')).toBe('````md\n```\n{x}\n```\n````\nafter &#123;y&#125;');
    expect(markdownToMdx('```\n{open')).toBe('```\n{open');
  });

  it('rewrites links outside code and splits a title from a document', () => {
    const md = 'See [API](API.md#auth), [code](../server/x.ts), [`x.ts`](../x.ts) and `[not](a.md)`.';
    expect(rewriteMarkdownLinks(md, (href) => (href.startsWith('API.md') ? '/api-guide#auth' : null))).toBe('See [API](/api-guide#auth), code, `x.ts` and `[not](a.md)`.');
    expect(splitMarkdownTitle('# Title\n\nFirst para\ncontinues.\n\n## Next\n')).toEqual({ title: 'Title', lead: 'First para continues.', body: 'First para\ncontinues.\n\n## Next\n' });
    expect(splitMarkdownTitle('Intro\n# Late title').title).toBeNull();
  });
});

describe('site', () => {
  const github = validateProviderDefinition(githubDefinition);
  const types = BUILTIN_SECRET_TYPES.slice(0, 3).map(validateSecretTypeDefinition);
  const files = buildSite({ pages: [page({ order: 20 }), page({ key: 'overview', title: 'Overview', section: 'get-started', order: 10 })], integrations: [github], secretTypes: types, openapi: true });
  const file = (p: string) => files.find((f) => f.path === p)?.content ?? '';

  it('writes a page per docs page, integration and secret type, with frontmatter', () => {
    expect(file('rotating-secrets.mdx')).toMatch(/^---\ntitle: "Rotating secrets"\ndescription: "How rotation works."\n---\n\n## Why/);
    expect(file('integrations/github.mdx')).toContain('## Operations');
    expect(file('integrations/github.mdx')).toContain('`api.github.com`');
    expect(file(`secret-types/${types[0]!.key}.mdx`)).toContain('## Fields');
    expect(file('integrations/overview.mdx')).toContain('<Columns cols={2}>');
  });

  it('builds docs.json navigation from sections, catalogs and the API reference', () => {
    const json = JSON.parse(file('docs.json'));
    expect(json).toMatchObject({ theme: 'mint', name: 'Token Vault', colors: { primary: '#4F46E5' } });
    const tabs = json.navigation.tabs as { tab: string; groups?: { group: string; pages: string[] }[]; openapi?: string }[];
    expect(tabs.map((t) => t.tab)).toEqual(['Documentation', 'Integrations', 'Secret types', 'API reference']);
    expect(tabs[0]!.groups).toEqual([
      { group: 'Get started', pages: ['overview'] },
      { group: 'Guides', pages: ['rotating-secrets'] },
    ]);
    expect(tabs[3]!.openapi).toBe('openapi.json');
  });

  it('diffs docs pages by area, with no host change', () => {
    const a = page();
    expect(diffDocsPages({ ...a, body: 'x', icon: 'key' }, a, 1)).toEqual({
      againstVersion: 1,
      hostChange: false,
      changes: [
        { area: 'icon', kind: 'added' },
        { area: 'body', kind: 'changed' },
      ],
    });
  });
});
