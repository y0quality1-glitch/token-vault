/**
 * Markdown → MDX for the documentation site. Docs pages are written as plain
 * GitHub-flavored Markdown; MDX would read some of it as code (curly braces, angle
 * brackets, lines starting with import or export) or reject it (HTML comments). These
 * helpers escape that text outside code, so every page renders as written and no page can
 * run JSX or JavaScript on the site.
 */

type Segment = { code: boolean; text: string };

/** Splits Markdown into fenced code blocks (kept as they are) and prose. */
export function splitFences(markdown: string): Segment[] {
  const out: Segment[] = [];
  let fence: string | null = null;
  let buf: string[] = [];
  const flush = (code: boolean) => {
    if (buf.length) out.push({ code, text: buf.join('\n') });
    buf = [];
  };
  for (const line of markdown.replace(/\r\n?/g, '\n').split('\n')) {
    const m = /^\s{0,3}(`{3,}|~{3,})/.exec(line);
    if (fence === null && m) {
      flush(false);
      fence = m[1]!;
      buf.push(line);
    } else if (fence !== null && m && m[1]![0] === fence[0] && m[1]!.length >= fence.length && line.trim() === m[1]) {
      buf.push(line);
      flush(true);
      fence = null;
    } else buf.push(line);
  }
  // An unclosed fence runs to the end of the document (CommonMark).
  flush(fence !== null);
  return out;
}

/** Splits prose into inline code spans (kept as they are) and text. */
export function splitInlineCode(prose: string): Segment[] {
  const out: Segment[] = [];
  let i = 0;
  let start = 0;
  while (i < prose.length) {
    if (prose[i] !== '`') {
      i++;
      continue;
    }
    let n = 0;
    while (prose[i + n] === '`') n++;
    // Find a closing run of exactly n backticks.
    let j = i + n;
    let close = -1;
    while (j < prose.length) {
      if (prose[j] === '`') {
        let k = 0;
        while (prose[j + k] === '`') k++;
        if (k === n) {
          close = j;
          break;
        }
        j += k;
      } else j++;
    }
    if (close === -1) {
      i += n;
      continue;
    }
    if (i > start) out.push({ code: false, text: prose.slice(start, i) });
    out.push({ code: true, text: prose.slice(i, close + n) });
    i = close + n;
    start = i;
  }
  if (start < prose.length) out.push({ code: false, text: prose.slice(start) });
  return out;
}

/** Applies `fn` to every piece of Markdown text that is not code. */
export function mapProse(markdown: string, fn: (text: string) => string): string {
  return splitFences(markdown)
    .map((s) => (s.code ? s.text : splitInlineCode(s.text).map((p) => (p.code ? p.text : fn(p.text))).join('')))
    .join('\n');
}

/** Escapes one piece of prose (no code in it) for MDX. */
function escapeProse(text: string): string {
  return (
    text
      // Autolinks are not MDX; make them ordinary links.
      .replace(/<((?:https?|mailto):[^\s<>]+)>/g, (_m, url: string) => `[${url}](${url})`)
      .replace(/[{}<]/g, (c) => (c === '{' ? '&#123;' : c === '}' ? '&#125;' : '&lt;'))
      // A line starting with import or export would be read as an ES module statement.
      .replace(/^(\s*)(import|export)(\s)/gm, (_m, sp: string, word: string, after: string) => `${sp}&#${word.charCodeAt(0)};${word.slice(1)}${after}`)
  );
}

/**
 * In a table row, a pipe inside inline code still ends the cell (GFM), which also breaks the
 * code span. Escaping it keeps the cell, and the code, whole.
 */
function escapeTablePipes(prose: string): string {
  return prose
    .split('\n')
    .map((line) => (/^\s*\|/.test(line) ? splitInlineCode(line).map((p) => (p.code ? p.text.replace(/(?<!\\)\|/g, '\\|') : p.text)).join('') : line))
    .join('\n');
}

/** Markdown → MDX that renders the same text. HTML comments are dropped. */
export function markdownToMdx(markdown: string): string {
  const prepared = splitFences(markdown)
    .map((s) => (s.code ? s.text : escapeTablePipes(s.text.replace(/<!--[\s\S]*?-->/g, ''))))
    .join('\n');
  return mapProse(prepared, escapeProse);
}

/**
 * Rewrites the targets of Markdown links and images outside code. `fn` gets the target and
 * the link text and returns a new target, or null to replace the link with its text.
 */
export function rewriteMarkdownLinks(markdown: string, fn: (href: string, text: string) => string | null): string {
  return splitFences(markdown)
    .map((seg) => {
      if (seg.code) return seg.text;
      // Link text may itself hold inline code; a "link" that starts inside a code span is code.
      const spans: [number, number][] = [];
      let at = 0;
      for (const p of splitInlineCode(seg.text)) {
        if (p.code) spans.push([at, at + p.text.length]);
        at += p.text.length;
      }
      const inCode = (i: number) => spans.some(([a, b]) => i >= a && i < b);
      return seg.text.replace(/(!?)\[([^\]\n]*)\]\(([^)\s]+)((?:\s+"[^"\n]*")?)\)/g, (whole, bang: string, label: string, href: string, title: string, offset: number) => {
        if (inCode(offset)) return whole;
        const next = fn(href, label);
        if (next === null) return bang ? '' : label;
        return next === href ? whole : `${bang}[${label}](${next}${title})`;
      });
    })
    .join('\n');
}

/**
 * The parts of a Markdown document that become a page: its first top-level heading (the
 * title), the first paragraph after it (a description, if short), and the rest. Used when
 * importing existing Markdown files.
 */
export function splitMarkdownTitle(markdown: string): { title: string | null; lead: string | null; body: string } {
  const lines = markdown.replace(/\r\n?/g, '\n').split('\n');
  const h1 = lines.findIndex((l) => /^#\s+\S/.test(l));
  // Only a heading before any other content counts as the document title.
  if (h1 === -1 || lines.slice(0, h1).some((l) => l.trim() !== '')) return { title: null, lead: null, body: markdown.trim() + '\n' };
  const title = lines[h1]!.replace(/^#\s+/, '').trim();
  const rest = lines.slice(h1 + 1);
  let i = 0;
  while (i < rest.length && rest[i]!.trim() === '') i++;
  let j = i;
  while (j < rest.length && rest[j]!.trim() !== '' && !/^(#|```|~~~|\||[-*+] |\d+\. |>)/.test(rest[j]!)) j++;
  const lead = j > i ? rest.slice(i, j).join(' ').replace(/\s+/g, ' ').trim() : null;
  return { title, lead, body: rest.join('\n').trim() + '\n' };
}

/** Plain text for a frontmatter description: Markdown links, emphasis and code marks removed. */
export function plainText(markdown: string): string {
  return markdown
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/[*_`]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

/** A YAML frontmatter block. Values are written as JSON strings, which YAML reads as-is. */
export function frontmatter(fields: Record<string, string | undefined>): string {
  const lines = Object.entries(fields)
    .filter(([, v]) => v !== undefined && v !== '')
    .map(([k, v]) => `${k}: ${JSON.stringify(v)}`);
  return `---\n${lines.join('\n')}\n---\n`;
}

/** Escapes text for a cell of a Markdown table (pipes, line breaks), then for MDX. */
export function tableCell(text: string): string {
  return markdownToMdx(text.replace(/\r?\n/g, ' ')).replace(/\|/g, '\\|');
}
