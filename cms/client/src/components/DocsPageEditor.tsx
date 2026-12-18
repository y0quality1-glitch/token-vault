import { useState, type ReactNode } from 'react';
import { DOCS_SECTIONS, DOCS_SECTION_LABELS, proseLines } from '@token-vault/shared';
import { Card, CardBody, CardHeader, DetailList } from '@ui/card';
import { Field, Input, Select, Textarea } from '@ui/form';

/**
 * Editor for a docs page (shared/src/docs/schema.ts): the page's facts as fields, the body
 * as Markdown with a preview. The preview is built from React elements, never from HTML, so
 * nothing in a page can run in the CMS.
 */
export interface DocsPageShape {
  key?: string;
  title?: string;
  description?: string;
  section?: string;
  order?: number;
  icon?: string;
  body?: string;
}

export function DocsPageEditor({ value, onChange, readOnly, issues }: { value: DocsPageShape; onChange: (next: DocsPageShape) => void; readOnly: boolean; issues: string[] }) {
  const [bodyView, setBodyView] = useState<'write' | 'preview'>(readOnly ? 'preview' : 'write');
  const set = (patch: Partial<DocsPageShape>) => onChange({ ...value, ...patch });
  const issueFor = (field: string) => issues.find((i) => i.startsWith(`${field}:`))?.slice(field.length + 1).trim();
  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Title" htmlFor="docTitle" required error={issueFor('title')} className="sm:col-span-2">
          <Input id="docTitle" value={value.title ?? ''} readOnly={readOnly} onChange={(e) => set({ title: e.target.value })} invalid={!!issueFor('title')} />
        </Field>
        <Field label="Description" htmlFor="docDescription" hint="One sentence, shown under the title and in search results." error={issueFor('description')} className="sm:col-span-2">
          <Textarea id="docDescription" rows={2} value={value.description ?? ''} readOnly={readOnly} onChange={(e) => set({ description: e.target.value })} invalid={!!issueFor('description')} />
        </Field>
        <Field label="Section" htmlFor="docSection" required error={issueFor('section')}>
          <Select id="docSection" value={value.section ?? ''} disabled={readOnly} onChange={(e) => set({ section: e.target.value })} invalid={!!issueFor('section')}>
            {DOCS_SECTIONS.map((s) => (
              <option key={s} value={s}>
                {DOCS_SECTION_LABELS[s]}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Order" htmlFor="docOrder" hint="Position in the section (lower first)." error={issueFor('order')}>
          <Input id="docOrder" type="number" min={0} max={1000} value={value.order ?? ''} readOnly={readOnly} onChange={(e) => set({ order: e.target.value === '' ? undefined : Number(e.target.value) })} invalid={!!issueFor('order')} />
        </Field>
        <Field label="Icon" htmlFor="docIcon" hint='Optional Font Awesome name, e.g. "key".' error={issueFor('icon')}>
          <Input id="docIcon" className="font-mono" value={value.icon ?? ''} readOnly={readOnly} onChange={(e) => set({ icon: e.target.value === '' ? undefined : e.target.value })} invalid={!!issueFor('icon')} />
        </Field>
      </div>
      <Field label="Body (Markdown)" htmlFor="docBody" required error={issueFor('body')}>
        <div className="mb-2 flex w-fit rounded-md border border-slate-200 p-0.5 text-xs" role="tablist" aria-label="Body view">
          {(['write', 'preview'] as const).map((v) => (
            <button
              key={v}
              type="button"
              role="tab"
              aria-selected={bodyView === v}
              onClick={() => setBodyView(v)}
              className={bodyView === v ? 'rounded bg-slate-900 px-2.5 py-1 font-medium text-white' : 'rounded px-2.5 py-1 text-slate-600 hover:bg-slate-100'}
            >
              {v === 'write' ? 'Write' : 'Preview'}
            </button>
          ))}
        </div>
        {bodyView === 'write' ? (
          <Textarea id="docBody" spellCheck rows={26} className="font-mono text-xs leading-relaxed" value={value.body ?? ''} readOnly={readOnly} onChange={(e) => set({ body: e.target.value })} invalid={!!issueFor('body')} />
        ) : (
          <div className="max-h-[42rem] overflow-auto rounded-md border border-slate-200 bg-white p-5" data-testid="docs-preview">
            <h1 className="mb-1 text-2xl font-semibold text-slate-900">{value.title}</h1>
            {value.description && <p className="mb-5 text-slate-500">{value.description}</p>}
            <MarkdownPreview markdown={value.body ?? ''} />
          </div>
        )}
      </Field>
    </div>
  );
}

/** Outline and size of a page, beside the editor. */
export function DocsPageSummary({ def }: { def: DocsPageShape }) {
  const headings = proseLines(def.body ?? '')
    .map((l) => /^(#{2,3})\s+(.*)$/.exec(l.text))
    .filter((m): m is RegExpExecArray => !!m);
  const words = (def.body ?? '').split(/\s+/).filter(Boolean).length;
  return (
    <Card>
      <CardHeader title="Page" />
      <CardBody className="space-y-4">
        <DetailList
          columns={1}
          items={[
            { label: 'Site path', value: `/${def.key ?? ''}`, mono: true },
            { label: 'Section', value: DOCS_SECTION_LABELS[def.section as keyof typeof DOCS_SECTION_LABELS] ?? '—' },
            { label: 'Length', value: `${words.toLocaleString()} words` },
          ]}
        />
        {headings.length > 0 && (
          <div>
            <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Outline</p>
            <ul className="space-y-1 text-sm text-slate-700" data-testid="docs-outline">
              {headings.map((m, i) => (
                <li key={i} className={m[1] === '###' ? 'pl-4 text-slate-500' : ''}>
                  {stripInline(m[2]!)}
                </li>
              ))}
            </ul>
          </div>
        )}
      </CardBody>
    </Card>
  );
}

const stripInline = (s: string) => s.replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/[*_`]/g, '');

// ── a small, safe Markdown renderer (preview only; the site renders with Mintlify) ──

type Block =
  | { t: 'h'; level: number; text: string }
  | { t: 'p'; text: string }
  | { t: 'code'; lang: string; text: string }
  | { t: 'list'; ordered: boolean; items: string[] }
  | { t: 'quote'; text: string }
  | { t: 'table'; head: string[]; rows: string[][] }
  | { t: 'hr' };

function parseBlocks(md: string): Block[] {
  const lines = md.replace(/\r\n?/g, '\n').split('\n');
  const blocks: Block[] = [];
  let i = 0;
  const isTableRow = (l: string) => /^\s*\|.*\|\s*$/.test(l);
  const cells = (l: string) =>
    l
      .trim()
      .replace(/^\||\|$/g, '')
      .split(/(?<!\\)\|/)
      .map((c) => c.trim().replace(/\\\|/g, '|'));
  while (i < lines.length) {
    const line = lines[i]!;
    const fence = /^\s{0,3}(`{3,}|~{3,})\s*([\w+-]*)/.exec(line);
    if (fence) {
      const body: string[] = [];
      i++;
      while (i < lines.length && lines[i]!.trim() !== fence[1]) body.push(lines[i++]!);
      i++;
      blocks.push({ t: 'code', lang: fence[2] ?? '', text: body.join('\n') });
    } else if (/^#{1,6}\s/.test(line)) {
      const m = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line)!;
      blocks.push({ t: 'h', level: m[1]!.length, text: m[2]! });
      i++;
    } else if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) {
      blocks.push({ t: 'hr' });
      i++;
    } else if (isTableRow(line) && i + 1 < lines.length && /^\s*\|?\s*:?-{3,}/.test(lines[i + 1]!)) {
      const head = cells(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && isTableRow(lines[i]!)) rows.push(cells(lines[i++]!));
      blocks.push({ t: 'table', head, rows });
    } else if (/^\s*([-*+]|\d+[.)])\s+/.test(line)) {
      const ordered = /^\s*\d/.test(line);
      const items: string[] = [];
      while (i < lines.length && lines[i]!.trim() !== '') {
        const l = lines[i]!;
        if (/^\s*([-*+]|\d+[.)])\s+/.test(l)) items.push(l.replace(/^\s*([-*+]|\d+[.)])\s+/, ''));
        else items[items.length - 1] += ' ' + l.trim();
        i++;
      }
      blocks.push({ t: 'list', ordered, items });
    } else if (/^\s*>/.test(line)) {
      const body: string[] = [];
      while (i < lines.length && /^\s*>/.test(lines[i]!)) body.push(lines[i++]!.replace(/^\s*>\s?/, ''));
      blocks.push({ t: 'quote', text: body.join(' ') });
    } else if (line.trim() === '') i++;
    else {
      const body: string[] = [];
      while (i < lines.length && lines[i]!.trim() !== '' && !/^(#{1,6}\s|\s{0,3}(`{3,}|~{3,})|\s*>|\s*([-*+]|\d+[.)])\s+)/.test(lines[i]!) && !isTableRow(lines[i]!)) body.push(lines[i++]!);
      blocks.push({ t: 'p', text: body.join(' ') });
    }
  }
  return blocks;
}

/** Inline Markdown: code spans, links, bold and italics. Links open only http(s) and site paths. */
function inline(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /(`+)([\s\S]*?)\1|\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)|\*\*([^*]+)\*\*|\*([^*]+)\*|_([^_]+)_/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let n = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const k = n++;
    if (m[1]) out.push(<code key={k} className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[0.85em] text-slate-800">{m[2]}</code>);
    else if (m[3]) {
      const href = m[4]!;
      const safe = /^(https?:\/\/|\/|#)/.test(href);
      out.push(safe ? <a key={k} href={href} target="_blank" rel="noreferrer noopener" className="text-brand-700 underline">{inline(m[3])}</a> : <span key={k}>{inline(m[3])}</span>);
    } else if (m[5]) out.push(<strong key={k}>{inline(m[5])}</strong>);
    else out.push(<em key={k}>{inline((m[6] ?? m[7])!)}</em>);
    last = re.lastIndex;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

const HEADING_CLS = ['', 'text-2xl', 'mt-6 text-xl', 'mt-5 text-lg', 'mt-4 text-base', 'mt-4 text-sm', 'mt-4 text-sm'];

export function MarkdownPreview({ markdown }: { markdown: string }) {
  return (
    <div className="space-y-3 text-sm leading-relaxed text-slate-700">
      {parseBlocks(markdown).map((b, i) => {
        switch (b.t) {
          case 'h': {
            const Tag = `h${Math.min(b.level, 6)}` as 'h2';
            return (
              <Tag key={i} className={`${HEADING_CLS[b.level]} font-semibold text-slate-900`}>
                {inline(b.text)}
              </Tag>
            );
          }
          case 'p':
            return <p key={i}>{inline(b.text)}</p>;
          case 'code':
            return (
              <pre key={i} className="overflow-x-auto rounded-md bg-slate-900 p-3 font-mono text-xs text-slate-100">
                <code>{b.text}</code>
              </pre>
            );
          case 'list': {
            const List = b.ordered ? 'ol' : 'ul';
            return (
              <List key={i} className={`${b.ordered ? 'list-decimal' : 'list-disc'} space-y-1 pl-6`}>
                {b.items.map((it, j) => (
                  <li key={j}>{inline(it)}</li>
                ))}
              </List>
            );
          }
          case 'quote':
            return (
              <blockquote key={i} className="border-l-4 border-slate-200 pl-3 text-slate-600">
                {inline(b.text)}
              </blockquote>
            );
          case 'table':
            return (
              <div key={i} className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr>
                      {b.head.map((h, j) => (
                        <th key={j} className="border-b border-slate-200 px-2 py-1.5 font-semibold text-slate-900">
                          {inline(h)}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {b.rows.map((r, j) => (
                      <tr key={j}>
                        {r.map((c, x) => (
                          <td key={x} className="border-b border-slate-100 px-2 py-1.5 align-top">
                            {inline(c)}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
          case 'hr':
            return <hr key={i} className="border-slate-200" />;
        }
      })}
    </div>
  );
}
