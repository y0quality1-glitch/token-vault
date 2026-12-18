import { useEffect, useMemo, useState } from 'react';
import { CheckCircle2, FileCheck2, Pencil, Play, Rocket, Save, Send, Undo2, XCircle } from 'lucide-react';
import { Navigate, useNavigate, useParams } from 'react-router-dom';
import { DefinitionError, DocsPageError, SecretTypeError, validateDocsPageDefinition, validateProviderDefinition, validateSecretTypeDefinition, type CmsPreviewResult, type CmsVersionDetail } from '@token-vault/shared';
import { Badge } from '@ui/badge';
import { Button } from '@ui/button';
import { Card, CardBody, CardHeader, DetailList } from '@ui/card';
import { Dialog } from '@ui/dialog';
import { Callout, ErrorState, FormError, PageSkeleton } from '@ui/feedback';
import { Checkbox, Field, Input, Select, Textarea } from '@ui/form';
import { PageHeader, Tabs } from '@ui/navigation';
import { JsonView } from '@ui/secret';
import { useToast } from '@ui/toast';
import { useMutation } from '@tv-hooks/useApi';
import { useQuery } from '@/lib/hooks';
import { DefinitionForm } from '@/components/DefinitionForm';
import { DocsPageEditor, DocsPageSummary, type DocsPageShape } from '@/components/DocsPageEditor';
import { AvailabilityBadge } from '@/components/AvailabilityBadge';
import { SecretTypePreview, SecretTypeSummary, type SecretTypeShape } from '@/components/SecretTypeView';
import { VersionBadge } from '@/components/VersionBadge';
import { api } from '@/lib/api';
import { KINDS, type CatalogKind } from '@/lib/kinds';
import { formatDateTime } from '@/lib/utils';

type Tab = 'definition' | 'changes' | 'preview' | 'signature';

interface DefShape {
  name?: string;
  /** Docs pages have a title instead of a name. */
  title?: string;
  api?: { baseUrl?: string; allowedHosts?: string[] };
  resource?: { name?: string; label?: string; example?: string };
  resourceFields?: Record<string, { label?: string; example?: string }>;
  auth?: { id: string; label: string; kind: string }[];
  operations?: { id: string; label: string; risk: string; request?: { method?: string; path?: string }; input?: Record<string, unknown> }[];
}

/** Readable key order for the editor (PostgreSQL jsonb does not preserve the authored order). */
/** Identifies one version in CMS API calls. */
type VersionRef = { key: string; version: number };

const ORDER = ['key', 'version', 'id', 'name', 'label', 'description', 'risk', 'kind', 'header', 'prefix', 'plugin', 'type', 'required', 'baseUrl', 'allowedHosts', 'headers', 'timeoutMs', 'method', 'path', 'query', 'body', 'pattern', 'example', 'caseInsensitive', 'secretPattern', 'secretHint', 'requiresResource', 'providerPermissions', 'input', 'request', 'response', 'fields', 'limit', 'mock', 'status', 'test', 'api', 'resource', 'resourceFields', 'auth', 'credentialTest', 'operations'];
const rank = (k: string) => (ORDER.includes(k) ? ORDER.indexOf(k) : ORDER.length);
function ordered(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(ordered);
  if (v && typeof v === 'object') {
    return Object.fromEntries(
      Object.keys(v)
        .sort((a, b) => rank(a) - rank(b))
        .map((k) => [k, ordered((v as Record<string, unknown>)[k])]),
    );
  }
  return v;
}
/** Secret types: same idea; the entries of fields and metadata are listed in display order (`order`, then name). */
const SECRET_ORDER = ['key', 'version', 'name', 'label', 'order', 'description', 'category', 'kind', 'required', 'sensitive', 'pattern', 'minLength', 'maxLength', 'min', 'max', 'values', 'placeholder', 'fields', 'metadata', 'identifiedBy', 'lifecycle', 'versioning', 'rotation', 'expiration', 'dynamic', 'defaults', 'rotationIntervalDays', 'expiresInDays', 'expiryWarningDays', 'tags'];
const secretRank = (k: string) => (SECRET_ORDER.includes(k) ? SECRET_ORDER.indexOf(k) : SECRET_ORDER.length);
function orderedSecret(v: unknown, fieldRecord = false): unknown {
  if (Array.isArray(v)) return v.map((x) => orderedSecret(x));
  if (v && typeof v === 'object') {
    const keys = Object.keys(v);
    if (fieldRecord) {
      // Plain JS rather than orderedFields: the document being edited may not be valid yet.
      const order = (k: string) => {
        const o = ((v as Record<string, unknown>)[k] as { order?: unknown } | null)?.order;
        return typeof o === 'number' ? o : 0;
      };
      keys.sort((a, b) => order(a) - order(b) || a.localeCompare(b));
    } else keys.sort((a, b) => secretRank(a) - secretRank(b));
    return Object.fromEntries(keys.map((k) => [k, orderedSecret((v as Record<string, unknown>)[k], !fieldRecord && (k === 'fields' || k === 'metadata'))]));
  }
  return v;
}
/** Docs pages: the page's facts first, the body last. */
const DOCS_ORDER = ['key', 'version', 'title', 'description', 'section', 'order', 'icon', 'body'];
function orderedDocs(v: unknown): unknown {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return v;
  const r = (k: string) => (DOCS_ORDER.includes(k) ? DOCS_ORDER.indexOf(k) : DOCS_ORDER.length);
  return Object.fromEntries(Object.keys(v).sort((a, b) => r(a) - r(b)).map((k) => [k, (v as Record<string, unknown>)[k]]));
}
const prettyFor = (kind: CatalogKind) => (v: unknown) => JSON.stringify(kind === 'secret_type' ? orderedSecret(v) : kind === 'docs_page' ? orderedDocs(v) : ordered(v), null, 2);

/** A version of an application (provider definition), a secret type or a docs page, and its review workflow. */
export function VersionPage({ kind = 'provider' }: { kind?: CatalogKind }) {
  const k = KINDS[kind];
  const secretType = kind === 'secret_type';
  const docs = kind === 'docs_page';
  const provider = kind === 'provider';
  const pretty = prettyFor(kind);
  const { key, version } = useParams() as { key: string; version: string };
  /** Which version every call is about (the CMS API takes it in the body). */
  const ref = { key: key!, version: Number(version) };
  const path = `${ref.key}@${ref.version}`;
  const toast = useToast();
  const navigate = useNavigate();
  const v = useQuery(path, () => api.post<CmsVersionDetail>('/version/getdatabyid', ref));
  const [tab, setTab] = useState<Tab>('definition');
  const [text, setText] = useState('');
  // Secret types: 'form' is a read-only preview, so editors start in the JSON editor.
  const [chosenView, setView] = useState<'form' | 'json' | null>(null);
  const view = chosenView ?? (secretType && v.data?.can.edit ? 'json' : 'form');
  const [dialog, setDialog] = useState<null | 'approve' | 'reject' | 'publish'>(null);

  useEffect(() => {
    if (v.data) setText(pretty(v.data.definition));
  }, [v.data]);

  const parsed = useMemo(() => {
    try {
      return { value: JSON.parse(text) as unknown, error: null };
    } catch (e) {
      return { value: null, error: (e as Error).message };
    }
  }, [text]);

  // Live validation of the unsaved document (the same validator the API, Token Vault and webhooks use).
  const liveIssues = useMemo(() => {
    if (parsed.error || !parsed.value || typeof parsed.value !== 'object') return null;
    try {
      if (secretType) validateSecretTypeDefinition(parsed.value);
      else if (docs) validateDocsPageDefinition(parsed.value);
      else validateProviderDefinition(parsed.value);
      return [] as string[];
    } catch (e) {
      return e instanceof DefinitionError || e instanceof SecretTypeError || e instanceof DocsPageError ? e.issues : [(e as Error).message];
    }
  }, [parsed, secretType, docs]);

  const save = useMutation(() => api.post<CmsVersionDetail>('/version/save', { ...ref, definition: parsed.value }));
  const action = useMutation((name: 'submit' | 'withdraw') => api.post<CmsVersionDetail>(`/version/${name}`, ref));
  const startEdit = useMutation((from: number) => api.post<{ version: number }>(`${k.apiBase}/newversion`, { key: ref.key, from }));

  if (v.error) return <ErrorState error={v.error} onRetry={v.reload} />;
  if (!v.data) return <PageSkeleton />;
  const d = v.data;
  // The version routes serve both kinds: open the version under the section it belongs to.
  if (d.kind && d.kind !== kind) return <Navigate to={`${KINDS[d.kind].basePath}/${key}/versions/${d.version}`} replace />;
  const def = d.definition as DefShape;
  const name = def.name ?? def.title ?? key;
  const dirty = text !== pretty(d.definition);
  const update = (next: CmsVersionDetail) => {
    v.setData(next);
    setText(pretty(next.definition));
  };

  return (
    <>
      <PageHeader
        breadcrumbs={[
          { label: k.plural, to: k.basePath },
          { label: name, to: `${k.basePath}/${key}` },
          { label: `v${d.version}` },
        ]}
        title={`${name} v${d.version}`}
        badge={
          <>
            <VersionBadge status={d.status} />
            {provider && (
              <span title="How this version appears in Token Vault's Integration Catalog once published">
                <AvailabilityBadge availability={(def as { catalog?: { availability?: string } }).catalog?.availability === 'coming_soon' ? 'coming_soon' : 'available'} />
              </span>
            )}
          </>
        }
        description={`Created by ${d.createdBy} ${formatDateTime(d.createdAt)}${d.submittedAt ? ` · submitted ${formatDateTime(d.submittedAt)}` : ''}${d.publishedAt ? ` · published ${formatDateTime(d.publishedAt)}` : ''}`}
        actions={
          <>
            {d.can.editAsNewVersion && (
              <Button
                loading={startEdit.pending}
                title={d.openVersion ? `v${d.openVersion} is already open: continue editing there` : 'Published versions are frozen: this starts a new draft copied from this version'}
                onClick={async () => {
                  if (d.openVersion) return navigate(`${k.basePath}/${key}/versions/${d.openVersion}`);
                  const r = await startEdit.run(d.version);
                  if (r) {
                    toast.success(`Draft v${r.version} created`, `Copied from v${d.version}. Edit it, then publish.`);
                    navigate(`${k.basePath}/${key}/versions/${r.version}`);
                  }
                }}
              >
                <Pencil className="h-4 w-4" /> {d.openVersion ? `Edit (open v${d.openVersion})` : 'Edit'}
              </Button>
            )}
            {d.can.publishDirectly && (
              <Button disabled={dirty} title={dirty ? 'Save your changes first' : 'Sign and publish this version now (administrator)'} onClick={() => setDialog('publish')}>
                <Rocket className="h-4 w-4" /> Publish now
              </Button>
            )}
            {d.can.submit && (
              <Button
                variant={d.can.publishDirectly ? 'outline' : undefined}
                loading={action.pending}
                disabled={dirty}
                title={dirty ? 'Save your changes first' : undefined}
                onClick={async () => {
                  const r = await action.run('submit');
                  if (r) {
                    update(r);
                    toast.success('Submitted for review', 'A publisher who did not edit this version must approve it.');
                  }
                }}
              >
                <Send className="h-4 w-4" /> Submit for review
              </Button>
            )}
            {d.can.withdraw && (
              <Button variant="outline" loading={action.pending} onClick={async () => (await action.run('withdraw').then((r) => r && update(r)))}>
                <Undo2 className="h-4 w-4" /> Withdraw
              </Button>
            )}
            {d.status === 'IN_REVIEW' && (
              <>
                <Button variant="outline" disabled={!d.can.review} onClick={() => setDialog('reject')}>
                  <XCircle className="h-4 w-4" /> Request changes
                </Button>
                {!d.can.publishDirectly && (
                  <Button disabled={!d.can.review} onClick={() => setDialog('approve')}>
                    <CheckCircle2 className="h-4 w-4" /> Approve & publish
                  </Button>
                )}
              </>
            )}
          </>
        }
      />

      <div className="mb-4 space-y-3">
        <FormError error={action.error ?? startEdit.error} />
        {d.status === 'DRAFT' && d.reviewNote && (
          <Callout tone="warning" title="Changes requested">
            {d.reviewNote}
          </Callout>
        )}
        {d.status === 'IN_REVIEW' && d.can.reviewBlockedReason && !d.can.publishDirectly && <Callout tone="info">{d.can.reviewBlockedReason}</Callout>}
        {provider && d.status === 'IN_REVIEW' && d.diff.hostChange && (
          <Callout tone="warning" title={d.diff.againstVersion ? 'This version changes where credentials are sent' : 'First publication'}>
            Credentials will be sent to <span className="font-mono">{def.api?.baseUrl}</span> (allowed hosts: <span className="font-mono">{def.api?.allowedHosts?.join(', ')}</span>). The approver must confirm these hosts.
          </Callout>
        )}
        {d.status === 'PUBLISHED' && <Callout tone="security">Published and signed. This version is frozen: Edit starts a new draft copied from it, which you then publish.</Callout>}
      </div>

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { value: 'definition', label: 'Definition' },
          { value: 'changes', label: 'Changes', count: d.diff.changes.length },
          ...(provider ? [{ value: 'preview' as const, label: 'Request preview' }] : []),
          ...(d.digest ? [{ value: 'signature' as const, label: 'Signature' }] : []),
        ]}
      />

      <div className="mt-4">
        {tab === 'definition' && (
          <div className="grid gap-6 xl:grid-cols-5">
            <Card className="xl:col-span-3">
              <CardHeader
                title="Definition"
                description={
                  !d.can.edit
                    ? 'Read-only in this state.'
                    : docs
                      ? 'Edit the page with the form (Markdown body, with a preview) or as JSON. The key and version are set by the CMS.'
                      : secretType
                      ? 'Edit as JSON; Preview shows the fields, sensitivity and validation of the unsaved document. The key and version are set by the CMS.'
                      : 'Edit with the form or as JSON: both change the same document. The key and version are set by the CMS.'
                }
                actions={
                  <>
                    <div className="flex rounded-md border border-slate-200 p-0.5 text-xs" role="tablist" aria-label="Editor view">
                      {(['form', 'json'] as const).map((v) => (
                        <button
                          key={v}
                          role="tab"
                          aria-selected={view === v}
                          disabled={v === 'form' && !!parsed.error}
                          title={v === 'form' && parsed.error ? 'Fix the JSON first' : undefined}
                          onClick={() => setView(v)}
                          className={view === v ? 'rounded bg-slate-900 px-2.5 py-1 font-medium text-white' : 'rounded px-2.5 py-1 text-slate-600 hover:bg-slate-100 disabled:opacity-40'}
                        >
                          {v === 'json' ? 'JSON' : secretType ? 'Preview' : docs ? 'Page' : 'Form'}
                        </button>
                      ))}
                    </div>
                  {d.can.edit && (
                    <>
                      {view === 'json' && (
                        <Button variant="ghost" size="sm" disabled={!!parsed.error} onClick={() => setText(pretty(parsed.value))}>
                          Format
                        </Button>
                      )}
                      <Button
                        size="sm"
                        disabled={!dirty || !!parsed.error}
                        loading={save.pending}
                        onClick={async () => {
                          const r = await save.run();
                          if (r) {
                            update(r);
                            toast.success('Draft saved', r.issues.length ? `${r.issues.length} validation problem(s) to fix before submitting` : 'The definition is valid');
                          }
                        }}
                      >
                        <Save className="h-4 w-4" /> Save draft
                      </Button>
                    </>
                  )}
                  </>
                }
              />
              <CardBody className="space-y-3">
                <FormError error={save.error} />
                {parsed.error && <Callout tone="danger">Not valid JSON: {parsed.error}</Callout>}
                {view === 'form' && !parsed.error && parsed.value && typeof parsed.value === 'object' ? (
                  secretType ? (
                    <SecretTypePreview def={parsed.value as SecretTypeShape} />
                  ) : docs ? (
                    <DocsPageEditor value={parsed.value as DocsPageShape} onChange={(next) => setText(pretty(next))} readOnly={!d.can.edit} issues={liveIssues ?? d.issues} />
                  ) : (
                    <DefinitionForm value={parsed.value as Record<string, unknown>} onChange={(next) => setText(pretty(next))} readOnly={!d.can.edit} issues={liveIssues ?? []} />
                  )
                ) : (
                  <Textarea
                    aria-label="Definition JSON"
                    spellCheck={false}
                    readOnly={!d.can.edit}
                    rows={30}
                    className="font-mono text-xs leading-relaxed"
                    value={text}
                    onChange={(e) => setText(e.target.value)}
                  />
                )}
                {dirty && <p className="text-xs text-amber-700">Unsaved changes</p>}
              </CardBody>
            </Card>
            <div className="space-y-6 xl:col-span-2">
              <Card>
                <CardHeader title="Validation" />
                <CardBody className="space-y-3">
                  {dirty && liveIssues && (
                    <p className={liveIssues.length ? 'text-sm text-amber-700' : 'text-sm text-emerald-700'} data-testid="live-validation">
                      {liveIssues.length ? `Unsaved changes: ${liveIssues.length} problem${liveIssues.length > 1 ? 's' : ''}${provider ? ' (shown in the form sections)' : ''}` : 'Unsaved changes are valid.'}
                    </p>
                  )}
                  {/* Secret types have no form to show them in: list the unsaved problems here. */}
                  {!provider && dirty && !!liveIssues?.length && (
                    <ul className="space-y-1.5 text-amber-700" data-testid="live-validation-issues">
                      {liveIssues.map((i) => (
                        <li key={i} className="font-mono text-xs">
                          {i}
                        </li>
                      ))}
                    </ul>
                  )}                  {d.issues.length === 0 ? (
                    <p className="flex items-center gap-2 text-sm text-emerald-700">
                      <FileCheck2 className="h-4 w-4" /> The saved definition is valid.
                    </p>
                  ) : (
                    <ul className="space-y-1.5 text-sm text-red-700" data-testid="validation-issues">
                      {d.issues.map((i) => (
                        <li key={i} className="font-mono text-xs">
                          {i}
                        </li>
                      ))}
                    </ul>
                  )}
                </CardBody>
              </Card>
              {secretType ? (
                <SecretTypeSummary def={(parsed.value && typeof parsed.value === 'object' ? parsed.value : d.definition) as SecretTypeShape} />
              ) : docs ? (
                <DocsPageSummary def={(parsed.value && typeof parsed.value === 'object' ? parsed.value : d.definition) as DocsPageShape} />
              ) : (
                <Summary def={def} />
              )}
            </div>
          </div>
        )}
        {tab === 'changes' && <Changes d={d} />}
        {tab === 'preview' && provider && <Preview vref={ref} def={def} valid={d.issues.length === 0} />}
        {tab === 'signature' && d.digest && (
          <Card>
            <CardHeader title="Signature" description={`Ed25519 over ${KINDS[d.kind ?? kind].signatureContext}:<digest>, where digest = sha256(canonical JSON).`} />
            <CardBody>
              <DetailList
                columns={1}
                items={[
                  { label: 'Digest (sha256)', value: d.digest, mono: true },
                  {
                    label: 'Signed by keys',
                    value: (
                      <ul className="space-y-1" data-testid="signature-keys">
                        {d.signatures.map((s) => (
                          <li key={s.keyId} className="flex items-center gap-2">
                            <span className="font-mono text-xs">{s.keyId}</span>
                            {s.active ? <Badge tone="green">active key</Badge> : <Badge>previous key</Badge>}
                            <span className="text-xs text-slate-500">{formatDateTime(s.signedAt)}</span>
                          </li>
                        ))}
                      </ul>
                    ),
                  },
                  { label: 'Approved', value: `${formatDateTime(d.reviewedAt)}${d.reviewNote ? ` · “${d.reviewNote}”` : ''}` },
                ]}
              />
            </CardBody>
          </Card>
        )}
      </div>

      <ApproveDialog open={dialog === 'approve' || dialog === 'publish'} direct={dialog === 'publish'} vref={ref} d={d} onClose={() => setDialog(null)} onDone={(r) => (update(r), setDialog(null), toast.success(`Published v${r.version}`, 'Signed and now served in the catalog.'))} />
      <RejectDialog open={dialog === 'reject'} vref={ref} onClose={() => setDialog(null)} onDone={(r) => (update(r), setDialog(null), toast.info('Changes requested', 'The version is back in draft.'))} />
    </>
  );
}

function Summary({ def }: { def: DefShape }) {
  return (
    <Card>
      <CardHeader title="Summary" />
      <CardBody className="space-y-4">
        <DetailList
          columns={1}
          items={[
            { label: 'Base URL', value: def.api?.baseUrl ?? '—', mono: true },
            { label: 'Allowed hosts', value: def.api?.allowedHosts?.join(', ') ?? '—', mono: true },
            { label: 'Resource', value: def.resource ? `${def.resource.label ?? def.resource.name} (${def.resource.name})` : '—' },
            { label: 'Auth methods', value: def.auth?.map((a) => `${a.label} (${a.kind})`).join(', ') ?? '—' },
          ]}
        />
        <div>
          <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Operations</p>
          <ul className="space-y-2">
            {(def.operations ?? []).map((o) => (
              <li key={o.id} className="rounded-md border border-slate-200 p-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium text-slate-800">{o.label}</span>
                  <Badge tone={o.risk === 'read' ? 'green' : o.risk === 'write' ? 'amber' : 'red'}>{o.risk}</Badge>
                </div>
                <p className="mt-1 font-mono text-xs text-slate-500">
                  {o.request?.method} {o.request?.path}
                </p>
              </li>
            ))}
          </ul>
        </div>
      </CardBody>
    </Card>
  );
}

/** Secret type diffs flag a payload field that stops being sensitive (its value would then appear in summaries). */
const LOST_SENSITIVITY = '(no longer sensitive)';

function Changes({ d }: { d: CmsVersionDetail }) {
  const lostSensitivity = d.diff.changes.filter((c) => c.area.includes(LOST_SENSITIVITY));
  return (
    <Card>
      <CardHeader title={d.diff.againstVersion ? `Compared with v${d.diff.againstVersion}` : 'First version'} />
      <CardBody className="space-y-3">
        {lostSensitivity.length > 0 && (
          <Callout tone="warning" title={lostSensitivity.length > 1 ? `${lostSensitivity.length} fields are no longer sensitive` : 'A field is no longer sensitive'}>
            Their values will be shown unmasked in secret summaries once this version is published. Confirm that{' '}
            {lostSensitivity.map((c) => c.area.replace(LOST_SENSITIVITY, '').replace(/^field /, '').trim()).join(', ')} never hold{lostSensitivity.length > 1 ? '' : 's'} secret material.
          </Callout>
        )}
        {d.diff.hostChange && (
          <Callout tone="warning" title={d.diff.againstVersion ? 'API host changed' : 'New API hosts'}>
            api.baseUrl or api.allowedHosts {d.diff.againstVersion ? 'differ from the published version' : 'are published for the first time'}. Approval requires confirming them.
          </Callout>
        )}
        {d.diff.changes.length === 0 ? (
          <p className="text-sm text-slate-500">{d.diff.againstVersion ? 'No differences.' : 'Everything is new.'}</p>
        ) : (
          <ul className="divide-y divide-slate-100 text-sm">
            {d.diff.changes.map((c) => (
              <li key={c.area} className={c.area.includes(LOST_SENSITIVITY) ? '-mx-2 flex items-center justify-between rounded-md bg-amber-50 px-2 py-2' : 'flex items-center justify-between py-2'} data-warning={c.area.includes(LOST_SENSITIVITY) || undefined}>
                <span className={c.area.includes(LOST_SENSITIVITY) ? 'font-mono text-xs font-medium text-amber-900' : 'font-mono text-xs'}>{c.area}</span>
                <Badge tone={c.kind === 'added' ? 'green' : c.kind === 'removed' ? 'red' : 'amber'}>{c.kind}</Badge>
              </li>
            ))}
          </ul>
        )}
      </CardBody>
    </Card>
  );
}

function Preview({ vref, def, valid }: { vref: VersionRef; def: DefShape; valid: boolean }) {
  const ops = def.operations ?? [];
  const [operation, setOperation] = useState(ops[0]?.id ?? '');
  const fields = [def.resource?.name, ...Object.keys(def.resourceFields ?? {})].filter(Boolean) as string[];
  const [resource, setResource] = useState<Record<string, string>>(() => (def.resource?.name && def.resource.example ? { [def.resource.name]: def.resource.example } : {}));
  const [input, setInput] = useState('{}');
  const [result, setResult] = useState<CmsPreviewResult | null>(null);
  const run = useMutation(() => api.post<CmsPreviewResult>('/version/preview', { ...vref, operation, resource, input: JSON.parse(input || '{}') }));
  if (!valid) return <Callout tone="warning">Fix the validation problems to preview requests.</Callout>;
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card>
        <CardHeader title="Try an operation" description="Builds the request the customer webhook would send. No credential is involved." />
        <CardBody className="space-y-4">
          <Field label="Operation" htmlFor="previewOp">
            <Select id="previewOp" value={operation} onChange={(e) => setOperation(e.target.value)}>
              {ops.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.label} ({o.id})
                </option>
              ))}
            </Select>
          </Field>
          {fields.map((f) => (
            <Field key={f} label={`resource.${f}`} htmlFor={`res-${f}`}>
              <Input id={`res-${f}`} className="font-mono" value={resource[f] ?? ''} onChange={(e) => setResource({ ...resource, [f]: e.target.value })} />
            </Field>
          ))}
          <Field label="input (JSON)" htmlFor="previewInput">
            <Textarea id="previewInput" rows={4} className="font-mono text-xs" value={input} onChange={(e) => setInput(e.target.value)} />
          </Field>
          <FormError error={run.error} />
          <Button onClick={async () => setResult((await run.run()) ?? null)} loading={run.pending}>
            <Play className="h-4 w-4" /> Preview request
          </Button>
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Result" />
        <CardBody className="space-y-4">
          {!result && !run.error && <p className="text-sm text-slate-500">Run a preview to see the request.</p>}
          {result?.error && <Callout tone="warning">{result.error}</Callout>}
          {result?.request.url && (
            <>
              <p className="break-all font-mono text-xs" data-testid="preview-url">
                <span className="font-semibold">{result.request.method}</span> {result.request.url}
              </p>
              <div>
                <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">Headers</p>
                <ul className="font-mono text-xs text-slate-600">
                  {result.request.headers.map((h) => (
                    <li key={h}>{h}</li>
                  ))}
                </ul>
              </div>
              {result.request.body !== null && <JsonView value={result.request.body} />}
              {result.mockResponse && (
                <div>
                  <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">Mock response after the allow-list (HTTP {result.mockResponse.status})</p>
                  <JsonView value={result.mockResponse.body} />
                </div>
              )}
            </>
          )}
        </CardBody>
      </Card>
    </div>
  );
}

function ApproveDialog({ open, direct, vref, d, onClose, onDone }: { open: boolean; direct: boolean; vref: VersionRef; d: CmsVersionDetail; onClose: () => void; onDone: (r: CmsVersionDetail) => void }) {
  const [note, setNote] = useState('');
  const [ack, setAck] = useState(false);
  const approve = useMutation(() => api.post<CmsVersionDetail>(`/version/${direct ? 'publish' : 'approve'}`, { ...vref, note, acknowledgeHostChange: ack }));
  const label = direct ? 'Publish now' : 'Approve & publish';
  const def = d.definition as DefShape;
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={direct ? `Publish v${d.version}` : `Approve and publish v${d.version}`}
      description={`The definition is signed with the CMS key and replaces the published version in the catalog.${direct ? ' As an administrator you publish it without a second reviewer; the audit log records that.' : ''}`}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button loading={approve.pending} disabled={d.diff.hostChange && !ack} onClick={async () => (await approve.run().then((r) => r && onDone(r)))}>
            {label}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <FormError error={approve.error} />
        {d.diff.hostChange && (
          <div className="space-y-2 rounded-lg border border-amber-200 bg-amber-50 p-3">
            <p className="text-sm text-amber-900">Customer credentials for this application will be sent to:</p>
            <ul className="font-mono text-xs text-amber-900">
              <li>{def.api?.baseUrl}</li>
              {def.api?.allowedHosts?.map((h) => (
                <li key={h}>allowed host: {h}</li>
              ))}
            </ul>
            <Checkbox checked={ack} onChange={setAck} label="I confirm these hosts belong to the provider" />
          </div>
        )}
        <Field label="Note (optional)" htmlFor="approveNote">
          <Textarea id="approveNote" rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
      </div>
    </Dialog>
  );
}

function RejectDialog({ open, vref, onClose, onDone }: { open: boolean; vref: VersionRef; onClose: () => void; onDone: (r: CmsVersionDetail) => void }) {
  const [note, setNote] = useState('');
  const reject = useMutation(() => api.post<CmsVersionDetail>('/version/reject', { ...vref, note }));
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Request changes"
      description="The version goes back to draft with your note."
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="danger" loading={reject.pending} onClick={async () => (await reject.run().then((r) => r && onDone(r)))}>
            Request changes
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <FormError error={reject.error} />
        <Field label="What needs to change" htmlFor="rejectNote" required error={reject.fieldErrors.note}>
          <Textarea id="rejectNote" rows={3} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
      </div>
    </Dialog>
  );
}
