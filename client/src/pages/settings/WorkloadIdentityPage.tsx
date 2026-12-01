import { useState } from 'react';
import { BadgeCheck, Boxes, Pencil, Plus, Trash2, XCircle } from 'lucide-react';
import { PERMISSIONS, WORKLOAD_IDENTITY_KINDS, WORKLOAD_LIMITS, type Agent, type WorkloadBinding, type WorkloadIdentity, type WorkloadIdentityKind } from '@token-vault/shared';
import { useMutation, usePost } from '@/hooks/useApi';
import { useAuth } from '@/context/AuthContext';
import { api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Field, Input, Select, Switch, Textarea } from '@/components/ui/form';
import { Callout, EmptyState, ErrorState, FormError } from '@/components/ui/feedback';
import { ConfirmDialog, Dialog } from '@/components/ui/dialog';
import { DataTable } from '@/components/ui/table';
import { PageHeader } from '@/components/ui/navigation';
import { Mono } from '@/components/ui/secret';
import { useToast } from '@/components/ui/toast';
import { relativeTime } from '@/lib/utils';

type IdentityRow = WorkloadIdentity & { activeSessions: number };
type Session = { id: string; agent: { id: string; name: string }; subject: string; sourceIp: string; createdAt: string; expiresAt: string };
type TokenCheck = { valid: true; subject: string; expiresAt: string; agents: { id: string; name: string; subject: string }[]; claims: Record<string, unknown> } | { valid: false; reason: string };

const KIND_LABEL = Object.fromEntries(WORKLOAD_IDENTITY_KINDS.map((k) => [k.kind, k.label])) as Record<WorkloadIdentityKind, string>;

/** Starting values per kind: what the platform's tokens usually carry. */
const PRESETS: Record<WorkloadIdentityKind, { issuer: string; audience: string; jwksUrl: string; subject: string; claims: string }> = {
  kubernetes: { issuer: 'https://kubernetes.default.svc.cluster.local', audience: 'token-vault', jwksUrl: '', subject: 'system:serviceaccount:orders:orders-api', claims: 'kubernetes.io.namespace=orders' },
  github_actions: { issuer: 'https://token.actions.githubusercontent.com', audience: 'token-vault', jwksUrl: 'https://token.actions.githubusercontent.com/.well-known/jwks', subject: 'repo:acme/orders:ref:refs/heads/main', claims: 'repository_owner=acme' },
  oidc: { issuer: '', audience: 'token-vault', jwksUrl: '', subject: '', claims: '' },
};

/**
 * Settings â†’ Workload identity: platforms whose workload tokens Token Vault trusts (Kubernetes
 * service accounts, GitHub Actions, cloud OIDC), and which agent each workload signs in as.
 * Workloads then need no stored Token Vault key. Only public keys are stored.
 */
export function WorkloadIdentityPage() {
  const { can } = useAuth();
  const toast = useToast();
  const manage = can(PERMISSIONS.POLICY_MANAGE);
  const { data, error, loading, reload } = usePost<{ items: IdentityRow[] }>('/workloadIdentity/getall');
  const agents = usePost<{ items: Agent[] }>('/agent/getall');
  const [editing, setEditing] = useState<IdentityRow | 'new' | null>(null);
  const [deleting, setDeleting] = useState<IdentityRow | null>(null);
  const [checking, setChecking] = useState<IdentityRow | null>(null);
  const [sessionsOf, setSessionsOf] = useState<IdentityRow | null>(null);
  const remove = useMutation((id: string) => api.del(`/workloadIdentity/delete/${id}`));
  const agentName = (id: string) => agents.data?.items.find((a) => a.id === id)?.name ?? id;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Workload identity"
        description="Let applications sign in with the identity their platform gives them, instead of a stored Token Vault key."
        breadcrumbs={[{ label: 'Settings' }, { label: 'Workload identity' }]}
        actions={
          manage && (
            <Button onClick={() => setEditing('new')}>
              <Plus className="h-4 w-4" /> Add workload identity
            </Button>
          )
        }
      />
      <Callout tone="security" title="How it works">
        A Kubernetes pod presents its service account token, a GitHub Actions job its OIDC token, a cloud workload its identity token. Token Vault checks the signature with the issuer's public keys, the issuer, the audience and the expiry, finds the binding for the token's subject, and returns a credential for the bound agent that lasts at most the session length you set (and never past the token's own expiry). The workload then has that agent's grants. Changing or disabling an identity ends its sessions.
      </Callout>
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <Card>
          <DataTable
            rows={data?.items}
            loading={loading}
            rowKey={(i) => i.id}
            empty={<EmptyState icon={<Boxes className="h-5 w-5" />} title="No workload identities" description="Applications authenticate with their agent's API key until you trust a platform here." />}
            columns={[
              {
                key: 'name',
                header: 'Identity',
                cell: (i) => (
                  <div className="min-w-0">
                    <div className="font-medium text-slate-800">{i.name}</div>
                    <div className="text-xs text-slate-500">{KIND_LABEL[i.kind]}</div>
                    <div className="truncate text-xs text-slate-500">{i.issuer}</div>
                  </div>
                ),
              },
              { key: 'aud', header: 'Audience', cell: (i) => <Mono>{i.audience}</Mono>, hideBelow: 'lg' },
              {
                key: 'bindings',
                header: 'Signs in as',
                cell: (i) => (
                  <ul className="max-w-sm space-y-0.5 text-xs">
                    {i.bindings.map((b, n) => (
                      <li key={n}>
                        <span className="font-medium text-slate-800">{agentName(b.agentId)}</span> <span className="text-slate-500">â† </span>
                        <span className="break-all font-mono text-slate-600">{b.subject}</span>
                        {Object.keys(b.claims).length > 0 && <span className="text-slate-500"> + {Object.entries(b.claims).map(([k, v]) => `${k}=${v}`).join(', ')}</span>}
                      </li>
                    ))}
                    {!i.bindings.length && <li className="text-slate-500">No bindings: no workload can sign in</li>}
                  </ul>
                ),
              },
              {
                key: 'sessions',
                header: 'Active sessions',
                cell: (i) => (
                  <button type="button" className="text-sm text-indigo-700 hover:underline disabled:text-slate-500 disabled:no-underline" disabled={!i.activeSessions} onClick={() => setSessionsOf(i)}>
                    {i.activeSessions}
                  </button>
                ),
                hideBelow: 'md',
              },
              { key: 'status', header: 'Status', cell: (i) => (i.enabled ? <Badge tone="green" dot>Enabled</Badge> : <Badge tone="gray" dot>Disabled</Badge>) },
              { key: 'used', header: 'Last sign-in', cell: (i) => <span className="text-slate-500">{relativeTime(i.lastUsedAt)}</span>, hideBelow: 'md' },
              {
                key: 'actions',
                header: '',
                cell: (i) =>
                  manage && (
                    <div className="flex justify-end gap-1">
                      <Button variant="ghost" size="sm" aria-label={`Check a token for ${i.name}`} onClick={() => setChecking(i)}>
                        <BadgeCheck className="h-4 w-4" />
                      </Button>
                      <Button variant="ghost" size="sm" aria-label={`Edit ${i.name}`} onClick={() => setEditing(i)}>
                        <Pencil className="h-4 w-4" />
                      </Button>
                      <Button variant="ghost" size="sm" aria-label={`Delete ${i.name}`} onClick={() => setDeleting(i)}>
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </div>
                  ),
              },
            ]}
          />
        </Card>
      )}

      {editing && (
        <IdentityDialog
          identity={editing === 'new' ? null : editing}
          agents={agents.data?.items ?? []}
          onClose={() => setEditing(null)}
          onSaved={(i, isNew) => {
            setEditing(null);
            toast.success(isNew ? 'Workload identity added' : 'Workload identity saved', i.name);
            reload();
          }}
        />
      )}
      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        title="Delete this workload identity?"
        description={`Workloads signing in with tokens from ${deleting?.issuer ?? 'this issuer'} are refused, and their ${deleting?.activeSessions ?? 0} active session(s) end now.`}
        confirmLabel="Delete identity"
        loading={remove.pending}
        onConfirm={async () => {
          if (!deleting) return;
          const ok = await remove.run(deleting.id);
          if (ok !== undefined) {
            toast.success('Workload identity deleted', deleting.name);
            setDeleting(null);
            reload();
          } else toast.error('Could not delete the identity', remove.error?.message);
        }}
      />
      {checking && <CheckTokenDialog identity={checking} onClose={() => setChecking(null)} />}
      {sessionsOf && (
        <SessionsDialog
          identity={sessionsOf}
          manage={manage}
          onClose={() => setSessionsOf(null)}
          onEnded={() => {
            setSessionsOf(null);
            reload();
          }}
        />
      )}
    </div>
  );
}

type BindingRow = { agentId: string; subject: string; claims: string };
const claimsText = (c: Record<string, string>) => Object.entries(c).map(([k, v]) => `${k}=${v}`).join('\n');
function parseClaims(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/[\n,]/)) {
    const i = line.indexOf('=');
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

const SESSION_LENGTHS = [
  { s: 300, label: '5 minutes' },
  { s: 900, label: '15 minutes' },
  { s: 1800, label: '30 minutes' },
  { s: 3600, label: '1 hour' },
];
const TOKEN_LIFETIMES = [
  { s: 600, label: '10 minutes' },
  { s: 3600, label: '1 hour' },
  { s: 86_400, label: '24 hours' },
  { s: WORKLOAD_LIMITS.MAX_TOKEN_LIFETIME_S, label: '7 days' },
];

function IdentityDialog({ identity, agents, onClose, onSaved }: { identity: IdentityRow | null; agents: Agent[]; onClose: () => void; onSaved: (i: WorkloadIdentity, isNew: boolean) => void }) {
  const preset = PRESETS.kubernetes;
  const [f, setF] = useState({
    name: identity?.name ?? '',
    kind: (identity?.kind ?? 'kubernetes') as WorkloadIdentityKind,
    issuer: identity?.issuer ?? preset.issuer,
    audience: identity?.audience ?? preset.audience,
    keySource: (identity?.jwksUrl ? 'url' : 'paste') as 'url' | 'paste',
    jwks: identity?.jwks ?? '',
    jwksUrl: identity?.jwksUrl ?? '',
    tokenLifetime: String(identity?.maxTokenLifetimeSeconds ?? 86_400),
    sessionTtl: String(identity?.sessionTtlSeconds ?? 900),
    bindings: (identity?.bindings ?? [{ agentId: '', subject: preset.subject, claims: { 'kubernetes.io.namespace': 'orders' } }]).map((b: WorkloadBinding): BindingRow => ({ agentId: b.agentId, subject: b.subject, claims: claimsText(b.claims) })),
    enabled: identity?.enabled ?? true,
  });
  const set = (patch: Partial<typeof f>) => setF((x) => ({ ...x, ...patch }));
  const setBinding = (i: number, patch: Partial<BindingRow>) => set({ bindings: f.bindings.map((b, j) => (j === i ? { ...b, ...patch } : b)) });
  const save = useMutation((body: unknown) => api.post<WorkloadIdentity>('/workloadIdentity/save', identity ? { ...(body as object), id: identity.id } : body));
  const fe = save.fieldErrors;
  const bindingError = Object.entries(fe).find(([k]) => k.startsWith('bindings'))?.[1];

  function chooseKind(kind: WorkloadIdentityKind) {
    const p = PRESETS[kind];
    // Fill in the platform's usual values, without overwriting what was typed for an existing identity.
    if (identity) return set({ kind });
    set({ kind, issuer: p.issuer, audience: p.audience, jwksUrl: p.jwksUrl, keySource: p.jwksUrl ? 'url' : 'paste', bindings: f.bindings.map((b, i) => (i === 0 ? { ...b, subject: p.subject, claims: p.claims } : b)) });
  }

  return (
    <Dialog
      open
      onClose={onClose}
      size="lg"
      title={identity ? 'Edit workload identity' : 'Add workload identity'}
      description="Values must match the tokens the platform issues to your workloads."
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button
            loading={save.pending}
            onClick={async () => {
              const r = await save.run({
                name: f.name,
                kind: f.kind,
                issuer: f.issuer,
                audience: f.audience,
                jwks: f.keySource === 'paste' ? f.jwks : null,
                jwksUrl: f.keySource === 'url' ? f.jwksUrl : null,
                maxTokenLifetimeSeconds: Number(f.tokenLifetime),
                sessionTtlSeconds: Number(f.sessionTtl),
                bindings: f.bindings.map((b) => ({ agentId: b.agentId, subject: b.subject.trim(), claims: parseClaims(b.claims) })),
                enabled: f.enabled,
              });
              if (r) onSaved(r, !identity);
            }}
          >
            {identity ? 'Save identity' : 'Add identity'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <FormError error={save.error} />
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name" htmlFor="wi-name" required error={fe.name}>
            <Input id="wi-name" value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder="Production cluster" invalid={!!fe.name} />
          </Field>
          <Field label="Platform" htmlFor="wi-kind">
            <Select id="wi-kind" value={f.kind} onChange={(e) => chooseKind(e.target.value as WorkloadIdentityKind)}>
              {WORKLOAD_IDENTITY_KINDS.map((k) => (
                <option key={k.kind} value={k.kind}>
                  {k.label}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Issuer (iss)" htmlFor="wi-iss" required error={fe.issuer} hint={f.kind === 'kubernetes' ? 'kubectl get --raw /.well-known/openid-configuration shows it' : "Exactly as in the tokens' iss claim."}>
            <Input id="wi-iss" value={f.issuer} onChange={(e) => set({ issuer: e.target.value })} invalid={!!fe.issuer} />
          </Field>
          <Field label="Audience (aud)" htmlFor="wi-aud" required error={fe.audience} hint={f.kind === 'kubernetes' ? 'The audience of the projected token volume' : 'The audience the workload asks its token for'}>
            <Input id="wi-aud" value={f.audience} onChange={(e) => set({ audience: e.target.value })} invalid={!!fe.audience} />
          </Field>
        </div>
        <Field label="Public keys" error={fe.jwks ?? fe.jwksUrl}>
          <div className="space-y-2">
            <div className="flex gap-4 text-sm">
              <label className="flex items-center gap-1.5">
                <input type="radio" checked={f.keySource === 'paste'} onChange={() => set({ keySource: 'paste' })} /> Paste the JWKS
              </label>
              <label className="flex items-center gap-1.5">
                <input type="radio" checked={f.keySource === 'url'} onChange={() => set({ keySource: 'url' })} /> Fetch from an address
              </label>
            </div>
            {f.keySource === 'paste' ? (
              <Textarea aria-label="JWKS" rows={5} className="font-mono text-xs" value={f.jwks} onChange={(e) => set({ jwks: e.target.value })} placeholder={f.kind === 'kubernetes' ? 'kubectl get --raw /openid/v1/jwks' : '{"keys": [...]}'} invalid={!!fe.jwks} />
            ) : (
              <Input aria-label="JWKS address" className="font-mono text-xs" value={f.jwksUrl} onChange={(e) => set({ jwksUrl: e.target.value })} placeholder="https://â€¦/jwks" invalid={!!fe.jwksUrl} />
            )}
            <p className="text-xs text-slate-500">{f.keySource === 'paste' ? 'Public keys only. Paste them again when the issuer rotates its keys.' : 'Fetched over HTTPS and cached; new keys are picked up when a token names one. The host must be on the operatorâ€™s list (WORKLOAD_JWKS_ALLOWED_HOSTS).'}</p>
          </div>
        </Field>
        <div>
          <p className="text-sm font-medium text-slate-800">Bindings</p>
          <p className="text-xs text-slate-500">A token signs in as the agent whose binding matches its subject (sub) and claims. Use * for any characters; claims are name=value, one per line (nested claims with dots, e.g. kubernetes.io.namespace).</p>
          {bindingError && <p className="mt-1 text-xs text-red-600">{bindingError}</p>}
          <div className="mt-2 space-y-3">
            {f.bindings.map((b, i) => (
              <div key={i} className="grid gap-2 rounded-lg border border-slate-200 p-3 sm:grid-cols-[12rem_1fr_auto]">
                <Select aria-label={`Binding ${i + 1} agent`} value={b.agentId} onChange={(e) => setBinding(i, { agentId: e.target.value })}>
                  <option value="">Choose an agentâ€¦</option>
                  {agents.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </Select>
                <div className="space-y-2">
                  <Input aria-label={`Binding ${i + 1} subject`} className="font-mono text-xs" value={b.subject} onChange={(e) => setBinding(i, { subject: e.target.value })} placeholder={WORKLOAD_IDENTITY_KINDS.find((k) => k.kind === f.kind)?.subjectHint} />
                  <Textarea aria-label={`Binding ${i + 1} claims`} rows={2} className="font-mono text-xs" value={b.claims} onChange={(e) => setBinding(i, { claims: e.target.value })} placeholder="claim=value (optional)" />
                </div>
                <Button variant="ghost" size="icon" aria-label={`Remove binding ${i + 1}`} onClick={() => set({ bindings: f.bindings.filter((_, j) => j !== i) })}>
                  <Trash2 className="h-4 w-4" />
                </Button>
              </div>
            ))}
          </div>
          {f.bindings.length < WORKLOAD_LIMITS.MAX_BINDINGS && (
            <Button className="mt-2" size="sm" variant="outline" onClick={() => set({ bindings: [...f.bindings, { agentId: '', subject: '', claims: '' }] })}>
              <Plus className="h-4 w-4" /> Add binding
            </Button>
          )}
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Session length" htmlFor="wi-ttl" error={fe.sessionTtlSeconds} hint="How long a sign-in lasts (never past the token's expiry). The SDKs sign in again before it ends.">
            <Select id="wi-ttl" value={f.sessionTtl} onChange={(e) => set({ sessionTtl: e.target.value })}>
              {SESSION_LENGTHS.map((l) => (
                <option key={l.s} value={l.s}>
                  {l.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Longest token lifetime" htmlFor="wi-life" error={fe.maxTokenLifetimeSeconds} hint="Tokens valid for longer are refused.">
            <Select id="wi-life" value={f.tokenLifetime} onChange={(e) => set({ tokenLifetime: e.target.value })}>
              {TOKEN_LIFETIMES.map((l) => (
                <option key={l.s} value={l.s}>
                  {l.label}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <div className="flex items-center justify-between rounded-md border border-slate-200 px-3 py-2">
          <div>
            <div className="text-sm font-medium text-slate-800">Enabled</div>
            <div className="text-xs text-slate-500">While disabled, sign-ins are refused and active sessions end.</div>
          </div>
          <Switch checked={f.enabled} onChange={(v) => set({ enabled: v })} label="Enabled" />
        </div>
      </div>
    </Dialog>
  );
}

function CheckTokenDialog({ identity, onClose }: { identity: IdentityRow; onClose: () => void }) {
  const [token, setToken] = useState('');
  const check = useMutation((t: string) => api.post<TokenCheck>('/workloadIdentity/testToken', { id: identity.id, token: t }));
  const [result, setResult] = useState<TokenCheck | null>(null);
  return (
    <Dialog
      open
      onClose={onClose}
      size="lg"
      title={`Check a token for ${identity.name}`}
      description="Verifies a workload token the way a sign-in does. Nothing is signed in or recorded."
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            Close
          </Button>
          <Button loading={check.pending} disabled={!token.trim()} onClick={async () => setResult((await check.run(token.trim())) ?? null)}>
            Check token
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <FormError error={check.error} />
        <Field label="Workload token (JWT)" htmlFor="wt-token" hint={identity.kind === 'kubernetes' ? `kubectl create token <service account> --audience ${identity.audience}` : undefined}>
          <Textarea id="wt-token" rows={5} className="font-mono text-xs" value={token} onChange={(e) => setToken(e.target.value)} placeholder="eyJhbGciOiâ€¦" />
        </Field>
        {result &&
          (result.valid ? (
            <Callout tone={result.agents.length === 1 ? 'info' : 'warning'} title={result.agents.length === 1 ? `Valid: signs in as ${result.agents[0]!.name}` : result.agents.length ? 'Valid, but bound to several agents (the workload must name one)' : 'Valid, but no binding matches'}>
              <dl className="mt-1 grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-sm">
                <dt className="text-slate-500">Subject</dt>
                <dd className="break-all font-mono">{result.subject}</dd>
                <dt className="text-slate-500">Expires</dt>
                <dd>{new Date(result.expiresAt).toLocaleString()}</dd>
                <dt className="text-slate-500">Claims</dt>
                <dd>
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all font-mono text-xs">{JSON.stringify(result.claims, null, 2)}</pre>
                </dd>
              </dl>
            </Callout>
          ) : (
            <Callout tone="danger" title="Not accepted">
              {result.reason}
            </Callout>
          ))}
      </div>
    </Dialog>
  );
}

function SessionsDialog({ identity, manage, onClose, onEnded }: { identity: IdentityRow; manage: boolean; onClose: () => void; onEnded: () => void }) {
  const toast = useToast();
  const { data, loading, error } = usePost<{ items: Session[] }>('/workloadIdentity/sessions', { id: identity.id });
  const end = useMutation(() => api.post<{ ended: number }>('/workloadIdentity/revokeSessions', { id: identity.id }));
  return (
    <Dialog
      open
      onClose={onClose}
      size="lg"
      title={`Active sessions: ${identity.name}`}
      description="Workloads signed in with this identity. Ending them makes each workload sign in again (with its current token)."
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            Close
          </Button>
          {manage && (
            <Button
              variant="danger"
              loading={end.pending}
              onClick={async () => {
                const r = await end.run();
                if (r) {
                  toast.success('Sessions ended', `${r.ended} session(s)`);
                  onEnded();
                }
              }}
            >
              <XCircle className="h-4 w-4" /> End all sessions
            </Button>
          )}
        </>
      }
    >
      {error ? (
        <ErrorState error={error} />
      ) : (
        <DataTable
          rows={data?.items}
          loading={loading}
          rowKey={(s) => s.id}
          empty={<EmptyState title="No active sessions" />}
          columns={[
            { key: 'agent', header: 'Agent', cell: (s) => <span className="font-medium text-slate-800">{s.agent.name}</span> },
            { key: 'subject', header: 'Subject', cell: (s) => <span className="break-all font-mono text-xs">{s.subject}</span> },
            { key: 'ip', header: 'From', cell: (s) => <Mono>{s.sourceIp}</Mono> },
            { key: 'exp', header: 'Ends', cell: (s) => <span className="text-slate-500">{relativeTime(s.expiresAt)}</span> },
          ]}
        />
      )}
    </Dialog>
  );
}
