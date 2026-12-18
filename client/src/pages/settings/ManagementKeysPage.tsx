import { useState } from 'react';
import { KeyRound, Plus } from 'lucide-react';
import { MANAGEMENT_KEY_ROLES, PERMISSIONS, ROLE_LABELS, ROLE_PERMISSIONS, type IssuedManagementKey, type ManagementKey, type ManagementKeyRole, type Permission } from '@token-vault/shared';
import { usePost } from '@/hooks/useApi';
import { useAuth } from '@/context/AuthContext';
import { ApiError, api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { ConfirmDialog, Dialog } from '@/components/ui/dialog';
import { Callout, EmptyState, ErrorState, FormError } from '@/components/ui/feedback';
import { Checkbox, Field, Input, Select } from '@/components/ui/form';
import { DataTable } from '@/components/ui/table';
import { PageHeader } from '@/components/ui/navigation';
import { Mono, SecretOnceDialog } from '@/components/ui/secret';
import { KeyHygieneBadges } from '@/components/agent/KeyHygiene';
import { useToast } from '@/components/ui/toast';
import { formatDateTime, relativeTime } from '@/lib/utils';

/**
 * Settings → Management keys (admin SDK): keys an organization's own platform uses to manage
 * integrations, secrets, agents and access, policies and audit through the admin API. Owner only.
 */
export function ManagementKeysPage() {
  const { can } = useAuth();
  const toast = useToast();
  const owner = can(PERMISSIONS.ORG_MANAGE);
  const { data, error, loading, reload } = usePost<{ items: ManagementKey[] }>(owner ? '/managementKey/getall' : null);
  const [creating, setCreating] = useState(false);
  const [issued, setIssued] = useState<IssuedManagementKey | null>(null);
  const [confirm, setConfirm] = useState<null | { kind: 'rotate' | 'revoke' | 'revokePrevious'; key: ManagementKey }>(null);
  const [graceMinutes, setGraceMinutes] = useState(60);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<ApiError | null>(null);

  const act = async (fn: () => Promise<void>) => {
    setBusy(true);
    setActionError(null);
    try {
      await fn();
      setConfirm(null);
      reload();
    } catch (e) {
      setActionError(e instanceof ApiError ? e : new ApiError(0, 'ERROR', String(e)));
      setConfirm(null);
    } finally {
      setBusy(false);
    }
  };

  if (!owner) {
    return (
      <div className="space-y-4">
        <PageHeader title="Management keys" breadcrumbs={[{ label: 'Settings' }, { label: 'Management keys' }]} />
        <Callout tone="info">Only an Organization Owner can see and manage management keys.</Callout>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Management keys"
        description="Keys your own platform uses to manage Token Vault through the admin API and the admin SDK."
        breadcrumbs={[{ label: 'Settings' }, { label: 'Management keys' }]}
        actions={
          <Button onClick={() => setCreating(true)}>
            <Plus className="h-4 w-4" /> Create key
          </Button>
        }
      />
      <Callout tone="security" title="What a key can do">
        A key acts like a member with its role, on integrations, secrets, agents and access, policies and audit. It never manages members, sign-in, single sign-on, settings or other keys, and never approves anything. Revealing or granting production secrets and weakening policies wait for a person under <strong>Settings → Admin approvals</strong>. The audit names the key. Token Vault keeps only a hash: a key is shown once.
      </Callout>
      <FormError error={actionError} />
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <Card>
          <DataTable
            rows={data?.items}
            loading={loading}
            rowKey={(k) => k.id}
            empty={<EmptyState icon={<KeyRound className="h-5 w-5" />} title="No management keys" description="Create one to manage Token Vault from your own platform." />}
            columns={[
              {
                key: 'name',
                header: 'Key',
                cell: (k) => (
                  <div data-testid={`management-key-${k.name}`}>
                    <p className="font-medium text-slate-800">{k.name}</p>
                    <Mono>{k.maskedKey}</Mono>
                    {k.description && <p className="text-xs text-slate-500">{k.description}</p>}
                  </div>
                ),
              },
              {
                key: 'role',
                header: 'Role',
                cell: (k) => (
                  <span className="text-sm">
                    {ROLE_LABELS[k.role]}
                    {k.permissions && <span className="block text-xs text-slate-500">Only: {k.permissions.join(', ')}</span>}
                  </span>
                ),
              },
              {
                key: 'status',
                header: 'Status',
                cell: (k) =>
                  k.status === 'ACTIVE' ? (
                    <span className="flex flex-wrap gap-1">
                      <Badge tone="green" dot>
                        Active
                      </Badge>
                      <KeyHygieneBadges state={k.keyHygiene} />
                      {k.previousKeyExpiresAt && <Badge tone="amber">Old key until {formatDateTime(k.previousKeyExpiresAt)}</Badge>}
                    </span>
                  ) : (
                    <span className="text-sm text-slate-500">Revoked {relativeTime(k.revokedAt)}{k.revokedBy ? ` by ${k.revokedBy}` : ''}</span>
                  ),
              },
              { key: 'used', header: 'Last used', cell: (k) => <span className="text-slate-500">{k.lastUsedAt ? relativeTime(k.lastUsedAt) : 'Never'}{k.lastUsedIp ? <span className="block text-xs">from {k.lastUsedIp}</span> : null}</span>, hideBelow: 'md' },
              { key: 'created', header: 'Created', cell: (k) => <span className="text-slate-500">{formatDateTime(k.createdAt)}<span className="block text-xs">by {k.createdBy.name}</span></span>, hideBelow: 'lg' },
              {
                key: 'actions',
                header: '',
                cell: (k) =>
                  k.status === 'ACTIVE' && (
                    <div className="flex justify-end gap-1">
                      {k.previousKeyExpiresAt && (
                        <Button size="sm" variant="ghost" onClick={() => setConfirm({ kind: 'revokePrevious', key: k })}>
                          End old key
                        </Button>
                      )}
                      <Button size="sm" variant="outline" onClick={() => setConfirm({ kind: 'rotate', key: k })}>
                        Rotate
                      </Button>
                      <Button size="sm" variant="danger-outline" onClick={() => setConfirm({ kind: 'revoke', key: k })}>
                        Revoke
                      </Button>
                    </div>
                  ),
              },
            ]}
          />
        </Card>
      )}

      <CreateKeyDialog
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={(r) => {
          setCreating(false);
          setIssued(r);
          reload();
        }}
      />
      <ConfirmDialog
        open={confirm?.kind === 'rotate'}
        onClose={() => setConfirm(null)}
        tone="primary"
        title={`Rotate ${confirm?.key.name ?? ''}?`}
        description="A new key is issued and shown once. Put it in your platform's secret store before the old one stops working."
        confirmLabel="Rotate key"
        loading={busy}
        onConfirm={() =>
          act(async () => {
            const r = await api.post<IssuedManagementKey>('/managementKey/rotate', { id: confirm!.key.id, graceMinutes });
            setIssued(r);
          })
        }
      >
        <div className="space-y-1.5">
          <label htmlFor="mkGrace" className="text-sm font-medium text-slate-800">
            Keep the old key working for
          </label>
          <Select id="mkGrace" value={String(graceMinutes)} onChange={(e) => setGraceMinutes(Number(e.target.value))}>
            <option value="0">No grace period: it stops now</option>
            <option value="60">1 hour</option>
            <option value="1440">24 hours</option>
            <option value="10080">7 days</option>
          </Select>
        </div>
      </ConfirmDialog>
      <ConfirmDialog
        open={confirm?.kind === 'revokePrevious'}
        onClose={() => setConfirm(null)}
        title="End the old key now?"
        description="The key from before the last rotation stops working immediately instead of at the end of its grace period."
        confirmLabel="End old key"
        loading={busy}
        onConfirm={() =>
          act(async () => {
            await api.post('/managementKey/revokePrevious', { id: confirm!.key.id });
            toast.success('Old key ended');
          })
        }
      />
      <ConfirmDialog
        open={confirm?.kind === 'revoke'}
        onClose={() => setConfirm(null)}
        title={`Revoke ${confirm?.key.name ?? ''}?`}
        description="The key stops working at once. Anything still using it gets 401 MANAGEMENT_KEY_REVOKED. This cannot be undone: create a new key instead."
        confirmLabel="Revoke key"
        loading={busy}
        onConfirm={() =>
          act(async () => {
            await api.post('/managementKey/revoke', { id: confirm!.key.id });
            toast.success('Key revoked', confirm!.key.name);
          })
        }
      />
      {issued && (
        <SecretOnceDialog
          open
          title={`Management key ${issued.key.name}`}
          description={`Key ${issued.key.keyId} · ${ROLE_LABELS[issued.key.role]}`}
          secret={issued.managementKey}
          secretLabel="Management key"
          storeIn="your platform's secret store (TOKEN_VAULT_MANAGEMENT_KEY)"
          onDone={() => setIssued(null)}
        />
      )}
    </div>
  );
}

function CreateKeyDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (r: IssuedManagementKey) => void }) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [role, setRole] = useState<ManagementKeyRole>('VAULT_ADMIN');
  const [limit, setLimit] = useState(false);
  const [permissions, setPermissions] = useState<Permission[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const available = ROLE_PERMISSIONS[role];

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<IssuedManagementKey>('/managementKey/create', { name, description, role, ...(limit ? { permissions } : {}) });
      setName('');
      setDescription('');
      setLimit(false);
      setPermissions([]);
      onCreated(r);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, 'ERROR', String(e)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Create management key"
      description="For one platform or job: give it the smallest role that does the work."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy || !name.trim() || (limit && !permissions.length)}>
            Create key
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <FormError error={error} />
        <Field label="Name" htmlFor="mkName" required>
          <Input id="mkName" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} placeholder="Automation platform (production)" />
        </Field>
        <Field label="Description" htmlFor="mkDescription">
          <Input id="mkDescription" value={description} maxLength={300} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <Field label="Role" htmlFor="mkRole" hint="An administrative role may need a second person's approval (dual control).">
          <Select
            id="mkRole"
            value={role}
            onChange={(e) => {
              setRole(e.target.value as ManagementKeyRole);
              setPermissions([]);
            }}
          >
            {MANAGEMENT_KEY_ROLES.map((r) => (
              <option key={r} value={r}>
                {ROLE_LABELS[r]}
              </option>
            ))}
          </Select>
        </Field>
        <Checkbox checked={limit} onChange={setLimit} label="Limit to some of the role's permissions" testId="mk-limit" />
        {limit && (
          <div className="grid grid-cols-1 gap-1 rounded-lg border border-slate-200 p-3 sm:grid-cols-2">
            {available.map((p) => (
              <Checkbox key={p} checked={permissions.includes(p)} onChange={(on) => setPermissions((cur) => (on ? [...cur, p] : cur.filter((x) => x !== p)))} label={<span className="font-mono text-xs">{p}</span>} />
            ))}
          </div>
        )}
      </div>
    </Dialog>
  );
}
