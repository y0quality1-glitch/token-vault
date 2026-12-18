import { useEffect, useState } from 'react';
import { Fingerprint, KeyRound, LogOut, MonitorSmartphone, ShieldCheck } from 'lucide-react';
import { passkeysSupported, registerPasskey } from '@/lib/passkeys';
import QRCode from 'qrcode';
import { DUAL_CONTROL_KINDS, PERMISSIONS, type ConsolePasskey, type DualControlKind, type ConsoleSession, type MfaRequirement, type Organization, type SessionInfo } from '@token-vault/shared';
import { useMutation, usePost } from '@/hooks/useApi';
import { useAuth } from '@/context/AuthContext';
import { api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, CardBody, CardHeader } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Checkbox, Field, Input, Select } from '@/components/ui/form';
import { Callout, FormError } from '@/components/ui/feedback';
import { Dialog } from '@/components/ui/dialog';
import { DataTable } from '@/components/ui/table';
import { PageHeader } from '@/components/ui/navigation';
import { Mono } from '@/components/ui/secret';
import { useToast } from '@/components/ui/toast';
import { relativeTime } from '@/lib/utils';

/**
 * Settings → Security (hardening H1a): the signed-in user's second factor (authenticator app and
 * recovery codes), sessions and password; and, for organization managers, who must use MFA and the
 * idle timeout.
 */
export function SecurityPage() {
  const { session, can } = useAuth();
  if (!session) return null;
  return (
    <div className="space-y-6">
      <PageHeader title="Security" description="How you sign in, where you are signed in, and your organization's sign-in rules." breadcrumbs={[{ label: 'Settings' }, { label: 'Security' }]} />
      {session.mfa?.enrollmentRequired && (
        <Callout tone="warning" title="Set up a second factor to continue">
          {session.currentOrganization?.name ?? 'Your organization'} requires an authenticator app for your role. Until it is set up, the rest of the console is closed.
        </Callout>
      )}
      {session.sso && (
        <Callout tone="info" title="Signed in with single sign-on">
          {session.sso.manageCredentials
            ? 'Your account was created by single sign-on: it has no password here. You can add your own second factor below.'
            : `This session came from ${session.currentOrganization?.name ?? 'your organization'}’s identity provider. To change your password or second factors, sign out and sign in with your password.`}
        </Callout>
      )}
      {(!session.sso || session.sso.manageCredentials) && (
        <div className="grid gap-6 xl:grid-cols-2">
          <TwoStepCard />
          {!session.sso && <PasswordCard />}
        </div>
      )}
      <SessionsCard />
      {can(PERMISSIONS.ORG_MANAGE) && session.currentOrganization && <OrganizationPolicyCard org={session.currentOrganization} />}
    </div>
  );
}

function TwoStepCard() {
  const { session, setSession } = useAuth();
  const toast = useToast();
  const mfa = session!.mfa;
  const [setup, setSetup] = useState<{ secret: string; otpauthUrl: string; qr: string } | null>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [manage, setManage] = useState<'disable' | 'regenerate' | null>(null);
  const start = useMutation(() => api.post<{ secret: string; otpauthUrl: string }>('/auth/mfa/totp/start'));
  const confirm = useMutation((c: string) => api.post<{ recoveryCodes: string[]; info: SessionInfo }>('/auth/mfa/totp/confirm', { code: c }));
  const removeApp = useMutation(() => api.post<SessionInfo>('/auth/mfa/totp/remove'));

  async function begin() {
    const r = await start.run();
    if (r) setSetup({ ...r, qr: await QRCode.toDataURL(r.otpauthUrl, { margin: 1, width: 192 }) });
  }

  return (
    <Card>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-brand-600" /> Two-step sign-in
          </span>
        }
        description="After your password: a passkey (your device's fingerprint, face or PIN, a security key, or a password manager), or a code from an authenticator app."
        actions={mfa?.enrolled ? <Badge tone="green" dot>On</Badge> : <Badge tone="gray" dot>Off</Badge>}
      />
      <CardBody className="space-y-5">
        <FormError error={start.error ?? confirm.error ?? removeApp.error} />
        <PasskeysSection
          key={`${mfa?.enrolled}-${mfa?.methods?.passkeys ?? 0}`}
          onAdded={(r) => {
            setSession(r.info);
            if (r.recoveryCodes.length) setCodes(r.recoveryCodes);
          }}
        />
        {!setup && (
          <div className="space-y-2 border-t border-slate-100 pt-4">
            <p className="text-sm font-medium text-slate-800">
              Authenticator app {mfa?.methods?.totp ? <Badge tone="green">Set up</Badge> : <Badge tone="gray">Not set up</Badge>}
            </p>
            <div className="flex flex-wrap gap-2">
              {mfa?.methods?.totp ? (
                <>
                  <Button variant="outline" onClick={() => void begin()} loading={start.pending}>
                    Move to another app
                  </Button>
                  {(mfa.methods.passkeys ?? 0) > 0 && (
                    <Button
                      variant="ghost"
                      loading={removeApp.pending}
                      onClick={async () => {
                        const r = await removeApp.run();
                        if (r) setSession(r);
                      }}
                    >
                      Remove app
                    </Button>
                  )}
                </>
              ) : (
                <Button variant={mfa?.enrolled ? 'outline' : 'primary'} onClick={() => void begin()} loading={start.pending}>
                  Set up an authenticator app
                </Button>
              )}
            </div>
          </div>
        )}
        {mfa?.enrolled && !setup && (
          <div className="space-y-2 border-t border-slate-100 pt-4">
            <p className="text-sm text-slate-600">
              Recovery codes left: <span className="font-medium">{mfa.recoveryCodesLeft}</span> of 10. Each works once if you lose your devices.
            </p>
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" onClick={() => setManage('regenerate')}>
                New recovery codes
              </Button>
              <Button variant="danger-outline" onClick={() => setManage('disable')}>
                Turn off
              </Button>
            </div>
          </div>
        )}
        {setup && (
          <div className="space-y-3">
            <p className="text-sm text-slate-700">1. Scan this code with your authenticator app, or enter the key by hand.</p>
            <div className="flex flex-wrap items-center gap-4">
              <img src={setup.qr} alt="QR code for your authenticator app" className="h-40 w-40 rounded border border-slate-200" />
              <div className="min-w-0 text-xs text-slate-500">
                Key
                <code data-testid="totp-key" className="mt-1 block break-all rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[12px] text-slate-700">
                  {setup.secret.match(/.{1,4}/g)!.join(' ')}
                </code>
              </div>
            </div>
            <Field label="2. Enter the 6-digit code the app shows" htmlFor="totp-confirm">
              <Input id="totp-confirm" autoComplete="one-time-code" className="font-mono tracking-widest sm:w-48" value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" />
            </Field>
            <div className="flex gap-2">
              <Button
                loading={confirm.pending}
                disabled={!/^\d{6}$/.test(code.trim())}
                onClick={async () => {
                  const r = await confirm.run(code.trim());
                  if (r) {
                    setSession(r.info);
                    if (r.recoveryCodes.length) setCodes(r.recoveryCodes);
                    setSetup(null);
                    setCode('');
                    toast.success('Two-step sign-in is on');
                  }
                }}
              >
                Turn on
              </Button>
              <Button variant="ghost" onClick={() => setSetup(null)}>
                Cancel
              </Button>
            </div>
          </div>
        )}
      </CardBody>
      {codes && <RecoveryCodesDialog codes={codes} onClose={() => setCodes(null)} />}
      {manage && (
        <ManageDialog
          kind={manage}
          onClose={() => setManage(null)}
          onDone={(result) => {
            setManage(null);
            if (result.codes) setCodes(result.codes);
            if (result.info) setSession(result.info);
          }}
        />
      )}
    </Card>
  );
}

function PasskeysSection({ onAdded }: { onAdded: (r: { recoveryCodes: string[]; info: SessionInfo }) => void }) {
  const toast = useToast();
  const { data, reload } = usePost<{ items: ConsolePasskey[] }>('/auth/mfa/passkeys');
  const [name, setName] = useState('');
  const [adding, setAdding] = useState(false);
  const add = useMutation((n: string) => registerPasskey(n));
  const remove = useMutation((id: string) => api.post<{ items: ConsolePasskey[] }>('/auth/mfa/passkey/remove', { id }));
  const rename = useMutation((b: { id: string; name: string }) => api.post<{ items: ConsolePasskey[] }>('/auth/mfa/passkey/rename', b));
  const supported = passkeysSupported();
  return (
    <div className="space-y-2">
      <p className="flex items-center gap-2 text-sm font-medium text-slate-800">
        <Fingerprint className="h-4 w-4 text-brand-600" /> Passkeys
      </p>
      <FormError error={add.error ?? remove.error ?? rename.error} />
      {(data?.items ?? []).length > 0 && (
        <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200" aria-label="Your passkeys">
          {data!.items.map((p) => (
            <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm">
              <span>
                <span className="font-medium text-slate-800">{p.name}</span>
                <span className="ml-2 text-xs text-slate-500">
                  {p.deviceType === 'multiDevice' ? 'Synced passkey' : 'Security key or single device'} · added {relativeTime(p.createdAt)}
                  {p.lastUsedAt ? ` · last used ${relativeTime(p.lastUsedAt)}` : ''}
                </span>
              </span>
              <span className="flex gap-1">
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={async () => {
                    const n = window.prompt('Name this passkey', p.name);
                    if (n && (await rename.run({ id: p.id, name: n }))) reload();
                  }}
                >
                  Rename
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`Remove ${p.name}`}
                  onClick={async () => {
                    if ((await remove.run(p.id)) !== undefined) {
                      toast.success('Passkey removed', p.name);
                      reload();
                    }
                  }}
                >
                  Remove
                </Button>
              </span>
            </li>
          ))}
        </ul>
      )}
      {!supported ? (
        <p className="text-xs text-slate-500">This browser does not support passkeys.</p>
      ) : adding ? (
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Name for this passkey" htmlFor="passkey-name">
            <Input id="passkey-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Work laptop" className="sm:w-56" />
          </Field>
          <Button
            loading={add.pending}
            onClick={async () => {
              const r = await add.run(name || 'Passkey');
              if (r) {
                toast.success('Passkey added', r.passkey.name);
                setAdding(false);
                setName('');
                reload();
                onAdded(r);
              }
            }}
          >
            Create passkey
          </Button>
          <Button variant="ghost" onClick={() => setAdding(false)}>
            Cancel
          </Button>
        </div>
      ) : (
        <Button variant="outline" onClick={() => setAdding(true)}>
          Add a passkey
        </Button>
      )}
    </div>
  );
}

function RecoveryCodesDialog({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  return (
    <Dialog
      open
      onClose={onClose}
      dismissible={false}
      title="Save your recovery codes"
      description="Each code signs you in once if you lose your authenticator app. They are shown only now: keep them somewhere safe, such as a password manager."
      footer={
        <>
          <Button variant="outline" onClick={() => void navigator.clipboard?.writeText(codes.join('\n'))}>
            Copy
          </Button>
          <Button onClick={onClose}>I saved them</Button>
        </>
      }
    >
      <ul className="grid grid-cols-2 gap-2 font-mono text-sm" aria-label="Recovery codes">
        {codes.map((c) => (
          <li key={c} className="rounded bg-slate-100 px-3 py-1.5 text-slate-800">
            {c}
          </li>
        ))}
      </ul>
    </Dialog>
  );
}

function ManageDialog({ kind, onClose, onDone }: { kind: 'disable' | 'regenerate'; onClose: () => void; onDone: (r: { codes?: string[]; info?: SessionInfo }) => void }) {
  const [code, setCode] = useState('');
  const act = useMutation((c: string): Promise<{ codes?: string[]; info?: SessionInfo }> => (kind === 'disable' ? api.post<SessionInfo>('/auth/mfa/disable', { code: c }).then((info) => ({ info })) : api.post<{ recoveryCodes: string[] }>('/auth/mfa/recoveryCodes', { code: c }).then((r) => ({ codes: r.recoveryCodes }))));
  return (
    <Dialog
      open
      onClose={onClose}
      title={kind === 'disable' ? 'Turn off two-step sign-in?' : 'Replace your recovery codes?'}
      description={kind === 'disable' ? 'Your passkeys, authenticator app and recovery codes are removed; your account will be protected by your password alone.' : 'The old codes stop working.'}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={kind === 'disable' ? 'danger' : 'primary'}
            loading={act.pending}
            disabled={!code.trim()}
            onClick={async () => {
              const r = await act.run(code.trim());
              if (r) onDone(r);
            }}
          >
            {kind === 'disable' ? 'Turn off' : 'Replace codes'}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <FormError error={act.error} />
        <Field label="Current code from your authenticator app" htmlFor="manage-code">
          <Input id="manage-code" autoFocus className="font-mono tracking-widest" value={code} onChange={(e) => setCode(e.target.value)} />
        </Field>
      </div>
    </Dialog>
  );
}

function PasswordCard() {
  const toast = useToast();
  const [f, setF] = useState({ currentPassword: '', newPassword: '', confirm: '' });
  const change = useMutation((body: { currentPassword: string; newPassword: string }) => api.post<{ otherSessionsEnded: number }>('/auth/changePassword', body));
  const fe = change.fieldErrors;
  const mismatch = f.confirm && f.confirm !== f.newPassword;
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-brand-600" /> Password
          </span>
        }
        description="At least 12 characters; not your email or a common word. Your other sessions end when it changes."
      />
      <CardBody className="space-y-3">
        <FormError error={change.error && !Object.keys(fe).length ? change.error : null} />
        <Field label="Current password" htmlFor="pw-current" error={fe.currentPassword}>
          <Input id="pw-current" type="password" autoComplete="current-password" value={f.currentPassword} onChange={(e) => setF({ ...f, currentPassword: e.target.value })} />
        </Field>
        <Field label="New password" htmlFor="pw-new" error={fe.newPassword}>
          <Input id="pw-new" type="password" autoComplete="new-password" value={f.newPassword} onChange={(e) => setF({ ...f, newPassword: e.target.value })} />
        </Field>
        <Field label="New password again" htmlFor="pw-confirm" error={mismatch ? 'The two passwords differ' : undefined}>
          <Input id="pw-confirm" type="password" autoComplete="new-password" value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} />
        </Field>
        <Button
          loading={change.pending}
          disabled={!f.currentPassword || !f.newPassword || !!mismatch}
          onClick={async () => {
            const r = await change.run({ currentPassword: f.currentPassword, newPassword: f.newPassword });
            if (r) {
              setF({ currentPassword: '', newPassword: '', confirm: '' });
              toast.success('Password changed', r.otherSessionsEnded ? `${r.otherSessionsEnded} other session(s) ended` : undefined);
            }
          }}
        >
          Change password
        </Button>
      </CardBody>
    </Card>
  );
}

function SessionsCard() {
  const toast = useToast();
  const { data, loading, reload } = usePost<{ items: ConsoleSession[] }>('/auth/sessions');
  const revoke = useMutation((id: string) => api.post('/auth/sessions/revoke', { id }));
  const others = useMutation(() => api.post<{ ended: number }>('/auth/sessions/revokeOthers'));
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            <MonitorSmartphone className="h-4 w-4 text-brand-600" /> Where you are signed in
          </span>
        }
        description="Sessions end after a period without activity, and at the latest 8 hours after sign-in."
        actions={
          <Button
            variant="outline"
            size="sm"
            loading={others.pending}
            disabled={(data?.items.length ?? 0) < 2}
            onClick={async () => {
              const r = await others.run();
              if (r) {
                toast.success('Signed out elsewhere', `${r.ended} session(s) ended`);
                reload();
              }
            }}
          >
            <LogOut className="h-4 w-4" /> Sign out everywhere else
          </Button>
        }
      />
      <DataTable
        rows={data?.items}
        loading={loading}
        rowKey={(s) => s.id}
        columns={[
          { key: 'device', header: 'Browser', cell: (s) => <span className="block max-w-md truncate text-sm text-slate-700" title={s.userAgent ?? ''}>{s.userAgent ?? 'Unknown'}</span> },
          { key: 'ip', header: 'Address', cell: (s) => <Mono>{s.sourceIp ?? '—'}</Mono>, hideBelow: 'md' },
          { key: 'seen', header: 'Last active', cell: (s) => <span className="text-slate-500">{relativeTime(s.lastSeenAt)}</span> },
          {
            key: 'actions',
            header: '',
            cell: (s) =>
              s.current ? (
                <Badge tone="green">This session</Badge>
              ) : (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={async () => {
                    if ((await revoke.run(s.id)) !== undefined) reload();
                  }}
                >
                  Sign out
                </Button>
              ),
          },
        ]}
      />
    </Card>
  );
}

const REQUIREMENTS: { value: MfaRequirement; label: string }[] = [
  { value: 'off', label: 'Not required' },
  { value: 'admins', label: 'Required for Owners, Vault Admins and Security Admins' },
  { value: 'all', label: 'Required for everyone' },
];

function OrganizationPolicyCard({ org }: { org: Organization }) {
  const toast = useToast();
  const { refresh } = useAuth();
  const init = () => ({ mfaRequirement: org.mfaRequirement ?? 'off', sessionIdleMinutes: String(org.sessionIdleMinutes ?? 30), developerSessionHours: String(org.developerSessionHours ?? 12), dualControl: [...(org.dualControl ?? [])] as DualControlKind[] });
  const [f, setF] = useState(init);
  useEffect(() => setF(init()), [org]);
  const save = useMutation((body: unknown) => api.post<Organization>('/organization/security', body));
  return (
    <Card>
      <CardHeader title={`Sign-in rules for ${org.name}`} description="Apply to every member of this organization." />
      <CardBody className="space-y-4">
        <FormError error={save.error} />
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Two-step sign-in" htmlFor="org-mfa" error={save.fieldErrors.mfaRequirement} hint="Members it applies to must set up an authenticator app before using the console.">
            <Select id="org-mfa" value={f.mfaRequirement} onChange={(e) => setF({ ...f, mfaRequirement: e.target.value as MfaRequirement })}>
              {REQUIREMENTS.map((r) => (
                <option key={r.value} value={r.value}>
                  {r.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Sign out after inactivity (minutes)" htmlFor="org-idle" error={save.fieldErrors.sessionIdleMinutes} hint="5 to 480">
            <Input id="org-idle" type="number" min={5} max={480} value={f.sessionIdleMinutes} onChange={(e) => setF({ ...f, sessionIdleMinutes: e.target.value })} />
          </Field>
          <Field label="Developer sessions last (hours)" htmlFor="org-dev-hours" error={save.fieldErrors.developerSessionHours} hint="1 to 168. How long a tool signed in with token-vault login works before its person signs in again.">
            <Input id="org-dev-hours" type="number" min={1} max={168} value={f.developerSessionHours} onChange={(e) => setF({ ...f, developerSessionHours: e.target.value })} />
          </Field>
        </div>
        <fieldset className="space-y-1.5">
          <legend className="text-sm font-medium text-slate-700">Dual control: a second person (Owner or Security Admin) approves</legend>
          {DUAL_CONTROL_KINDS.map((k) => (
            <Checkbox key={k.kind} checked={f.dualControl.includes(k.kind)} onChange={(v) => setF({ ...f, dualControl: v ? [...f.dualControl, k.kind] : f.dualControl.filter((x) => x !== k.kind) })} label={k.label} />
          ))}
          <p className="text-xs text-slate-500">Turning dual control off, or relaxing sign-in rules, needs a second person too when "Relaxing sign-in rules, single sign-on, alert rules or dual control itself, or adding a SIEM reader" is on.</p>
        </fieldset>
        <Button
          loading={save.pending}
          onClick={async () => {
            const r = await save.run({ mfaRequirement: f.mfaRequirement, sessionIdleMinutes: Number(f.sessionIdleMinutes), developerSessionHours: Number(f.developerSessionHours), dualControl: f.dualControl });
            if (r) {
              toast.success('Sign-in rules saved');
              await refresh();
            }
          }}
        >
          Save rules
        </Button>
      </CardBody>
    </Card>
  );
}
