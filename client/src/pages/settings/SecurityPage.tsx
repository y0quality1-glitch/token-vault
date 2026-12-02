import { useEffect, useState } from 'react';
import { KeyRound, LogOut, MonitorSmartphone, ShieldCheck } from 'lucide-react';
import QRCode from 'qrcode';
import { PERMISSIONS, type ConsoleSession, type MfaRequirement, type Organization, type SessionInfo } from '@token-vault/shared';
import { useMutation, usePost } from '@/hooks/useApi';
import { useAuth } from '@/context/AuthContext';
import { api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, CardBody, CardHeader } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Field, Input, Select } from '@/components/ui/form';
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
      <div className="grid gap-6 xl:grid-cols-2">
        <TwoStepCard />
        <PasswordCard />
      </div>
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
        description="A code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password…) after your password."
        actions={mfa?.enrolled ? <Badge tone="green" dot>On</Badge> : <Badge tone="gray" dot>Off</Badge>}
      />
      <CardBody className="space-y-4">
        <FormError error={start.error ?? confirm.error} />
        {mfa?.enrolled && !setup && (
          <>
            <p className="text-sm text-slate-600">
              Recovery codes left: <span className="font-medium">{mfa.recoveryCodesLeft}</span> of 10. Each works once if you lose your phone.
            </p>
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" onClick={() => setManage('regenerate')}>
                New recovery codes
              </Button>
              <Button variant="outline" onClick={() => void begin()} loading={start.pending}>
                Move to another app
              </Button>
              <Button variant="danger-outline" onClick={() => setManage('disable')}>
                Turn off
              </Button>
            </div>
          </>
        )}
        {!mfa?.enrolled && !setup && (
          <Button onClick={() => void begin()} loading={start.pending}>
            Set up an authenticator app
          </Button>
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
                    setCodes(r.recoveryCodes);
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
      description={kind === 'disable' ? 'Your account will be protected by your password alone.' : 'The old codes stop working.'}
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
  const [f, setF] = useState({ mfaRequirement: org.mfaRequirement ?? 'off', sessionIdleMinutes: String(org.sessionIdleMinutes ?? 30) });
  useEffect(() => setF({ mfaRequirement: org.mfaRequirement ?? 'off', sessionIdleMinutes: String(org.sessionIdleMinutes ?? 30) }), [org]);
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
        </div>
        <Button
          loading={save.pending}
          onClick={async () => {
            const r = await save.run({ mfaRequirement: f.mfaRequirement, sessionIdleMinutes: Number(f.sessionIdleMinutes) });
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
