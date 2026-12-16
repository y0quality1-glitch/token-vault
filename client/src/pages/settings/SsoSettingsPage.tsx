import { useEffect, useState } from 'react';
import { Copy, KeyRound, Plus, Trash2, Users } from 'lucide-react';
import { PERMISSIONS, ROLE_LABELS, SSO_ROLE_ORDER, type Role, type SsoSettings, type SsoSettingsInput } from '@token-vault/shared';
import { useAuth } from '@/context/AuthContext';
import { usePost } from '@/hooks/useApi';
import { ApiError, api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, CardBody, CardHeader } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Checkbox, Field, Input, Select, Switch } from '@/components/ui/form';
import { Callout, ErrorState, FormError, PageSkeleton } from '@/components/ui/feedback';
import { ConfirmDialog } from '@/components/ui/dialog';
import { PageHeader } from '@/components/ui/navigation';
import { useToast } from '@/components/ui/toast';
import { formatDateTime } from '@/lib/utils';

type Form = SsoSettingsInput & { domainsText: string };

const toForm = (s: SsoSettings): Form => ({
  enabled: s.enabled,
  issuer: s.issuer,
  clientId: s.clientId,
  clientSecret: '',
  extraScopes: s.extraScopes,
  emailDomains: s.emailDomains,
  domainsText: s.emailDomains.join(', '),
  groupsClaim: s.groupsClaim,
  roleMappings: s.roleMappings.map((m) => ({ ...m })),
  defaultRole: s.defaultRole,
  jitProvisioning: s.jitProvisioning,
  ssoOnly: s.ssoOnly,
  trustIdpMfa: s.trustIdpMfa,
  requireVerifiedEmail: s.requireVerifiedEmail,
});

/** Settings → Single sign-on (hardening H1c): the organization's OpenID Connect provider. */
export function SsoSettingsPage() {
  const { can, session } = useAuth();
  const manage = can(PERMISSIONS.ORG_MANAGE);
  const { data, error, loading, reload } = usePost<SsoSettings>('/sso/getSettings');
  const [form, setForm] = useState<Form | null>(null);
  const [saving, setSaving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [saveError, setSaveError] = useState<ApiError | null>(null);
  const [removeOpen, setRemoveOpen] = useState(false);
  const toast = useToast();

  useEffect(() => {
    if (data) setForm(toForm(data));
  }, [data]);

  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (loading || !form || !data) return <PageSkeleton />;

  const set = (patch: Partial<Form>) => setForm((f) => (f ? { ...f, ...patch } : f));
  const fieldError = (k: string) => saveError?.fieldErrors?.[k];
  const isOwner = session?.role === 'OWNER';

  const body = (): SsoSettingsInput => {
    const { domainsText, clientSecret, ...rest } = form;
    return { ...rest, emailDomains: domainsText.split(/[\s,]+/).filter(Boolean), ...(clientSecret ? { clientSecret } : {}) };
  };

  async function save() {
    setSaving(true);
    setSaveError(null);
    try {
      const saved = await api.post<SsoSettings>('/sso/saveSettings', body());
      setForm(toForm(saved));
      reload();
      toast.success('Single sign-on saved');
    } catch (e) {
      setSaveError(e instanceof ApiError ? e : new ApiError(0, 'UNKNOWN', String(e)));
    } finally {
      setSaving(false);
    }
  }

  async function check() {
    setChecking(true);
    setSaveError(null);
    try {
      const r = await api.post<{ issuer: string; authorizationEndpoint: string }>('/sso/checkIssuer', { issuer: form!.issuer });
      toast.success('The provider answered', r.authorizationEndpoint);
    } catch (e) {
      setSaveError(e instanceof ApiError ? e : new ApiError(0, 'UNKNOWN', String(e)));
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Single sign-on"
        description="Members sign in to the console with your identity provider (OpenID Connect: Okta, Microsoft Entra ID, Google Workspace and others)."
        breadcrumbs={[{ label: 'Settings' }, { label: 'Single sign-on' }]}
        actions={data.enabled ? <Badge tone="green" dot>On</Badge> : <Badge tone="gray">Off</Badge>}
      />
      {!manage && <Callout tone="info">You can see these settings; changing them needs the Owner role.</Callout>}

      <Card>
        <CardHeader title="Identity provider" description="Register Token Vault with your provider as a web application (authorization code flow), then enter what it gives you." icon={<KeyRound className="h-4 w-4" />} />
        <CardBody className="space-y-4">
          <FormError error={saveError} />
          <Field label="Redirect URI" hint="Register this exact address with the provider.">
            <div className="flex gap-2">
              <Input readOnly value={data.redirectUri} className="font-mono text-xs" data-testid="sso-redirect-uri" />
              <Button variant="outline" onClick={() => void navigator.clipboard?.writeText(data.redirectUri)} aria-label="Copy the redirect URI">
                <Copy className="h-4 w-4" />
              </Button>
            </div>
          </Field>
          <div className="flex items-center justify-between rounded-lg border border-slate-200 p-3">
            <div>
              <p className="text-sm font-medium text-slate-800">Single sign-on</p>
              <p className="text-xs text-slate-500">Turning it off ends the sessions that came from it.</p>
            </div>
            <Switch checked={form.enabled} onChange={(v) => set({ enabled: v, ...(v ? {} : { ssoOnly: false }) })} disabled={!manage} label="Single sign-on: on" />
          </div>
          <Field label="Issuer" htmlFor="sso-issuer" error={fieldError('issuer')} hint="Okta: https://<you>.okta.com (or …/oauth2/default) · Entra ID: https://login.microsoftonline.com/<tenant id>/v2.0 · Google: https://accounts.google.com">
            <div className="flex gap-2">
              <Input id="sso-issuer" value={form.issuer} onChange={(e) => set({ issuer: e.target.value })} disabled={!manage} invalid={!!fieldError('issuer')} placeholder="https://example.okta.com" />
              <Button variant="outline" onClick={check} loading={checking} disabled={!manage || !form.issuer.trim()}>
                Check
              </Button>
            </div>
          </Field>
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Client ID" htmlFor="sso-client-id" error={fieldError('clientId')}>
              <Input id="sso-client-id" value={form.clientId} onChange={(e) => set({ clientId: e.target.value })} disabled={!manage} invalid={!!fieldError('clientId')} />
            </Field>
            <Field label="Client secret" htmlFor="sso-client-secret" error={fieldError('clientSecret')} hint={data.clientSecretSet ? 'Stored (encrypted). Leave empty to keep it.' : 'Stored encrypted; never shown again.'}>
              <Input id="sso-client-secret" type="password" autoComplete="new-password" value={form.clientSecret ?? ''} onChange={(e) => set({ clientSecret: e.target.value })} disabled={!manage} invalid={!!fieldError('clientSecret')} placeholder={data.clientSecretSet ? '••••••••' : ''} />
            </Field>
          </div>
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Email domains" htmlFor="sso-domains" error={fieldError('emailDomains')} hint="People with these addresses sign in here. Comma separated.">
              <Input id="sso-domains" value={form.domainsText} onChange={(e) => set({ domainsText: e.target.value })} disabled={!manage} invalid={!!fieldError('emailDomains')} placeholder="example.com" />
            </Field>
            <Field label="Extra scopes" htmlFor="sso-scopes" error={fieldError('extraScopes')} hint='Besides "openid email profile". Okta usually needs "groups".'>
              <Input id="sso-scopes" value={form.extraScopes} onChange={(e) => set({ extraScopes: e.target.value })} disabled={!manage} />
            </Field>
          </div>
          <Checkbox checked={form.requireVerifiedEmail} onChange={(v) => set({ requireVerifiedEmail: v })} disabled={!manage} testId="sso-verified-email" label="Require a verified email address (email_verified)" description="Microsoft Entra ID does not send email_verified: turn this off for Entra, which then also accepts preferred_username." />
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Members and roles" description="Groups in the ID token decide the role at every sign-in. An organization always keeps its last Owner." icon={<Users className="h-4 w-4" />} />
        <CardBody className="space-y-4">
          <Field label="Groups claim" htmlFor="sso-groups-claim" error={fieldError('groupsClaim')} hint="Entra ID sends group object IDs; Google sends no groups (use a default role).">
            <Input id="sso-groups-claim" value={form.groupsClaim} onChange={(e) => set({ groupsClaim: e.target.value })} disabled={!manage} className="max-w-xs" />
          </Field>
          <div className="space-y-2">
            <p className="text-sm font-medium text-slate-700">Group → role</p>
            {form.roleMappings.map((m, i) => (
              <div key={i} className="flex items-start gap-2" data-testid={`sso-mapping-${i}`}>
                <Input aria-label="Group" value={m.group} onChange={(e) => set({ roleMappings: form.roleMappings.map((x, j) => (j === i ? { ...x, group: e.target.value } : x)) })} disabled={!manage} invalid={!!fieldError(`roleMappings.${i}.group`)} placeholder="tv-admins" />
                <Select aria-label="Role" value={m.role} onChange={(e) => set({ roleMappings: form.roleMappings.map((x, j) => (j === i ? { ...x, role: e.target.value as Role } : x)) })} disabled={!manage}>
                  {SSO_ROLE_ORDER.map((r) => (
                    <option key={r} value={r}>
                      {ROLE_LABELS[r]}
                    </option>
                  ))}
                </Select>
                <Button variant="ghost" aria-label="Remove mapping" onClick={() => set({ roleMappings: form.roleMappings.filter((_, j) => j !== i) })} disabled={!manage}>
                  <Trash2 className="h-4 w-4" />
                </Button>
              </div>
            ))}
            <Button variant="outline" size="sm" onClick={() => set({ roleMappings: [...form.roleMappings, { group: '', role: 'DEVELOPER' }] })} disabled={!manage}>
              <Plus className="h-4 w-4" /> Map a group
            </Button>
          </div>
          <Field label="Everyone else" htmlFor="sso-default-role" error={fieldError('defaultRole')} hint="The role for someone in no mapped group.">
            <Select id="sso-default-role" value={form.defaultRole ?? ''} onChange={(e) => set({ defaultRole: (e.target.value || null) as Role | null })} disabled={!manage} className="max-w-xs">
              <option value="">No access</option>
              {SSO_ROLE_ORDER.filter((r) => r !== 'OWNER').map((r) => (
                <option key={r} value={r}>
                  {ROLE_LABELS[r]}
                </option>
              ))}
            </Select>
          </Field>
          <Checkbox checked={form.jitProvisioning} onChange={(v) => set({ jitProvisioning: v })} disabled={!manage} testId="sso-jit" label="Add members on their first sign-in" description="Otherwise only existing members can sign in. Without a mapping or default role, nobody can be added." />
          {fieldError('jitProvisioning') && <p className="text-xs text-red-600">{fieldError('jitProvisioning')}</p>}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Sign-in rules" />
        <CardBody className="space-y-4">
          <Checkbox checked={form.trustIdpMfa} onChange={(v) => set({ trustIdpMfa: v })} disabled={!manage} testId="sso-trust-mfa" label="Trust the provider’s multi-factor sign-in" description='When the ID token shows a multi-factor sign-in (amr "mfa", "otp", "hwk"…), it counts as the second factor, and sensitive actions confirm by signing in there again. Otherwise members enter their own Token Vault second factor.' />
          <Checkbox
            checked={form.ssoOnly}
            onChange={(v) => set({ ssoOnly: v })}
            disabled={!manage || !form.enabled || (!isOwner && !data.ssoOnly)}
            testId="sso-only"
            label="Require single sign-on"
            description="Passwords stop working for this organization. Owners keep their password (with their second factor) as a way back in if the provider fails; each such sign-in is flagged in the audit log."
          />
          {fieldError('ssoOnly') && <p className="text-xs text-red-600">{fieldError('ssoOnly')}</p>}
          <Callout tone="info">
            A session from single sign-on stays in this organization, and can't change the account’s password or second factors (unless single sign-on created the account). Opening single sign-on up needs a second person when dual control covers sign-in rules.
          </Callout>
          {data.updatedAt && (
            <p className="text-xs text-slate-500">
              Last changed {formatDateTime(data.updatedAt)} by {data.updatedBy?.name}
              {data.lastSignInAt && <> · last sign-in {formatDateTime(data.lastSignInAt)}</>}
            </p>
          )}
          {manage && (
            <div className="flex justify-between">
              <Button variant="outline" onClick={() => setRemoveOpen(true)} disabled={!data.issuer}>
                Remove
              </Button>
              <Button onClick={save} loading={saving} data-testid="sso-save">
                Save
              </Button>
            </div>
          )}
        </CardBody>
      </Card>

      <ConfirmDialog
        open={removeOpen}
        onClose={() => setRemoveOpen(false)}
        title="Remove single sign-on?"
        description="Sessions from it end, links to provider accounts are forgotten, and members sign in with passwords again."
        confirmLabel="Remove"
        onConfirm={async () => {
          try {
            await api.post('/sso/remove');
            setRemoveOpen(false);
            reload();
            toast.success('Single sign-on removed');
          } catch (e) {
            setRemoveOpen(false);
            setSaveError(e instanceof ApiError ? e : new ApiError(0, 'UNKNOWN', String(e)));
          }
        }}
      />
    </div>
  );
}
