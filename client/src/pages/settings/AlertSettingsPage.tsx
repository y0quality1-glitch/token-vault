import { useEffect, useState } from 'react';
import { BellRing, Plug } from 'lucide-react';
import { ALERT_RULES, PERMISSIONS, isKeyHygieneRule, keyHygienePolicy, keyHygieneState, type AlertRule, type AlertSettings, type ApiClient, type SiemReader, type WorkingHours } from '@token-vault/shared';
import { useAuth } from '@/context/AuthContext';
import { usePost } from '@/hooks/useApi';
import { ApiError, api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, CardBody, CardHeader } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Checkbox, Field, Input, Switch } from '@/components/ui/form';
import { Callout, ErrorState, FormError, PageSkeleton } from '@/components/ui/feedback';
import { ConfirmDialog, Dialog } from '@/components/ui/dialog';
import { DataTable } from '@/components/ui/table';
import { PageHeader } from '@/components/ui/navigation';
import { Mono, SecretOnceDialog } from '@/components/ui/secret';
import { useToast } from '@/components/ui/toast';
import { formatDateTime, relativeTime } from '@/lib/utils';

const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const localZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
const DEFAULT_HOURS: WorkingHours = { days: [1, 2, 3, 4, 5], start: '08:00', end: '19:00', timeZone: localZone() };

/** Settings → Alerts & SIEM (hardening H4c): the alert rules, working hours, and SIEM readers. */
export function AlertSettingsPage() {
  const { can } = useAuth();
  const manage = can(PERMISSIONS.ALERT_MANAGE);
  const { data, error, loading, reload } = usePost<AlertSettings>('/alert/getSettings');
  const keys = usePost<{ items: ApiClient[] }>('/apiClient/getall');
  const [form, setForm] = useState<AlertSettings | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<ApiError | null>(null);
  const toast = useToast();

  useEffect(() => {
    if (data) setForm(structuredClone(data));
  }, [data]);

  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (loading || !form) return <PageSkeleton />;

  const setRule = (rule: AlertRule, patch: Partial<AlertSettings['rules'][AlertRule]>) => setForm((f) => (f ? { ...f, rules: { ...f.rules, [rule]: { ...f.rules[rule], ...patch } } } : f));
  const hours = form.workingHours;
  const setHours = (patch: Partial<WorkingHours>) => setForm((f) => (f && f.workingHours ? { ...f, workingHours: { ...f.workingHours, ...patch } } : f));
  const fieldError = (k: string) => saveError?.fieldErrors?.[k];
  // Hardening H6a: what the key rules as they stand in the form would do to the keys in use now.
  const policy = keyHygienePolicy(form);
  const activeKeys = (keys.data?.items ?? []).filter((k) => k.agentStatus === 'ACTIVE');
  const keyStates = activeKeys.map((k) => ({ k, s: keyHygieneState({ issuedAt: k.issuedAt, lastUsedAt: k.lastUsedAt }, policy) }));
  const flagged = (rule: AlertRule) => keyStates.filter(({ s }) => (rule === 'key_age' ? s.old : s.unused));

  async function save() {
    setSaving(true);
    setSaveError(null);
    try {
      const saved = await api.post<AlertSettings>('/alert/saveSettings', form);
      setForm(structuredClone(saved));
      toast.success('Alert rules saved');
    } catch (e) {
      setSaveError(e instanceof ApiError ? e : new ApiError(0, 'UNKNOWN', String(e)));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Alerts & SIEM" description="Rules the alert job applies to agent activity, and readers a SIEM pulls the audit stream with." breadcrumbs={[{ label: 'Settings' }, { label: 'Alerts & SIEM' }]} />
      {!manage && <Callout tone="info">You can see these settings; changing them needs the Owner or Security Administrator role.</Callout>}
      <Card>
        <CardHeader title="Alert rules" description="Alerts appear under Audit → Alerts, as security events, and on notification channels that chose “Alert”. Relaxing a rule needs a second person when dual control covers alert rules." icon={<BellRing className="h-4 w-4" />} />
        <CardBody className="space-y-3">
          <FormError error={saveError} />
          {ALERT_RULES.map((def) => {
            const r = form.rules[def.rule];
            return (
              <div key={def.rule} className="rounded-lg border border-slate-200 p-3" data-testid={`rule-${def.rule}`}>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <p className="text-sm font-medium text-slate-800">{def.label}</p>
                    <p className="text-xs text-slate-500">{def.description}</p>
                  </div>
                  <Switch checked={r.enabled} onChange={(v) => setRule(def.rule, { enabled: v })} disabled={!manage} label={`${def.label}: on`} />
                </div>
                {r.enabled && (
                  <div className="mt-3 flex flex-wrap items-end gap-4">
                    {def.threshold && (
                      <Field label={`At least (${def.threshold.unit})`} htmlFor={`${def.rule}-threshold`} error={fieldError(`rules.${def.rule}.threshold`)} className="w-40">
                        <Input id={`${def.rule}-threshold`} type="number" min={def.threshold.min} max={def.threshold.max} value={r.threshold ?? ''} disabled={!manage} onChange={(e) => setRule(def.rule, { threshold: Number(e.target.value) })} />
                      </Field>
                    )}
                    {def.window && (
                      <Field label={def.rule === 'new_source_address' ? 'Known for (days)' : 'Within (minutes)'} htmlFor={`${def.rule}-window`} error={fieldError(`rules.${def.rule}.windowMinutes`)} className="w-40">
                        {def.rule === 'new_source_address' ? (
                          <Input id={`${def.rule}-window`} type="number" min={1} max={90} value={Math.round((r.windowMinutes ?? 0) / 1440)} disabled={!manage} onChange={(e) => setRule(def.rule, { windowMinutes: Number(e.target.value) * 1440 })} />
                        ) : (
                          <Input id={`${def.rule}-window`} type="number" min={def.window.min} max={def.window.max} value={r.windowMinutes ?? ''} disabled={!manage} onChange={(e) => setRule(def.rule, { windowMinutes: Number(e.target.value) })} />
                        )}
                      </Field>
                    )}
                    {isKeyHygieneRule(def.rule) ? (
                      <Checkbox checked={!!r.enforce} onChange={(v) => setRule(def.rule, { enforce: v })} disabled={!manage} label="Refuse such keys" description="Requests with them fail until the agent owner rotates the key. Off: alerts only." testId={`${def.rule}-enforce`} />
                    ) : (
                      <Checkbox checked={r.pauseAgent} onChange={(v) => setRule(def.rule, { pauseAgent: v })} disabled={!manage} label="Pause the agent" description="Disable it when this rule fires; someone enables it again." testId={`${def.rule}-pause`} />
                    )}
                  </div>
                )}
                {isKeyHygieneRule(def.rule) && r.enabled && keys.data && (
                  <p className={`mt-2 text-xs ${flagged(def.rule).length && r.enforce ? 'text-red-700' : 'text-slate-500'}`} data-testid={`${def.rule}-preview`}>
                    {flagged(def.rule).length
                      ? `${flagged(def.rule).length} of ${activeKeys.length} active agents' keys fall under this rule now${r.enforce ? ' and would be refused' : ''}: ${flagged(def.rule).map(({ k }) => k.agentName).slice(0, 5).join(', ')}${flagged(def.rule).length > 5 ? ', …' : ''}.`
                      : `None of the ${activeKeys.length} active agents' keys fall under this rule now.`}
                  </p>
                )}
                {def.rule === 'off_hours' && r.enabled && !hours && <p className="mt-2 text-xs text-amber-700">Set working hours below to use this rule.</p>}
              </div>
            );
          })}
          <div className="rounded-lg border border-slate-200 p-3">
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-sm font-medium text-slate-800">Working hours</p>
                <p className="text-xs text-slate-500">For “Reads outside working hours”. Agents that run around the clock: leave this off.</p>
              </div>
              <Switch checked={!!hours} onChange={(v) => setForm((f) => (f ? { ...f, workingHours: v ? (data?.workingHours ?? DEFAULT_HOURS) : null } : f))} disabled={!manage} label="Use working hours" />
            </div>
            {hours && (
              <div className="mt-3 space-y-3">
                <div className="flex flex-wrap gap-3">
                  {DAYS.map((d, i) => (
                    <Checkbox key={d} checked={hours.days.includes(i + 1)} disabled={!manage} label={d} onChange={(v) => setHours({ days: v ? [...hours.days, i + 1].sort() : hours.days.filter((x) => x !== i + 1) })} />
                  ))}
                </div>
                {fieldError('workingHours.days') && <p className="text-xs text-red-600">{fieldError('workingHours.days')}</p>}
                <div className="flex flex-wrap gap-4">
                  <Field label="From" htmlFor="wh-start" error={fieldError('workingHours.start')} className="w-32">
                    <Input id="wh-start" type="time" value={hours.start} disabled={!manage} onChange={(e) => setHours({ start: e.target.value })} />
                  </Field>
                  <Field label="To" htmlFor="wh-end" error={fieldError('workingHours.end')} className="w-32">
                    <Input id="wh-end" type="time" value={hours.end} disabled={!manage} onChange={(e) => setHours({ end: e.target.value })} />
                  </Field>
                  <Field label="Time zone" htmlFor="wh-zone" error={fieldError('workingHours.timeZone')} className="w-64">
                    <Input id="wh-zone" value={hours.timeZone} disabled={!manage} onChange={(e) => setHours({ timeZone: e.target.value })} placeholder="Europe/Berlin" />
                  </Field>
                </div>
              </div>
            )}
          </div>
          {manage && (
            <div className="flex justify-end">
              <Button onClick={save} loading={saving}>
                Save alert rules
              </Button>
            </div>
          )}
        </CardBody>
      </Card>
      {manage && <SiemReaders />}
    </div>
  );
}

/** SIEM readers: credentials for GET /siem/v1/…, shown once. */
function SiemReaders() {
  const { data, error, loading, reload } = usePost<{ items: SiemReader[] }>('/alert/getReaders');
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [addError, setAddError] = useState<ApiError | null>(null);
  const [issued, setIssued] = useState<{ reader: SiemReader; key: string } | null>(null);
  const [revoking, setRevoking] = useState<SiemReader | null>(null);
  const toast = useToast();
  const origin = window.location.origin;

  async function add() {
    setBusy(true);
    setAddError(null);
    try {
      const r = await api.post<{ reader: SiemReader; key: string }>('/alert/createReader', { name: name.trim() });
      setAdding(false);
      setName('');
      setIssued(r);
      await reload();
    } catch (e) {
      setAddError(e instanceof ApiError ? e : new ApiError(0, 'UNKNOWN', String(e)));
    } finally {
      setBusy(false);
    }
  }

  async function revoke() {
    if (!revoking) return;
    setBusy(true);
    try {
      await api.post('/alert/revokeReader', { id: revoking.id });
      toast.success(`Reader "${revoking.name}" revoked`);
      setRevoking(null);
      await reload();
    } catch (e) {
      toast.error('Could not revoke the reader', (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader
        title="SIEM export"
        description="A SIEM (Splunk, Elastic, Sentinel, …) pulls the security events and the access log with a reader key, after a cursor, so nothing is missed or sent twice."
        icon={<Plug className="h-4 w-4" />}
        actions={
          <Button size="sm" onClick={() => setAdding(true)}>
            Add reader
          </Button>
        }
      />
      <CardBody className="space-y-3">
        {error ? (
          <ErrorState error={error} onRetry={reload} />
        ) : (
          <DataTable
            rows={data?.items}
            loading={loading}
            rowKey={(r) => r.id}
            empty={<p className="py-4 text-center text-sm text-slate-500">No readers yet.</p>}
            columns={[
              { key: 'name', header: 'Reader', cell: (r) => <span className="font-medium text-slate-800">{r.name}</span> },
              { key: 'key', header: 'Key', cell: (r) => <Mono>{r.maskedKey}</Mono>, hideBelow: 'md' },
              { key: 'created', header: 'Added', cell: (r) => <span className="text-slate-500">{formatDateTime(r.createdAt)} · {r.createdBy.name}</span>, hideBelow: 'lg' },
              { key: 'used', header: 'Last pull', cell: (r) => <span className="text-slate-500">{relativeTime(r.lastUsedAt)}</span> },
              { key: 'status', header: '', cell: (r) => (r.revokedAt ? <Badge tone="gray">revoked</Badge> : <Button variant="ghost" size="sm" onClick={() => setRevoking(r)}>Revoke</Button>) },
            ]}
          />
        )}
        <div className="rounded-lg bg-slate-50 p-3 text-xs text-slate-600">
          <p className="mb-1 font-medium text-slate-700">Pulling</p>
          <code className="block whitespace-pre-wrap break-all font-mono text-[11px]">{`curl -H "Authorization: Bearer $TV_SIEM_KEY" "${origin}/siem/v1/audit-events?after=0&limit=500"`}</code>
          <p className="mt-2">
            Also <code className="font-mono">/siem/v1/access-requests</code>. Pass the answer’s <code className="font-mono">next_cursor</code> as <code className="font-mono">after</code> next time; <code className="font-mono">Accept: application/x-ndjson</code> gives one record per line. Records keep their chain hashes. At most 120 pulls a minute per reader.
          </p>
        </div>
      </CardBody>
      <Dialog
        open={adding}
        onClose={() => setAdding(false)}
        title="Add a SIEM reader"
        description="The reader can read every security event and access record of this organization. Adding one needs a second person when dual control covers it."
        footer={
          <>
            <Button variant="outline" onClick={() => setAdding(false)} disabled={busy}>
              Cancel
            </Button>
            <Button onClick={add} loading={busy} disabled={!name.trim()}>
              Add reader
            </Button>
          </>
        }
      >
        <FormError error={addError} />
        <Field label="Name" htmlFor="siem-name" hint="Which system uses it, e.g. “Splunk production”.">
          <Input id="siem-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} />
        </Field>
      </Dialog>
      {issued && <SecretOnceDialog open title={`Reader key for ${issued.reader.name}`} description="Give it to the SIEM's HTTP input as a bearer token." secret={issued.key} secretLabel="SIEM reader key" storeIn="the SIEM's credential store" onDone={() => setIssued(null)} />}
      <ConfirmDialog open={!!revoking} onClose={() => setRevoking(null)} onConfirm={revoke} loading={busy} title={`Revoke "${revoking?.name ?? ''}"?`} description="The SIEM's next pull with this key is refused." confirmLabel="Revoke reader" />
    </Card>
  );
}
