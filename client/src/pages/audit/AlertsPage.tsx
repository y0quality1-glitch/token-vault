import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { BellRing, RefreshCw } from 'lucide-react';
import { ALERT_RULES, ALERT_RULE_LABELS, PERMISSIONS, type Alert, type AlertStatus } from '@token-vault/shared';
import { useAuth } from '@/context/AuthContext';
import { usePost } from '@/hooks/useApi';
import { api, compact } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, DetailList } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Field, Select, Textarea } from '@/components/ui/form';
import { Callout, EmptyState, ErrorState } from '@/components/ui/feedback';
import { Drawer } from '@/components/ui/dialog';
import { DataTable } from '@/components/ui/table';
import { PageHeader } from '@/components/ui/navigation';
import { JsonView, Mono } from '@/components/ui/secret';
import { useToast } from '@/components/ui/toast';
import { formatDateTime } from '@/lib/utils';

const STATUS_TONE: Record<AlertStatus, 'red' | 'amber' | 'green'> = { OPEN: 'red', ACKNOWLEDGED: 'amber', RESOLVED: 'green' };
const STATUS_LABEL: Record<AlertStatus, string> = { OPEN: 'Open', ACKNOWLEDGED: 'Acknowledged', RESOLVED: 'Resolved' };

/** Alerts on unusual agent activity (hardening H4c): the job raises them; people acknowledge and resolve them. */
export function AlertsPage() {
  const { can } = useAuth();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const [f, setF] = useState({ status: 'OPEN', rule: '' });
  const { data, error, loading, reload } = usePost<{ items: Alert[]; open: number; acknowledged: number }>('/alert/getall', compact(f));
  const [selected, setSelected] = useState<Alert | null>(null);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const manage = can(PERMISSIONS.ALERT_MANAGE);

  // A link from a notification: /audit/alerts?alert=<id>
  const linked = params.get('alert');
  useEffect(() => {
    if (!linked) return;
    api
      .get<Alert>(`/alert/getbyid/${encodeURIComponent(linked)}`)
      .then(setSelected)
      .catch((e: Error) => toast.error('Alert not found', e.message));
  }, [linked, toast]);

  const close = () => {
    setSelected(null);
    setNote('');
    if (linked) setParams({}, { replace: true });
  };

  async function setStatus(action: 'acknowledge' | 'resolve') {
    if (!selected) return;
    setBusy(true);
    try {
      const a = await api.post<Alert>(`/alert/${action}`, { id: selected.id, note: note.trim() || undefined });
      toast.success(action === 'acknowledge' ? 'Alert acknowledged' : 'Alert resolved');
      setSelected(a);
      setNote('');
      await reload();
    } catch (e) {
      toast.error('Could not update the alert', (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function checkNow() {
    setBusy(true);
    try {
      const r = await api.post<{ raised: Alert[] }>('/alert/checkNow');
      if (r.raised.length) toast.info(`${r.raised.length} new alert${r.raised.length === 1 ? '' : 's'}`);
      else toast.success('Checked: no new alerts');
      await reload();
    } catch (e) {
      toast.error('Could not check now', (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Alerts"
        description="Unusual agent activity found in the audit stream: many secrets read at once, a new source address, activity outside working hours, repeated refusals. Rules are under Settings → Alerts & SIEM."
        breadcrumbs={[{ label: 'Audit & Activity' }, { label: 'Alerts' }]}
        actions={
          manage && (
            <Button variant="outline" size="sm" onClick={checkNow} loading={busy && !selected}>
              <RefreshCw className="h-3.5 w-3.5" /> Check now
            </Button>
          )
        }
      />
      <Card className="p-4">
        <div className="flex flex-wrap items-center gap-3">
          <Select value={f.status} onChange={(e) => setF((x) => ({ ...x, status: e.target.value }))} aria-label="Status" className="w-48">
            <option value="OPEN">Open{data ? ` (${data.open})` : ''}</option>
            <option value="ACKNOWLEDGED">Acknowledged{data ? ` (${data.acknowledged})` : ''}</option>
            <option value="RESOLVED">Resolved</option>
            <option value="">All</option>
          </Select>
          <Select value={f.rule} onChange={(e) => setF((x) => ({ ...x, rule: e.target.value }))} aria-label="Rule" className="w-72">
            <option value="">All rules</option>
            {ALERT_RULES.map((r) => (
              <option key={r.rule} value={r.rule}>
                {r.label}
              </option>
            ))}
          </Select>
        </div>
      </Card>
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <Card>
          <DataTable
            rows={data?.items}
            loading={loading}
            rowKey={(a) => a.id}
            onRowClick={setSelected}
            empty={<EmptyState icon={<BellRing className="h-5 w-5" />} title={f.status === 'OPEN' ? 'No open alerts' : 'No alerts match these filters'} description="The alert job reads the audit stream every minute." />}
            columns={[
              { key: 't', header: 'Raised', cell: (a) => <span className="whitespace-nowrap text-slate-500">{formatDateTime(a.createdAt)}</span> },
              { key: 'sev', header: 'Severity', cell: (a) => <Badge tone={a.severity === 'critical' ? 'red' : 'amber'}>{a.severity}</Badge>, hideBelow: 'md' },
              { key: 'title', header: 'Alert', cell: (a) => <span className="font-medium text-slate-800">{a.title}<span className="block text-xs font-normal text-slate-400">{ALERT_RULE_LABELS[a.rule]}</span></span> },
              { key: 'agent', header: 'Agent', cell: (a) => <span>{a.subject.name}{a.agentPaused && <span className="block text-xs text-red-600">paused</span>}</span>, hideBelow: 'lg' },
              { key: 'status', header: 'Status', cell: (a) => <Badge tone={STATUS_TONE[a.status]}>{STATUS_LABEL[a.status]}</Badge> },
            ]}
          />
        </Card>
      )}
      <Drawer open={!!selected} onClose={close} title={selected?.title ?? ''} subtitle={selected ? ALERT_RULE_LABELS[selected.rule] : undefined}>
        {selected && (
          <div className="space-y-5" data-testid="alert-detail">
            <p className="text-sm text-slate-700">{selected.detail}</p>
            {selected.agentPaused && (
              <Callout tone="danger" title="The agent was paused">
                This rule pauses the agent: it is disabled until someone enables it again on its page.
              </Callout>
            )}
            {selected.rule === 'emergency_stop_candidate' && selected.status !== 'RESOLVED' && (
              <Callout tone="danger" title="Consider stopping the agent">
                Disable <Link className="font-medium underline" to={`/agents/${selected.subject.id}`}>{selected.subject.name}</Link>, or use the emergency stop (Settings → Organization) if more than one agent is affected.
              </Callout>
            )}
            <DetailList
              items={[
                { label: 'Status', value: <Badge tone={STATUS_TONE[selected.status]}>{STATUS_LABEL[selected.status]}</Badge> },
                { label: 'Severity', value: selected.severity },
                selected.subject.type === 'management_key'
                  ? { label: 'Management key', value: <Link className="text-brand-700 hover:underline" to="/settings/management-keys">{selected.subject.name}</Link> }
                  : { label: 'Agent', value: <Link className="text-brand-700 hover:underline" to={`/agents/${selected.subject.id}`}>{selected.subject.name}</Link> },
                { label: 'Raised', value: formatDateTime(selected.createdAt) },
                { label: 'Activity from', value: formatDateTime(selected.windowStart) },
                { label: 'Activity to', value: formatDateTime(selected.windowEnd) },
                { label: 'Acknowledged', value: selected.acknowledgedBy ? `${selected.acknowledgedBy.name}, ${formatDateTime(selected.acknowledgedAt!)}` : '—' },
                { label: 'Resolved', value: selected.resolvedBy ? `${selected.resolvedBy.name}, ${formatDateTime(selected.resolvedAt!)}` : '—' },
                { label: 'Alert ID', value: <Mono>{selected.id}</Mono> },
              ]}
            />
            {selected.note && (
              <div>
                <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">Note</p>
                <p className="whitespace-pre-wrap text-sm text-slate-700">{selected.note}</p>
              </div>
            )}
            <div>
              <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Evidence</p>
              <JsonView value={selected.evidence} />
            </div>
            {manage && selected.status !== 'RESOLVED' && (
              <div className="space-y-3 border-t border-slate-200 pt-4">
                <Field label="Note (optional)" htmlFor="alert-note" hint="What you found, or what you did. Kept with the alert and in the audit log.">
                  <Textarea id="alert-note" rows={3} value={note} onChange={(e) => setNote(e.target.value)} />
                </Field>
                <div className="flex gap-2">
                  {selected.status === 'OPEN' && (
                    <Button variant="outline" onClick={() => setStatus('acknowledge')} loading={busy}>
                      Acknowledge
                    </Button>
                  )}
                  <Button onClick={() => setStatus('resolve')} loading={busy}>
                    Resolve
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}

