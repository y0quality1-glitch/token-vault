import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Laptop, ShieldCheck } from 'lucide-react';
import type { DeviceSignInView } from '@token-vault/shared';
import { ApiError, api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, CardBody, CardHeader, DetailList } from '@/components/ui/card';
import { Callout, FormError } from '@/components/ui/feedback';
import { Field, Input } from '@/components/ui/form';
import { PageHeader } from '@/components/ui/navigation';
import { formatDateTime, relativeTime } from '@/lib/utils';

/**
 * Hardening H6b: approve a tool's sign-in (token-vault login, the MCP server). The tool shows a code;
 * here the person checks it, sees the tool's name and address, picks the agent and approves (a fresh
 * second factor). Phishing guard: approve only a code you started yourself, just now.
 */
export function DevicePage() {
  const [params] = useSearchParams();
  const [code, setCode] = useState(params.get('code') ?? '');
  const [view, setView] = useState<DeviceSignInView | null>(null);
  const [agentId, setAgentId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [done, setDone] = useState<'approved' | 'denied' | null>(null);
  const [approvedAgent, setApprovedAgent] = useState('');

  async function lookup(c = code) {
    setBusy(true);
    setError(null);
    try {
      const v = await api.post<DeviceSignInView>('/deviceSignIn/lookup', { userCode: c });
      setView(v);
      setAgentId(v.agents.length === 1 ? v.agents[0]!.id : '');
    } catch (e) {
      setView(null);
      setError(e instanceof ApiError ? e : new ApiError(0, 'UNKNOWN', String(e)));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (params.get('code')) void lookup(params.get('code')!);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function decide(outcome: 'approve' | 'deny') {
    if (!view) return;
    setBusy(true);
    setError(null);
    try {
      if (outcome === 'approve') {
        const r = await api.post<{ agent: { name: string } }>('/deviceSignIn/approve', { userCode: view.userCode, agentId });
        setApprovedAgent(r.agent.name);
        setDone('approved');
      } else {
        await api.post('/deviceSignIn/deny', { userCode: view.userCode });
        setDone('denied');
      }
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, 'UNKNOWN', String(e)));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-2xl space-y-4">
      <PageHeader title="Sign in a tool" description="Approve a sign-in from the Token Vault CLI or an editor's MCP server, so it can act as an agent on your behalf." breadcrumbs={[{ label: 'Account' }, { label: 'Sign in a tool' }]} />
      {done === 'approved' && (
        <Callout tone="info" title="Signed in">
          The tool now acts as <strong>{approvedAgent}</strong> on your behalf. Return to your terminal or editor. You can end the session any time on the agent's page.
        </Callout>
      )}
      {done === 'denied' && <Callout tone="info" title="Denied">The tool was not signed in. If you did not start this sign-in, tell your security team.</Callout>}
      {!done && (
        <Card>
          <CardHeader title="Enter the code the tool shows" icon={<Laptop className="h-4 w-4" />} />
          <CardBody className="space-y-4">
            <FormError error={error} />
            <form
              className="flex items-end gap-3"
              onSubmit={(e) => {
                e.preventDefault();
                void lookup();
              }}
            >
              <Field label="Code" htmlFor="device-code" className="w-56">
                <Input id="device-code" value={code} onChange={(e) => setCode(e.target.value.toUpperCase())} placeholder="WDJB-MJHT" className="font-mono tracking-widest" autoComplete="off" data-testid="device-code" />
              </Field>
              <Button type="submit" variant="outline" loading={busy && !view}>
                Continue
              </Button>
            </form>
            {view && (
              <div className="space-y-4" data-testid="device-request">
                <Callout tone="security" title="Approve only a sign-in you started yourself, just now">
                  Someone who sends you a code is asking for access as you. Check that the code, the tool and the address below are yours.
                </Callout>
                <DetailList
                  columns={1}
                  items={[
                    { label: 'Code', value: <span className="font-mono tracking-widest">{view.userCode}</span> },
                    { label: 'Tool', value: view.clientName },
                    { label: 'From address', value: view.clientIp, mono: true },
                    { label: 'Started', value: `${formatDateTime(view.createdAt)} (${relativeTime(view.createdAt)})` },
                    { label: 'Code expires', value: formatDateTime(view.expiresAt) },
                  ]}
                />
                {view.agents.length ? (
                  <fieldset className="space-y-2">
                    <legend className="text-sm font-medium text-slate-800">Act as which agent?</legend>
                    {view.agents.map((a) => (
                      <label key={a.id} className="flex cursor-pointer items-center gap-3 rounded-lg border border-slate-200 p-3 text-sm hover:bg-slate-50">
                        <input type="radio" name="agent" value={a.id} checked={agentId === a.id} onChange={() => setAgentId(a.id)} />
                        <span className="font-medium text-slate-800">{a.name}</span>
                        <span className="text-xs text-slate-500">{a.environment}</span>
                      </label>
                    ))}
                    <p className="text-xs text-slate-500">Requests from the tool use this agent's grants and are recorded as made for you.</p>
                  </fieldset>
                ) : (
                  <Callout tone="info" title="No agent to pick">
                    You can sign in as agents you own, or any agent if your role manages every agent, and only when the agent allows developer sign-in (Agents → agent → Edit → Allow developer sign-in).
                  </Callout>
                )}
                <div className="flex gap-2">
                  <Button onClick={() => decide('approve')} disabled={!agentId} loading={busy}>
                    <ShieldCheck className="h-4 w-4" />
                    Approve sign-in
                  </Button>
                  <Button variant="outline" onClick={() => decide('deny')} disabled={busy}>
                    Deny
                  </Button>
                </div>
              </div>
            )}
          </CardBody>
        </Card>
      )}
    </div>
  );
}
