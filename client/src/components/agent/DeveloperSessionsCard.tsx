import { useState } from 'react';
import { Laptop } from 'lucide-react';
import type { DeveloperSession } from '@token-vault/shared';
import { usePost, useMutation } from '@/hooks/useApi';
import { api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, CardHeader } from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/dialog';
import { EmptyState, ErrorState } from '@/components/ui/feedback';
import { DataTable } from '@/components/ui/table';
import { useToast } from '@/components/ui/toast';
import { formatDateTime, relativeTime } from '@/lib/utils';

/**
 * Hardening H6b: people signed in as this agent from their own tools (token-vault login, an editor's
 * MCP server). Each session acts for its person; ending it stops the tool at its next request.
 */
export function DeveloperSessionsCard({ agentId, enabled }: { agentId: string; enabled: boolean }) {
  const toast = useToast();
  const { data, error, loading, reload } = usePost<{ items: DeveloperSession[] }>('/developerSession/getall', { agentId });
  const [ending, setEnding] = useState<DeveloperSession | null>(null);
  const revoke = useMutation((id: string) => api.post<{ revoked: boolean }>('/developerSession/revoke', { id }));

  return (
    <Card className="xl:col-span-3" data-testid="developer-sessions">
      <CardHeader
        title="Developer sessions"
        icon={<Laptop className="h-4 w-4" />}
        description={enabled ? 'People signed in as this agent from their own tools. Their requests use this agent’s grants and are recorded as made for them.' : 'Developer sign-in is off for this agent (Edit → Allow developer sign-in).'}
      />
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <DataTable
          rows={data?.items}
          loading={loading}
          rowKey={(s) => s.id}
          empty={<EmptyState icon={<Laptop className="h-5 w-5" />} title="No developer sessions" description={enabled ? 'Run token-vault login and approve it in the console (/device).' : 'Turn on developer sign-in to let the agent’s owner use it from their own tools.'} />}
          columns={[
            { key: 'person', header: 'Person', cell: (s) => <span className="font-medium text-slate-800">{s.user.name}<span className="block text-xs font-normal text-slate-500">{s.user.email}</span></span> },
            { key: 'tool', header: 'Tool', cell: (s) => <span>{s.clientName}<span className="block font-mono text-xs text-slate-500">{s.createdIp}</span></span> },
            { key: 'used', header: 'Last used', cell: (s) => <span className="text-slate-500">{s.lastUsedAt ? `${relativeTime(s.lastUsedAt)}${s.lastUsedIp ? ` from ${s.lastUsedIp}` : ''}` : 'Not yet'}</span>, hideBelow: 'md' },
            { key: 'ends', header: 'Ends', cell: (s) => <span className="text-slate-500">{formatDateTime(s.expiresAt)}</span>, hideBelow: 'lg' },
            {
              key: 'end',
              header: '',
              cell: (s) => (
                <Button size="sm" variant="outline" onClick={() => setEnding(s)}>
                  End session
                </Button>
              ),
            },
          ]}
        />
      )}
      <ConfirmDialog
        open={!!ending}
        onClose={() => setEnding(null)}
        title="End this developer session?"
        description={ending ? `${ending.user.name}'s ${ending.clientName} stops working at its next request; they can sign in again.` : ''}
        confirmLabel="End session"
        tone="danger"
        loading={revoke.pending}
        onConfirm={async () => {
          if (!ending) return;
          const r = await revoke.run(ending.id);
          setEnding(null);
          if (r) toast.success('Session ended');
          else toast.error(revoke.error?.message ?? 'Could not end the session');
          reload();
        }}
      />
    </Card>
  );
}
