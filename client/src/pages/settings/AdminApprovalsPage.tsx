import { Users } from 'lucide-react';
import { DUAL_CONTROL_KINDS, type AdminApproval } from '@token-vault/shared';
import { useMutation, usePost } from '@/hooks/useApi';
import { useAuth } from '@/context/AuthContext';
import { api, runApproved } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Callout, EmptyState, ErrorState, FormError } from '@/components/ui/feedback';
import { DataTable } from '@/components/ui/table';
import { PageHeader } from '@/components/ui/navigation';
import { useToast } from '@/components/ui/toast';
import { relativeTime } from '@/lib/utils';

const KIND_LABEL = Object.fromEntries(DUAL_CONTROL_KINDS.map((k) => [k.kind, k.label])) as Record<string, string>;
const TONE: Record<string, 'amber' | 'green' | 'red' | 'gray'> = { PENDING: 'amber', APPROVED: 'green', USED: 'gray', REJECTED: 'red', CANCELLED: 'gray', EXPIRED: 'gray' };

/**
 * Settings → Admin approvals (hardening H3): sensitive admin actions held under dual control. Members
 * who can approve (Owner, Security Admin) approve or reject others' requests; requesters run their
 * approved requests (once, within an hour) or cancel them.
 */
export function AdminApprovalsPage() {
  const { session } = useAuth();
  const toast = useToast();
  const { data, error, loading, reload } = usePost<{ items: AdminApproval[]; canApprove: boolean }>('/adminApproval/getall');
  const decide = useMutation((b: { id: string; decision: 'approve' | 'reject' }) => api.post<AdminApproval>(`/adminApproval/${b.decision}`, { id: b.id }));
  const run = useMutation((a: AdminApproval) => runApproved(a.method, a.path, a.body, a.id));
  const cancel = useMutation((id: string) => api.post('/adminApproval/cancel', { id }));
  const me = session?.user.id;

  return (
    <div className="space-y-4">
      <PageHeader title="Admin approvals" description="Sensitive admin actions that wait for a second person (dual control)." breadcrumbs={[{ label: 'Settings' }, { label: 'Admin approvals' }]} />
      <Callout tone="info">
        Which actions need a second person is set under <strong>Settings → Security</strong>. The person who asked can't approve their own request. An approval lets the exact same request run once, within an hour.
      </Callout>
      <FormError error={decide.error ?? run.error ?? cancel.error} />
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <Card>
          <DataTable
            rows={data?.items}
            loading={loading}
            rowKey={(a) => a.id}
            empty={<EmptyState icon={<Users className="h-5 w-5" />} title="Nothing waiting" description="Requests held for a second person appear here." />}
            columns={[
              {
                key: 'what',
                header: 'Request',
                cell: (a) => (
                  <div className="max-w-xl">
                    <p className="font-medium text-slate-800">{a.summary}</p>
                    <p className="text-xs text-slate-500">{KIND_LABEL[a.kind] ?? a.kind}</p>
                  </div>
                ),
              },
              { key: 'by', header: 'Asked by', cell: (a) => <span className="text-sm">{a.requestedBy.id === me ? 'You' : a.requestedBy.name} <span className="text-xs text-slate-500">{relativeTime(a.requestedAt)}</span></span> },
              {
                key: 'status',
                header: 'Status',
                cell: (a) => (
                  <span>
                    <Badge tone={TONE[a.status] ?? 'gray'} dot>
                      {a.status.charAt(0) + a.status.slice(1).toLowerCase()}
                    </Badge>
                    {a.decidedBy && <span className="ml-2 text-xs text-slate-500">by {a.decidedBy.name}{a.note ? `: ${a.note}` : ''}</span>}
                  </span>
                ),
              },
              {
                key: 'actions',
                header: '',
                cell: (a) => (
                  <div className="flex justify-end gap-1">
                    {a.status === 'PENDING' && a.requestedBy.id !== me && data?.canApprove && (
                      <>
                        <Button
                          size="sm"
                          onClick={async () => {
                            if (await decide.run({ id: a.id, decision: 'approve' })) {
                              toast.success('Approved', a.summary);
                              reload();
                            }
                          }}
                        >
                          Approve
                        </Button>
                        <Button
                          size="sm"
                          variant="danger-outline"
                          onClick={async () => {
                            if (await decide.run({ id: a.id, decision: 'reject' })) reload();
                          }}
                        >
                          Reject
                        </Button>
                      </>
                    )}
                    {a.status === 'APPROVED' && a.requestedBy.id === me && (
                      <Button
                        size="sm"
                        onClick={async () => {
                          if ((await run.run(a)) !== undefined) {
                            toast.success('Done', a.summary);
                            reload();
                          }
                        }}
                      >
                        Run now
                      </Button>
                    )}
                    {(a.status === 'PENDING' || a.status === 'APPROVED') && a.requestedBy.id === me && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={async () => {
                          if ((await cancel.run(a.id)) !== undefined) reload();
                        }}
                      >
                        Cancel
                      </Button>
                    )}
                  </div>
                ),
              },
            ]}
          />
        </Card>
      )}
    </div>
  );
}
