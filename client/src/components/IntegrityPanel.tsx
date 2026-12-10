import { useState } from 'react';
import { Anchor, FlaskConical, ShieldCheck, ShieldX } from 'lucide-react';
import { PERMISSIONS, type AnchorSource, type ChainVerification, type IntegrityProblemKind, type IntegrityReport } from '@token-vault/shared';
import { useAuth } from '@/context/AuthContext';
import { api } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, CardBody, CardHeader } from '@/components/ui/card';
import { ConfirmDialog, Dialog } from '@/components/ui/dialog';
import { Field, RadioCard, Textarea } from '@/components/ui/form';
import { useToast } from '@/components/ui/toast';
import { cn, formatTime } from '@/lib/utils';

const TABLE_LABEL = { audit_events: 'Security events', access_requests: 'Access log' } as const;
const KIND_LABEL: Record<IntegrityProblemKind, string> = {
  hash_mismatch: 'Modified',
  mac_invalid: 'Forged / bad signature',
  broken_link: 'Broken link',
  sequence_gap: 'Missing records',
  truncated: 'Newest records deleted',
  anchor_mismatch: 'Replaced after anchoring',
  anchor_invalid: 'Forged anchor',
};
const SOURCE_LABEL: Record<AnchorSource, string> = { database: 'database', file: 'anchor file', s3: 'S3 (Object Lock)', provided: 'the anchor you pasted' };

type TamperMode = 'edit' | 'truncate';

/** One chain's verification: counts, head, the anchor it was checked against, problems. */
function ChainResult({ c }: { c: ChainVerification }) {
  return (
    <div className="rounded-lg border border-slate-200 p-3 text-sm" data-testid={`chain-${c.table}`}>
      <p className="flex items-center justify-between font-medium text-slate-800">
        {TABLE_LABEL[c.table]}
        <span className={c.ok ? 'text-emerald-700' : 'text-red-700'}>{c.ok ? 'OK' : `${c.problems.length} problem${c.problems.length > 1 ? 's' : ''}`}</span>
      </p>
      <p className="mt-1 text-xs text-slate-500">
        {c.chainedRecords} records verified{c.legacyRecords ? ` · ${c.legacyRecords} older records predate the chain` : ''}
      </p>
      {c.headSeq !== null && <p className="mt-1 font-mono text-[11px] text-slate-500">head #{c.headSeq} · {c.headHash?.slice(0, 16)}…</p>}
      <p className="mt-1 flex items-center gap-1 text-xs text-slate-500">
        <Anchor className="h-3 w-3" />
        {c.anchor ? `Anchored up to #${c.anchor.seq} on ${formatTime(c.anchor.at)} (${SOURCE_LABEL[c.anchor.source]}); ${c.anchor.checked} anchor${c.anchor.checked === 1 ? '' : 's'} checked` : 'Not anchored yet: the anchoring job signs the head when the chain grows.'}
      </p>
      {c.anchorSourcesUnavailable.length > 0 && <p className="mt-1 text-xs text-amber-700">Could not read the copies in {c.anchorSourcesUnavailable.map((s) => SOURCE_LABEL[s]).join(' and ')}; checked without them.</p>}
      {c.problems.length > 0 && (
        <ul className="mt-2 space-y-1">
          {c.problems.map((p) => (
            <li key={`${p.kind}-${p.id}`} className="rounded bg-red-50 px-2 py-1 text-xs text-red-800">
              <span className="font-semibold">{KIND_LABEL[p.kind]}</span> · {p.detail}
              <span className="block font-mono text-[10px] opacity-70">{p.id}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/**
 * Verifies the tamper-evident audit chains: every record is hash-linked to the previous one and
 * signed with a key held outside the database, and each chain is checked against its anchors (H4b).
 */
export function IntegrityPanel({ onChanged }: { onChanged?: () => void }) {
  const { can } = useAuth();
  const toast = useToast();
  const [report, setReport] = useState<IntegrityReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [tamperOpen, setTamperOpen] = useState(false);
  const [tamperMode, setTamperMode] = useState<TamperMode>('edit');
  const [anchorOpen, setAnchorOpen] = useState(false);
  const [anchorText, setAnchorText] = useState('');
  const [anchorResult, setAnchorResult] = useState<ChainVerification | null>(null);
  const [anchorError, setAnchorError] = useState('');

  async function verify() {
    setBusy(true);
    try {
      setReport(await api.post<IntegrityReport>('/auditEvent/verifyIntegrity'));
    } catch (e) {
      toast.error('Verification failed', (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function tamper() {
    setBusy(true);
    try {
      if (tamperMode === 'edit') {
        const r = await api.post<{ seq: number }>('/demo/tamperAudit', { mode: 'edit' });
        toast.info('Audit record edited directly in the database', `Record #${r.seq} was changed with the append-only trigger switched off. Verify to see it detected.`);
      } else {
        const r = await api.post<{ deletedSeqs: number[] }>('/demo/tamperAudit', { mode: 'truncate' });
        toast.info('Newest audit records deleted in the database', `Records #${r.deletedSeqs.join(', #')} were deleted after the head was anchored. Verify to see it detected.`);
      }
      setTamperOpen(false);
      setReport(null);
      onChanged?.();
    } catch (e) {
      toast.error('Could not simulate tampering', (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function checkAnchor() {
    setBusy(true);
    setAnchorError('');
    setAnchorResult(null);
    try {
      setAnchorResult(await api.post<ChainVerification>('/auditEvent/verifyAnchor', { anchor: anchorText.trim() }));
    } catch (e) {
      setAnchorError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const closeAnchor = () => {
    setAnchorOpen(false);
    setAnchorText('');
    setAnchorResult(null);
    setAnchorError('');
  };

  return (
    <Card>
      <CardHeader
        title="Audit integrity"
        description="Each record is hash-linked to the previous one and signed with a key held outside the database, and the head of each chain is anchored outside it. Editing, deleting or forging a record breaks verification."
        icon={<ShieldCheck className="h-4 w-4" />}
        actions={
          <>
            {can(PERMISSIONS.DEMO_RESET) && (
              <Button variant="ghost" size="sm" onClick={() => setTamperOpen(true)} title="Demo control">
                <FlaskConical className="h-3.5 w-3.5" /> Simulate tampering
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={() => setAnchorOpen(true)}>
              <Anchor className="h-3.5 w-3.5" /> Check an anchor
            </Button>
            <Button size="sm" loading={busy && !tamperOpen && !anchorOpen} onClick={verify}>
              Verify integrity
            </Button>
          </>
        }
      />
      {report && (
        <CardBody className="space-y-3">
          <div className={cn('flex items-center gap-2 rounded-lg border p-3 text-sm font-medium', report.ok ? 'border-emerald-200 bg-emerald-50 text-emerald-800' : 'border-red-200 bg-red-50 text-red-800')}>
            {report.ok ? <ShieldCheck className="h-5 w-5" /> : <ShieldX className="h-5 w-5" />}
            {report.ok ? 'Chain intact: no records were modified, removed or forged.' : 'Tampering detected: the audit history no longer matches what Token Vault wrote.'}
            <span className="ml-auto text-xs font-normal opacity-70">verified {formatTime(report.verifiedAt)}</span>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            {report.chains.map((c) => (
              <ChainResult key={c.table} c={c} />
            ))}
          </div>
          <p className="text-xs text-slate-500">
            Anchors: the head of each chain is signed and published outside the database (an append-only file, S3 with Object Lock, or a notification channel), so deleting the newest records shows. Records written after the latest anchor are covered once the next one is taken.
          </p>
        </CardBody>
      )}
      <ConfirmDialog
        open={tamperOpen}
        onClose={() => setTamperOpen(false)}
        title="Simulate database tampering?"
        description="Demo control: changes the security events directly in the database, switching off the append-only trigger the way someone with database access could. It cannot be undone except by resetting the demo data."
        confirmLabel={tamperMode === 'edit' ? 'Edit a record in the database' : 'Delete the newest records'}
        loading={busy}
        onConfirm={tamper}
      >
        <div className="space-y-2">
          <RadioCard checked={tamperMode === 'edit'} onChange={() => setTamperMode('edit')} title="Edit the newest record" description="The hash chain shows the change." />
          <RadioCard checked={tamperMode === 'truncate'} onChange={() => setTamperMode('truncate')} title="Delete the three newest records" description="What is left still links up; the anchor taken first shows the deletion." />
        </div>
      </ConfirmDialog>
      <Dialog
        open={anchorOpen}
        onClose={closeAnchor}
        size="lg"
        title="Check the chain against an anchor"
        description="Paste an anchor kept outside Token Vault: a line of the anchor file, an S3 object, or the anchor from an email, Slack or webhook notification. This matters most when the database's own anchors may have been removed too."
        footer={
          <>
            <Button variant="outline" onClick={closeAnchor} disabled={busy}>
              Close
            </Button>
            <Button onClick={checkAnchor} loading={busy} disabled={!anchorText.trim()}>
              Check
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field label="Anchor (JSON)" htmlFor="anchor-json" error={anchorError || undefined}>
            <Textarea id="anchor-json" rows={5} className="font-mono text-xs" value={anchorText} onChange={(e) => setAnchorText(e.target.value)} placeholder='{"v":1,"type":"token-vault.audit-anchor","org":"…","table":"audit_events","seq":42,…}' invalid={!!anchorError} data-testid="anchor-json" />
          </Field>
          {anchorResult && (
            <>
              <p className={cn('text-sm font-medium', anchorResult.ok ? 'text-emerald-700' : 'text-red-700')}>{anchorResult.ok ? 'The chain holds everything this anchor vouches for.' : 'The chain does not match: see the problems below.'}</p>
              <ChainResult c={anchorResult} />
            </>
          )}
        </div>
      </Dialog>
    </Card>
  );
}
