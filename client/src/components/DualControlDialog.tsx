import { useEffect, useRef, useState } from 'react';
import { Users } from 'lucide-react';
import type { AdminApproval } from '@token-vault/shared';
import { ApiError, api, setDualControlHandler, type HeldAction } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Callout } from '@/components/ui/feedback';
import { Dialog } from '@/components/ui/dialog';

/**
 * Dual control (hardening H3): when an action needs a second person, this dialog says so and waits.
 * Once another member approves under Settings → Admin approvals, the action runs by itself. Closing
 * the dialog leaves the request waiting; it can be run later from Admin approvals.
 */
export function DualControlDialog() {
  const [held, setHeld] = useState<HeldAction | null>(null);
  const [state, setState] = useState<'waiting' | 'running' | 'rejected'>('waiting');
  const [note, setNote] = useState('');
  const pending = useRef<{ run: () => Promise<unknown>; resolve: (v: unknown) => void; reject: (e: unknown) => void } | null>(null);

  useEffect(() => {
    setDualControlHandler(<T,>(h: HeldAction, run: () => Promise<T>) =>
      new Promise<T>((resolve, reject) => {
        pending.current = { run, resolve: resolve as (v: unknown) => void, reject };
        setHeld(h);
        setState('waiting');
        setNote('');
      }),
    );
    return () => setDualControlHandler(null);
  }, []);

  // Poll the approval until someone decides.
  useEffect(() => {
    if (!held || state !== 'waiting') return;
    const t = setInterval(async () => {
      try {
        const a = await api.get<AdminApproval>(`/adminApproval/getbyid/${held.approval_id}`);
        if (a.status === 'APPROVED') {
          setState('running');
          const p = pending.current!;
          try {
            p.resolve(await p.run());
          } catch (e) {
            p.reject(e);
          }
          pending.current = null;
          setHeld(null);
        } else if (a.status === 'REJECTED' || a.status === 'EXPIRED' || a.status === 'CANCELLED') {
          setState('rejected');
          setNote(a.status === 'REJECTED' ? `Rejected by ${a.decidedBy?.name ?? 'another member'}${a.note ? `: ${a.note}` : ''}` : `The request is ${a.status.toLowerCase()}`);
        }
      } catch {
        /* keep waiting */
      }
    }, 2500);
    return () => clearInterval(t);
  }, [held, state]);

  const close = () => {
    const p = pending.current;
    pending.current = null;
    setHeld(null);
    p?.reject(new ApiError(202, state === 'rejected' ? 'DUAL_CONTROL_REJECTED' : 'DUAL_CONTROL_PENDING', state === 'rejected' ? note : 'Sent for approval. Once another member approves it, run it from Settings → Admin approvals.'));
  };

  return (
    <Dialog
      open={!!held}
      onClose={close}
      title={
        <span className="flex items-center gap-2">
          <Users className="h-5 w-5 text-brand-600" /> A second person must approve this
        </span>
      }
      description={held?.summary}
      footer={
        <Button variant="outline" onClick={close}>
          {state === 'rejected' ? 'Close' : 'Close and wait'}
        </Button>
      }
    >
      {state === 'rejected' ? (
        <Callout tone="danger">{note}</Callout>
      ) : (
        <div className="space-y-2 text-sm text-slate-600">
          <p>{held?.reason}</p>
          <p className="font-medium text-slate-800">{state === 'running' ? 'Approved. Running it now…' : 'Waiting for approval… This continues by itself once approved.'}</p>
        </div>
      )}
    </Dialog>
  );
}
