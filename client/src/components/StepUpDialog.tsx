import { useEffect, useRef, useState } from 'react';
import { Fingerprint, ShieldCheck } from 'lucide-react';
import { passkeyAssertion, passkeysSupported } from '@/lib/passkeys';
import { ssoStepUp } from '@/lib/sso';
import { useAuth } from '@/context/AuthContext';
import { ApiError, setStepUpHandler } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Field, Input } from '@/components/ui/form';
import { Callout } from '@/components/ui/feedback';
import { Dialog } from '@/components/ui/dialog';

/**
 * Step-up (hardening H1a): when a sensitive action needs a recent second factor, the API client asks
 * here; the user enters a code, and the action is retried. Cancelling leaves the action refused.
 */
export function StepUpDialog() {
  const { verifyMfa, session, refresh } = useAuth();
  // Hardening H1c: the identity provider's sign-in was the second factor; without one here, it is the only way.
  const viaIdp = !!session?.sso?.idpMfa;
  const local = !!session?.mfa?.enrolled;
  const [open, setOpen] = useState(false);
  const [message, setMessage] = useState('');
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const resolver = useRef<((ok: boolean) => void) | null>(null);

  useEffect(() => {
    setStepUpHandler(
      (msg) =>
        new Promise<boolean>((resolve) => {
          resolver.current = resolve;
          setMessage(msg);
          setCode('');
          setError(null);
          setOpen(true);
        }),
    );
    return () => setStepUpHandler(null);
  }, []);

  const finish = (ok: boolean) => {
    setOpen(false);
    resolver.current?.(ok);
    resolver.current = null;
  };

  return (
    <Dialog
      open={open}
      onClose={() => finish(false)}
      title={
        <span className="flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-brand-600" /> Confirm it is you
        </span>
      }
      description={message}
      footer={
        <>
          <Button variant="outline" onClick={() => finish(false)}>
            Cancel
          </Button>
          {(session?.mfa?.methods?.passkeys ?? 0) > 0 && passkeysSupported() && (
            <Button
              variant="outline"
              loading={busy}
              onClick={async () => {
                setBusy(true);
                setError(null);
                try {
                  await verifyMfa({ passkey: await passkeyAssertion() });
                  finish(true);
                } catch (e) {
                  setError(e instanceof ApiError ? e.message : 'The passkey did not work');
                } finally {
                  setBusy(false);
                }
              }}
            >
              <Fingerprint className="h-4 w-4" /> Use a passkey
            </Button>
          )}
          {viaIdp && (
            <Button
              variant={local ? 'outline' : undefined}
              loading={busy}
              data-testid="step-up-sso"
              onClick={async () => {
                setBusy(true);
                setError(null);
                try {
                  await ssoStepUp();
                  await refresh();
                  finish(true);
                } catch (e) {
                  setError(e instanceof Error ? e.message : 'The identity provider did not confirm');
                } finally {
                  setBusy(false);
                }
              }}
            >
              <ShieldCheck className="h-4 w-4" /> Confirm with your identity provider
            </Button>
          )}
          {local && <Button
            loading={busy}
            disabled={!code.trim()}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                await verifyMfa(code.trim());
                finish(true);
              } catch (e) {
                setError(e instanceof ApiError ? e.message : 'That code did not work');
                setCode('');
              } finally {
                setBusy(false);
              }
            }}
          >
            Confirm
          </Button>}
        </>
      }
    >
      <div className="space-y-3">
        {error && <Callout tone="danger">{error}</Callout>}
        {local && (
          <Field label="Code from your authenticator app (or a recovery code)" htmlFor="step-up-code">
            <Input id="step-up-code" autoFocus autoComplete="one-time-code" className="font-mono tracking-widest" value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" />
          </Field>
        )}
        <p className="text-xs text-slate-500">
          {local
            ? 'Sensitive actions (revealing or exporting values, granting secrets, changing roles or trusted identities) need a code entered within the last 5 minutes.'
            : 'Sensitive actions need a sign-in with your identity provider within the last 5 minutes. A window opens for it.'}
        </p>
      </div>
    </Dialog>
  );
}
