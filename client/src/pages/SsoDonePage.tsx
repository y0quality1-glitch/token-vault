import { useEffect } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { SSO_ERRORS } from '@token-vault/shared';
import { SSO_STEP_UP_MESSAGE } from '@/lib/sso';
import { Callout } from '@/components/ui/feedback';

/** Hardening H1c: where the identity provider's step-up pop-up lands; it tells the console and closes. */
export function SsoDonePage() {
  const [params] = useSearchParams();
  const error = params.get('sso_error');
  useEffect(() => {
    if (window.opener) {
      (window.opener as Window).postMessage({ type: SSO_STEP_UP_MESSAGE, error }, window.location.origin);
      window.close();
    }
  }, [error]);
  return (
    <div className="mx-auto mt-24 max-w-md space-y-4 px-6">
      {error ? <Callout tone="danger" title="Not confirmed">{SSO_ERRORS[error] ?? 'The identity provider did not confirm.'}</Callout> : <Callout tone="info" title="Confirmed">You can close this window.</Callout>}
      <Link to="/" className="text-sm text-brand-700 hover:underline">
        Back to the console
      </Link>
    </div>
  );
}
