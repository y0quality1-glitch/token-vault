import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import type { Permission } from '@token-vault/shared';
import { useAuth } from '@/context/AuthContext';
import { PermissionDenied, Spinner } from '@/components/ui/feedback';

/**
 * Hardening H6b: a tool's sign-in link (/device?code=…) must survive signing in, single sign-on's
 * redirects and choosing an organization, which all land on "/". Only that page is remembered.
 */
const RETURN_KEY = 'tv.returnTo';
const remember = (path: string) => {
  if (path.startsWith('/device')) sessionStorage.setItem(RETURN_KEY, path);
};

export function RequireAuth({ children }: { children: ReactNode }) {
  const { session, loading } = useAuth();
  const location = useLocation();
  const here = location.pathname + location.search;
  if (loading) return <Spinner className="min-h-screen" label="Loading Token Vault…" />;
  if (!session) {
    remember(here);
    return <Navigate to="/login" replace state={{ from: here }} />;
  }
  // Password accepted, second factor still to enter.
  if (session.mfa?.pending) {
    remember(here);
    return <Navigate to="/login" replace state={{ from: here }} />;
  }
  if (!session.currentOrganization) {
    remember(here);
    return <Navigate to="/select-org" replace />;
  }
  // The organization requires a second factor for this role: set it up before anything else.
  if (session.mfa?.enrollmentRequired && location.pathname !== '/settings/security') return <Navigate to="/settings/security" replace />;
  // Cleared only once there, so a repeated render (StrictMode) still sends the visitor on.
  const back = sessionStorage.getItem(RETURN_KEY);
  if (back) {
    if (location.pathname === '/device') sessionStorage.removeItem(RETURN_KEY);
    else return <Navigate to={back} replace />;
  }
  return <>{children}</>;
}

/** Route-level permission gate that renders the permission-denied state. */
export function RequirePermission({ permission, children }: { permission: Permission; children: ReactNode }) {
  const { can, session } = useAuth();
  if (!can(permission)) {
    return <PermissionDenied required={permission} message={`Your role (${session?.role?.replace('_', ' ').toLowerCase()}) does not include access to this area.`} />;
  }
  return <>{children}</>;
}

/** Inline gate for actions: renders children only when permitted. */
export function Can({ permission, children, fallback = null }: { permission: Permission; children: ReactNode; fallback?: ReactNode }) {
  const { can } = useAuth();
  return <>{can(permission) ? children : fallback}</>;
}
