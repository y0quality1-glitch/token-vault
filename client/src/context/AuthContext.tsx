import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import type { Permission, SessionInfo } from '@token-vault/shared';
import { ApiError, api } from '@/lib/api';

interface AuthValue {
  session: SessionInfo | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<SessionInfo>;
  /** Second factor: completes a sign-in, or refreshes the session before a sensitive action. */
  verifyMfa: (input: string | { passkey: unknown }) => Promise<SessionInfo>;
  setSession: (s: SessionInfo) => void;
  logout: () => Promise<void>;
  selectOrganization: (organizationId: string) => Promise<SessionInfo>;
  refresh: () => Promise<void>;
  can: (permission: Permission) => boolean;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      setSession(await api.get<SessionInfo>('/auth/me'));
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setSession(null);
      else throw e;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh().catch(() => setLoading(false));
    const onUnauthorized = () => setSession(null);
    // The organization requires a second factor: reload the session so the guards send the user to enrollment.
    const onEnrollment = () => void refresh().catch(() => undefined);
    window.addEventListener('tv:unauthorized', onUnauthorized);
    window.addEventListener('tv:mfa-enrollment', onEnrollment);
    return () => {
      window.removeEventListener('tv:unauthorized', onUnauthorized);
      window.removeEventListener('tv:mfa-enrollment', onEnrollment);
    };
  }, [refresh]);

  const value = useMemo<AuthValue>(
    () => ({
      session,
      loading,
      refresh,
      login: async (email, password) => {
        const s = await api.post<SessionInfo>('/auth/login', { email, password });
        setSession(s);
        return s;
      },
      verifyMfa: async (input) => {
        const s = await api.post<SessionInfo>('/auth/mfa/verify', typeof input === 'string' ? { code: input } : input);
        setSession(s);
        return s;
      },
      setSession,
      logout: async () => {
        await api.post('/auth/logout').catch(() => undefined);
        setSession(null);
      },
      selectOrganization: async (organizationId) => {
        const s = await api.post<SessionInfo>('/auth/selectOrganization', { organizationId });
        setSession(s);
        return s;
      },
      can: (permission) => !!session?.permissions.includes(permission),
    }),
    [session, loading, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
