export interface MockOidcUser {
  sub: string;
  email?: string;
  email_verified?: boolean | string;
  name?: string;
  groups?: string[];
  amr?: string[];
  [claim: string]: unknown;
}

export interface MockOidcProvider {
  issuer: string;
  clientId: string;
  clientSecret: string;
  state: { next: MockOidcUser | null; overrides: Record<string, unknown> | null; lastAuthorize: Record<string, string> | null };
  rotateKey(): void;
  idToken(claims: Record<string, unknown>): string;
  close(): Promise<void>;
}

export function startMockOidc(opts?: { port?: number; host?: string; clientId?: string; clientSecret?: string }): Promise<MockOidcProvider>;
