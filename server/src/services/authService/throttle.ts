import { db } from '../../databases/client';

/**
 * Console sign-in throttling (hardening H1a), stored in the database so every control-plane instance
 * shares it and a restart does not reset it.
 *  - per email: after 5 failures, locked for 1 minute; each further 5 failures double it, up to 15 minutes;
 *  - per source address: after 30 failures, locked for 10 minutes (password spraying across accounts).
 * Second-factor failures count the same way. A successful sign-in clears the email's counter.
 */
const EMAIL_THRESHOLD = 5;
const EMAIL_BASE_MS = 60_000;
const EMAIL_MAX_MS = 15 * 60_000;
const IP_THRESHOLD = 30;
const IP_LOCK_MS = 10 * 60_000;

export class ThrottledError extends Error {
  constructor(public retryAfterS: number) {
    super(`Too many failed attempts. Try again in ${retryAfterS < 90 ? `${retryAfterS} seconds` : `${Math.ceil(retryAfterS / 60)} minutes`}.`);
  }
}

const keys = (email: string, ip: string) => [`email:${email.toLowerCase()}`, `ip:${ip}`];

/** Throws ThrottledError while the email or the address is locked. */
export async function assertNotThrottled(email: string, ip: string): Promise<void> {
  const rows: { key: string; locked_until: Date | null }[] = await db.query(`SELECT key, locked_until FROM login_throttle WHERE key = ANY($1)`, [keys(email, ip)]);
  const until = Math.max(0, ...rows.map((r) => (r.locked_until ? new Date(r.locked_until).getTime() : 0)));
  if (until > Date.now()) throw new ThrottledError(Math.ceil((until - Date.now()) / 1000));
}

/** Records a failed attempt for the email and the address, locking them when over the threshold. */
export async function recordFailure(email: string, ip: string): Promise<void> {
  const now = new Date();
  for (const key of keys(email, ip)) {
    const [row]: { failures: number }[] = await db.query(
      `INSERT INTO login_throttle (key, failures, updated_at) VALUES ($1, 1, $2)
       ON CONFLICT (key) DO UPDATE SET failures = CASE WHEN login_throttle.updated_at < $2::timestamptz - interval '1 day' THEN 1 ELSE login_throttle.failures + 1 END, updated_at = $2
       RETURNING failures`,
      [key, now.toISOString()],
    );
    const failures = row?.failures ?? 1;
    let lockMs = 0;
    if (key.startsWith('email:') && failures >= EMAIL_THRESHOLD) lockMs = Math.min(EMAIL_MAX_MS, EMAIL_BASE_MS * 2 ** Math.floor((failures - EMAIL_THRESHOLD) / EMAIL_THRESHOLD));
    if (key.startsWith('ip:') && failures >= IP_THRESHOLD) lockMs = IP_LOCK_MS;
    if (lockMs) await db.query(`UPDATE login_throttle SET locked_until = $2 WHERE key = $1`, [key, new Date(now.getTime() + lockMs).toISOString()]);
  }
}

export async function clearFailures(email: string): Promise<void> {
  await db.query(`DELETE FROM login_throttle WHERE key = $1`, [`email:${email.toLowerCase()}`]);
}
