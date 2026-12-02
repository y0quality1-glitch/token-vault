import type { NextFunction, Request, Response } from 'express';
import { config } from '../config';
import { db } from '../databases/client';
import { GenericResponse } from '../core/GenericResponse';
import { normalizeIp } from './net';

/**
 * Shared rate limits (hardening H3): fixed-window counters in the database, so every control-plane
 * instance counts together and a restart does not reset them. A refused request answers 429
 * RATE_LIMITED with Retry-After.
 */
const windowStart = (windowS: number, now = Date.now()) => new Date(Math.floor(now / (windowS * 1000)) * windowS * 1000);

/** Counts one event for `key`; `allowed` is false once the window holds more than `limit`. */
export async function hit(key: string, limit: number, windowS = 60): Promise<{ allowed: boolean; count: number; retryAfterS: number }> {
  const start = windowStart(windowS);
  const [row]: { count: number }[] = await db.query(
    `INSERT INTO rate_limits (key, window_start, count) VALUES ($1, $2, 1)
     ON CONFLICT (key, window_start) DO UPDATE SET count = rate_limits.count + 1
     RETURNING count`,
    [key, start.toISOString()],
  );
  const count = row?.count ?? 1;
  maybeSweep();
  return { allowed: count <= limit, count, retryAfterS: Math.max(1, Math.ceil((start.getTime() + windowS * 1000 - Date.now()) / 1000)) };
}

/** The current window's count for `key`, without counting. */
export async function peek(key: string, windowS = 60): Promise<{ count: number; retryAfterS: number }> {
  const start = windowStart(windowS);
  const [row]: { count: number }[] = await db.query(`SELECT count FROM rate_limits WHERE key = $1 AND window_start = $2`, [key, start.toISOString()]);
  return { count: row?.count ?? 0, retryAfterS: Math.max(1, Math.ceil((start.getTime() + windowS * 1000 - Date.now()) / 1000)) };
}

// Old windows are deleted now and then (at most once a minute per instance).
let lastSweep = 0;
function maybeSweep() {
  if (Date.now() - lastSweep < 60_000) return;
  lastSweep = Date.now();
  void db.query(`DELETE FROM rate_limits WHERE window_start < now() - interval '1 hour'`).catch(() => undefined);
}

function refuse(res: Response, retryAfterS: number, message: string) {
  res.setHeader('Retry-After', String(retryAfterS));
  res.status(429).json(GenericResponse.failure(message, 'RATE_LIMITED'));
}

/** Admin API: requests per source address and minute (ADMIN_RATE_LIMIT_PER_MINUTE). */
export async function adminRateLimit(req: Request, res: Response, next: NextFunction) {
  if (config.adminRateLimitPerMinute <= 0) return next();
  try {
    const r = await hit(`admin:ip:${normalizeIp(req.ip)}`, config.adminRateLimitPerMinute);
    if (!r.allowed) return refuse(res, r.retryAfterS, 'Too many requests from this address; slow down');
  } catch (e) {
    return next(e);
  }
  next();
}

/**
 * Agent API: an address that keeps failing authentication (wrong or guessed keys) is refused for the
 * rest of the minute (AGENT_AUTH_FAILURES_PER_MINUTE). Successful agents are not slowed down.
 */
export async function agentAuthFailureLimit(req: Request, res: Response, next: NextFunction) {
  if (config.agentAuthFailuresPerMinute <= 0) return next();
  const key = `agentfail:ip:${normalizeIp(req.ip)}`;
  try {
    const p = await peek(key);
    if (p.count >= config.agentAuthFailuresPerMinute) return refuse(res, p.retryAfterS, 'Too many failed authentications from this address; wait a minute');
  } catch (e) {
    return next(e);
  }
  res.on('finish', () => {
    if (res.statusCode === 401) void hit(key, config.agentAuthFailuresPerMinute).catch(() => undefined);
  });
  next();
}
