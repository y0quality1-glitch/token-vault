import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { adminControllers, agentControllers } from './controllers';
import type { BaseController } from './controllers/baseController';
import { slackInteractionsRouter } from './controllers/slackInteractions.router';
import { errorMiddleware, notFoundMiddleware } from './core/ApiError';
import { decisionJwks } from './lib/decision-token';
import { webhookDecisionPublicKey } from './lib/webhook-decision';
import { adminRateLimit, agentAuthFailureLimit } from './lib/rate-limit';
import { requestScope } from './databases/scope';
import { normalizeIp } from './lib/net';
import { auditAnchorPublicKey } from './lib/audit-anchor';
import { config } from './config';
import { requestLogger } from './middlewares/http.middleware';
import { registerSlackApprovals } from './services/slackService/slackService.service';
import { setupSwagger } from './swagger';
import { SIEM_PATH, siemRouter } from './services/alertService/siem';

/** Admin console API (session cookie + RBAC). */
export const PATH = '/api/v1';
/** Agent API (agent credential only). */
export const AGENT_PATH = '/agent/v1';

/**
 * The Express application (template: src/app.ts): middlewares, the admin and agent controllers,
 * the external-format routes (health, JWKS, Slack), API docs, then 404 and a 4-argument error
 * handler (template fix B-14).
 */
export class App {
  public readonly app = express();

  constructor(
    private readonly admin: BaseController[] = adminControllers(),
    private readonly agent: BaseController[] = agentControllers(),
  ) {}

  build(): express.Application {
    const app = this.app;
    app.disable('x-powered-by');
    app.set('trust proxy', config.trustProxy); // default loopback: the Vite dev proxy
    // Hardening H4a: each request starts with no organization; authentication sets one (row-level security).
    app.use((req, _res, next) => requestScope(next, normalizeIp(req.ip)));
    app.use(requestLogger);
    app.use(helmet());
    // Same origin only (the console proxies /api); no cross-origin browser access.
    app.use(cors({ origin: false }));
    // Secret values can be larger (certificate chains, kubeconfigs: at most 256 KiB); everything else stays small.
    app.use(`${PATH}/secret`, express.json({ limit: '384kb' }));
    app.use(express.json({ limit: '32kb' }));
    app.use((_req, res, next) => {
      res.setHeader('Cache-Control', 'no-store');
      next();
    });

    app.get('/healthz', (_req, res) => void res.json({ status: 'ok', service: 'token-vault-control-plane' }));
    // Public keys for decision tokens (integrations in decision-only or short-lived credential mode).
    app.get('/.well-known/jwks.json', (_req, res) => void res.set('cache-control', 'public, max-age=300').json(decisionJwks()));
    // The key customer webhooks pin to check that each request comes with a decision from this control plane (CONTROL_PLANE_DECISION_KEYS).
    // Hardening H4b: the key audit anchors verify with, for checking a kept copy anywhere.
    app.get('/.well-known/token-vault-audit-anchor-key', (_req, res) => {
      const { publicKey, kid } = auditAnchorPublicKey();
      res.set('cache-control', 'public, max-age=300').json({ publicKey, kid, algorithm: 'Ed25519', signs: 'canonical JSON (sorted keys) of every anchor field except sig' });
    });
    app.get('/.well-known/token-vault-webhook-key', (_req, res) => {
      const k = webhookDecisionPublicKey();
      res.set('cache-control', 'public, max-age=300').json({ publicKey: k.publicKey, kid: k.kid, env: `CONTROL_PLANE_DECISION_KEYS=${k.publicKey}` });
    });
    // Hardening H3: shared rate limits (database-backed, across instances).
    app.use(PATH, adminRateLimit);
    app.use(AGENT_PATH, agentAuthFailureLimit);
    app.use(SIEM_PATH, agentAuthFailureLimit);
    app.use(PATH, ...this.admin.map((c) => c.init().router));
    app.use(AGENT_PATH, ...this.agent.map((c) => c.init().router));
    // Hardening H4c: SIEMs pull the audit stream with a reader key.
    app.use(SIEM_PATH, siemRouter());
    setupSwagger(app, () => this.routes);
    // Slack button clicks (signed by Slack; Slack's format, no session).
    app.use('/slack', slackInteractionsRouter);
    registerSlackApprovals();

    app.use(notFoundMiddleware);
    app.use(errorMiddleware);
    return app;
  }

  /** Every registered route, for logs and tests. */
  get routes(): string[] {
    return [...this.admin.flatMap((c) => c.routes.map((r) => `${r.method} ${PATH}${r.path}`)), ...this.agent.flatMap((c) => c.routes.map((r) => `${r.method} ${AGENT_PATH}${r.path}`))];
  }
}

/** Builds the app (kept for callers and tests that used createApp()). */
export function createApp(): express.Application {
  return new App().build();
}
