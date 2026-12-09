import 'reflect-metadata';
import { config } from './config';
import { describeError } from './lib/errors';
import { sanitize } from './lib/sanitize';
import { createApp } from './app';
import { closeDatabase, runMigrations } from './databases/client';
import { DEMO_PASSWORD, resetDatabase, seedIfEmpty } from './store/seed';
import { sessionRepo } from './store/repos';
import { startHeartbeat } from './services/webhookService/webhookService.service';
import { startCredentialChecks } from './services/integrationService/credentialHealth';
import { catalogSync } from './services/providerService/registry';
import { secretTypeSync } from './services/secretTypeService/registry';
import { startSecretLifecycle } from './services/secretService/secretLifecycle.job';
import { startNotificationDelivery } from './services/notificationService/notificationService.service';
import { publishAuditResets, startAuditAnchoring } from './services/auditService/anchoring';
import { startAlerting } from './services/alertService/alerting';

async function main() {
  await runMigrations();
  if (config.seedMode === 'reset') {
    console.warn('[api] SEED_MODE=reset: wiping control-plane data and reseeding demo state');
    await resetDatabase();
    await publishAuditResets(); // outside anchors from before the reset stop counting (H4b)
  } else if (await seedIfEmpty()) {
    console.log('[api] empty database: seeded demo data');
  }
  await sessionRepo.purgeExpiredSessions();
  // Never blocks startup: if the CMS is unreachable, the bundled definitions apply until the next poll.
  await catalogSync?.start();
  await secretTypeSync?.start();

  const app = createApp();
  const server = app.listen(config.port, () => {
    console.log(`[api] Token Vault control plane listening on http://localhost:${config.port}`);
    console.log(`[api] Customer webhook expected at ${config.defaultWebhookUrl}`);
    console.log(catalogSync ? `[api] Provider catalog ${config.cmsCatalogUrl} (pinned keys ${catalogSync.status.keyIds.join(', ')})` : '[api] Provider catalog: bundled definitions only (CMS_CATALOG_URL not set)');
    console.log(secretTypeSync ? `[api] Secret types from ${config.cmsCatalogUrl}: ${secretTypeSync.registry.list().length}` : '[api] Secret types: predefined only (CMS_CATALOG_URL not set)');
    console.log(`[api] Demo sign-in: owner@demo.test / ${DEMO_PASSWORD} (mock account, development only)`);
  });
  const heartbeat = startHeartbeat();
  const credentialChecks = startCredentialChecks();
  const secretLifecycle = startSecretLifecycle();
  const notifications = startNotificationDelivery();
  const anchoring = startAuditAnchoring();
  const alerting = startAlerting();

  const shutdown = (signal: string) => {
    console.log(`[api] ${signal} received, shutting down`);
    clearInterval(heartbeat);
    if (credentialChecks) clearInterval(credentialChecks);
    if (secretLifecycle) clearInterval(secretLifecycle);
    if (notifications) clearInterval(notifications);
    if (anchoring) clearInterval(anchoring);
    if (alerting) clearInterval(alerting);
    server.close(() => void closeDatabase().finally(() => process.exit(0)));
    setTimeout(() => process.exit(1), 5000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((e) => {
  console.error('[api] failed to start:', sanitize(describeError(e)));
  process.exit(1);
});
