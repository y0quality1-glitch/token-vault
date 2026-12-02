import { defineConfig } from 'vitest/config';

// Database test files (store, secret values) reset the same WEBHOOK_TEST_DATABASE_URL, so they must not run concurrently.
// Control-plane decisions are off unless a test pins a key (a developer's webhook/.env may pin one).
export default defineConfig({ test: { fileParallelism: false, env: { CONTROL_PLANE_DECISION_KEYS: '' } } });
