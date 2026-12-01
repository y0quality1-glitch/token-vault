/**
 * token-vault-inject: fetches secrets from Token Vault and writes them to files, then exits.
 * Run it as a Kubernetes init container sharing an in-memory volume with the application.
 *
 *   token-vault-inject --dir /run/secrets/app [--environment production] [--env-file app.env] \
 *     DATABASE_URL=orders-db#url STRIPE_KEY=stripe#apiKey
 *
 * Credentials: TOKEN_VAULT_WORKLOAD_TOKEN_FILE (a projected service account token; recommended),
 * or TOKEN_VAULT_API_KEY. TOKEN_VAULT_URL: the control plane. Exit status 0 when every file was
 * written; 1 otherwise, with the reason (never a value) on stderr.
 */
import { TokenVault } from '../client';
import { TokenVaultError } from '../errors';
import { injectSecrets, parseMapping } from '../inject';

function usage(): never {
  console.error('Usage: token-vault-inject --dir DIR [--project P] [--workspace W] [--environment E] [--env-file NAME] [--reason TEXT] NAME=secret#field ...');
  process.exit(2);
}

async function main(argv: string[]) {
  const opts: Record<string, string> = {};
  const specs: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--help' || a === '-h') usage();
    if (a.startsWith('--')) {
      const [k, inline] = a.slice(2).split('=', 2) as [string, string | undefined];
      if (!['dir', 'project', 'workspace', 'environment', 'env-file', 'reason'].includes(k)) usage();
      const v = inline ?? argv[++i];
      if (v === undefined) usage();
      opts[k] = v;
    } else specs.push(a);
  }
  if (!opts.dir || !specs.length) usage();
  if (opts.environment && !['development', 'staging', 'production'].includes(opts.environment)) usage();

  const tv = new TokenVault();
  const started = Date.now();
  const { written } = await injectSecrets(tv, specs.map(parseMapping), {
    dir: opts.dir,
    project: opts.project,
    workspace: opts.workspace,
    environment: opts.environment as 'development' | 'staging' | 'production' | undefined,
    envFile: opts['env-file'],
    reason: opts.reason ?? 'injected at start-up',
  });
  console.log(`[token-vault-inject] wrote ${written.join(', ')} to ${opts.dir} in ${Date.now() - started} ms${tv.isWorkload ? ' (workload identity)' : ''}`);
}

main(process.argv.slice(2)).catch((e) => {
  const why = e instanceof TokenVaultError ? `${e.code}: ${e.message}` : (e as Error).message;
  console.error(`[token-vault-inject] failed: ${why}`);
  // Not process.exit(): let open connections close first (exiting while one closes crashes Node on Windows).
  process.exitCode = 1;
});
