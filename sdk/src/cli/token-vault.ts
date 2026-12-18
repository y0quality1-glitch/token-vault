/**
 * token-vault: sign a person's tools in to Token Vault (hardening H6b).
 *
 *   token-vault login [--url URL] [--name "CLIENT NAME"] [--no-open]
 *       Shows a code, opens the console's /device page, and waits while you approve it there
 *       (you pick the agent). The session is kept in the operating system's credential store.
 *   token-vault whoami     who and what the stored session acts as (refreshes it if needed)
 *   token-vault logout     ends the session on the server and removes it from this machine
 *
 * TOKEN_VAULT_URL: the control plane (default http://localhost:4000). Tools that use the SDK with
 * `developerSession: true` (the MCP server when TOKEN_VAULT_API_KEY is not set) use this session.
 */
import { spawn } from 'node:child_process';
import { hostname } from 'node:os';
import { TokenVault } from '../client';
import { defaultCredentialStore } from '../credential-store';
import { DeveloperSessionStore, completeDeviceSignIn, signOutDeveloperSession, startDeviceSignIn } from '../developer';
import { TokenVaultError } from '../errors';

function usage(): never {
  console.error('Usage: token-vault login [--url URL] [--name NAME] [--no-open] | whoami [--url URL] | logout [--url URL]');
  process.exit(2);
}

function parse(argv: string[]) {
  const [command, ...rest] = argv;
  const opts: Record<string, string | boolean> = {};
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    if (a === '--no-open') opts.open = false;
    else if (a === '--url' || a === '--name') {
      const v = rest[++i];
      if (v === undefined) usage();
      opts[a.slice(2)] = v;
    } else usage();
  }
  return { command, opts };
}

/** Opens the address in the default browser (best effort; the address is printed anyway). */
function openBrowser(url: string) {
  const [cmd, args] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '""', url.replace(/&/g, '^&')]] : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  try {
    const p = spawn(cmd, args as string[], { stdio: 'ignore', detached: true, windowsHide: true });
    p.on('error', () => undefined);
    p.unref();
  } catch {
    /* printed below */
  }
}

const when = (iso: string) => new Date(iso).toLocaleString();

async function main(argv: string[]) {
  const { command, opts } = parse(argv);
  const baseUrl = String(opts.url ?? process.env.TOKEN_VAULT_URL ?? 'http://localhost:4000').replace(/\/+$/, '');
  const store = new DeveloperSessionStore(baseUrl, defaultCredentialStore({ onFallback: (why) => console.error(`[token-vault] ${why}`) }));

  if (command === 'login') {
    const start = await startDeviceSignIn({ baseUrl, clientName: String(opts.name ?? `token-vault CLI on ${hostname()}`) });
    console.log(`\nTo sign in, open ${start.verification_uri} and enter the code:\n\n    ${start.user_code}\n`);
    console.log('Check that the console shows this code and this computer before you approve. Waiting…');
    if (opts.open !== false) openBrowser(start.verification_uri_complete);
    const session = await completeDeviceSignIn(start, { baseUrl });
    await store.save(session);
    console.log(`\nSigned in as ${session.user.name} (${session.user.email}), acting as the agent "${session.agent.name}" in ${session.organization.name}.`);
    console.log(`The session ends ${when(session.session_expires_at)}; it is kept in: ${store.store.kind}.`);
    return;
  }
  if (command === 'whoami') {
    const tv = new TokenVault({ baseUrl, developerSession: store });
    const s = await tv.developerSessionInfo();
    console.log(`${s.user.name} (${s.user.email}) as the agent "${s.agent.name}" in ${s.organization.name} at ${s.baseUrl}`);
    console.log(`Session ${s.session_id} ends ${when(s.session_expires_at)}; stored in: ${store.store.kind}.`);
    return;
  }
  if (command === 'logout') {
    const s = await store.load();
    if (!s) {
      console.log(`Not signed in to ${baseUrl}.`);
      return;
    }
    const ended = await signOutDeveloperSession(s).catch(() => false);
    await store.clear();
    console.log(ended ? 'Signed out: the session is ended and removed from this computer.' : 'Removed the session from this computer (it had already ended on the server).');
    return;
  }
  usage();
}

main(process.argv.slice(2)).catch((e) => {
  const why = e instanceof TokenVaultError ? `${e.message} (${e.code})` : (e as Error).message;
  console.error(`[token-vault] ${why}`);
  process.exitCode = 1;
});
