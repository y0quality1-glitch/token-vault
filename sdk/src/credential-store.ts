import { spawn } from 'node:child_process';
import { chmod, mkdir, readFile, rm, writeFile, rename } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

/**
 * Hardening H6b: where a developer session's tokens live on a person's machine, using the operating
 * system's own protection and no native modules:
 *   - Windows: DPAPI for the current user (PowerShell's ProtectedData), in %APPDATA%\token-vault.
 *   - macOS: the login Keychain (the `security` tool).
 *   - Linux: the Secret Service (GNOME Keyring, KWallet) through `secret-tool`.
 *   - Otherwise, or when that fails (no desktop session, e.g. over SSH): a file readable only by the
 *     user (0600) in ~/.config/token-vault. Weaker: anything running as the user can read it.
 * Secrets go to the tools on stdin, never on the command line (other users can see process lists).
 * One session per control plane address. TOKEN_VAULT_CREDENTIAL_STORE=file forces the file;
 * TOKEN_VAULT_CONFIG_DIR changes the directory.
 */

export interface CredentialStore {
  /** Which protection is in use: "dpapi", "keychain", "secret-service" or "file". */
  readonly kind: string;
  load(account: string): Promise<string | null>;
  save(account: string, secret: string): Promise<void>;
  clear(account: string): Promise<void>;
}

/** Runs a program with `input` on stdin; resolves with stdout, rejects on a non-zero exit. */
export type Runner = (cmd: string, args: string[], input?: string) => Promise<string>;

export const run: Runner = (cmd, args, input) =>
  new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    let out = '';
    let err = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (err += d));
    p.on('error', reject);
    p.on('close', (code) => (code === 0 ? resolve(out) : reject(new Error(`${cmd} exited with ${code}: ${err.trim().slice(0, 200)}`))));
    p.stdin.end(input ?? '');
  });

const SERVICE = 'token-vault';
/** A file name for an account (a URL): stable, no path characters. */
const fileOf = (account: string) => `session-${createHash('sha256').update(account).digest('hex').slice(0, 16)}`;

export function configDir(): string {
  if (process.env.TOKEN_VAULT_CONFIG_DIR) return process.env.TOKEN_VAULT_CONFIG_DIR;
  if (process.platform === 'win32') return join(process.env.APPDATA || join(homedir(), 'AppData', 'Roaming'), 'token-vault');
  return join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'token-vault');
}

async function writePrivate(path: string, data: string): Promise<void> {
  const tmp = `${path}.${process.pid}.tmp`;
  await writeFile(tmp, data, { mode: 0o600 });
  await chmod(tmp, 0o600).catch(() => undefined); // Windows: no POSIX modes; the profile folder is the user's
  await rename(tmp, path);
}

const readOrNull = (path: string) => readFile(path, 'utf8').catch((e: NodeJS.ErrnoException) => (e.code === 'ENOENT' ? null : Promise.reject(e)));

/** A file only the user can read (0600). */
export function fileStore(dir = configDir()): CredentialStore {
  return {
    kind: 'file',
    async load(account) {
      return readOrNull(join(dir, `${fileOf(account)}.json`));
    },
    async save(account, secret) {
      await mkdir(dir, { recursive: true, mode: 0o700 });
      await writePrivate(join(dir, `${fileOf(account)}.json`), secret);
    },
    async clear(account) {
      await rm(join(dir, `${fileOf(account)}.json`), { force: true });
    },
  };
}

const PS = ['-NoProfile', '-NonInteractive', '-Command'];
const DPAPI_PROTECT = "Add-Type -AssemblyName System.Security; $in = [Console]::In.ReadToEnd(); $b = [Text.Encoding]::UTF8.GetBytes($in); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b, $null, 'CurrentUser'))";
const DPAPI_UNPROTECT = "Add-Type -AssemblyName System.Security; $in = [Console]::In.ReadToEnd().Trim(); $b = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($in), $null, 'CurrentUser'); [Text.Encoding]::UTF8.GetString($b)";

/** Windows: encrypted with DPAPI for the current user; the ciphertext is kept in a file. */
export function dpapiStore(dir = configDir(), runner: Runner = run): CredentialStore {
  const path = (account: string) => join(dir, `${fileOf(account)}.dpapi`);
  return {
    kind: 'dpapi',
    async load(account) {
      const sealed = await readOrNull(path(account));
      if (!sealed) return null;
      return (await runner('powershell.exe', [...PS, DPAPI_UNPROTECT], sealed)).replace(/\r?\n$/, '');
    },
    async save(account, secret) {
      const sealed = (await runner('powershell.exe', [...PS, DPAPI_PROTECT], secret)).trim();
      if (!sealed) throw new Error('DPAPI returned nothing');
      await mkdir(dir, { recursive: true });
      await writePrivate(path(account), sealed);
    },
    async clear(account) {
      await rm(path(account), { force: true });
    },
  };
}

/** Quotes a value for `security -i` (its own shell-like parser). */
const quote = (v: string) => `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

/** macOS: the login Keychain. The secret is passed through `security -i` on stdin. */
export function keychainStore(runner: Runner = run): CredentialStore {
  return {
    kind: 'keychain',
    async load(account) {
      try {
        return (await runner('security', ['find-generic-password', '-s', SERVICE, '-a', account, '-w'])).replace(/\n$/, '');
      } catch (e) {
        if (/exited with 44/.test((e as Error).message)) return null; // not found
        throw e;
      }
    },
    async save(account, secret) {
      // The value is hex-encoded so no character can break out of the quoted argument.
      await runner('security', ['-i'], `add-generic-password -U -s ${quote(SERVICE)} -a ${quote(account)} -l ${quote('Token Vault session')} -X ${Buffer.from(secret, 'utf8').toString('hex')}\n`);
    },
    async clear(account) {
      await runner('security', ['delete-generic-password', '-s', SERVICE, '-a', account]).catch(() => undefined);
    },
  };
}

/** Linux: the Secret Service through secret-tool (it reads the secret from stdin). */
export function secretServiceStore(runner: Runner = run): CredentialStore {
  return {
    kind: 'secret-service',
    async load(account) {
      try {
        const v = await runner('secret-tool', ['lookup', 'service', SERVICE, 'account', account]);
        return v ? v.replace(/\n$/, '') : null;
      } catch (e) {
        if (/exited with 1:\s*$/.test((e as Error).message)) return null; // not found
        throw e;
      }
    },
    async save(account, secret) {
      await runner('secret-tool', ['store', '--label=Token Vault session', 'service', SERVICE, 'account', account], secret);
    },
    async clear(account) {
      await runner('secret-tool', ['clear', 'service', SERVICE, 'account', account]).catch(() => undefined);
    },
  };
}

/**
 * The operating system's store, falling back to the 0600 file when it cannot be used. `onFallback`
 * is told why (the CLI prints it, so the person knows the session is in a plain file).
 */
export function defaultCredentialStore(options: { runner?: Runner; dir?: string; platform?: NodeJS.Platform; onFallback?: (why: string) => void } = {}): CredentialStore {
  const dir = options.dir ?? configDir();
  const file = fileStore(dir);
  if (process.env.TOKEN_VAULT_CREDENTIAL_STORE === 'file') return file;
  const platform = options.platform ?? process.platform;
  const runner = options.runner ?? run;
  const primary = platform === 'win32' ? dpapiStore(dir, runner) : platform === 'darwin' ? keychainStore(runner) : secretServiceStore(runner);
  let failed: string | null = null;
  const fallback = (e: unknown) => {
    if (!failed) {
      failed = (e as Error).message;
      options.onFallback?.(`${primary.kind} is not available (${failed}); keeping the session in a file only you can read: ${dir}`);
    }
  };
  return {
    get kind() {
      return failed ? 'file' : primary.kind;
    },
    async load(account) {
      if (!failed) {
        try {
          const v = await primary.load(account);
          if (v !== null) return v;
        } catch (e) {
          fallback(e);
        }
      }
      return file.load(account);
    },
    async save(account, secret) {
      if (!failed) {
        try {
          await primary.save(account, secret);
          await file.clear(account); // an older fallback copy
          return;
        } catch (e) {
          fallback(e);
        }
      }
      await file.save(account, secret);
    },
    async clear(account) {
      await Promise.all([primary.clear(account).catch(() => undefined), file.clear(account)]);
    },
  };
}
