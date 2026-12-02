/**
 * Customer controls on this webhook (hardening H2). Run on the customer side, with the webhook's own
 * configuration; the control plane cannot change any of this.
 *
 *   npm run webhook:controls -- rules                          list deny rules
 *   npm run webhook:controls -- deny agent <agent id> [reason]  refuse everything for one agent
 *   npm run webhook:controls -- deny secret <secret id> [reason]
 *   npm run webhook:controls -- deny organization <org id> [reason]
 *   npm run webhook:controls -- freeze [reason]                 refuse every request that releases or uses a value
 *   npm run webhook:controls -- allow <rule id>                 remove a rule
 *   npm run webhook:controls -- unfreeze                        remove freeze rules
 *   npm run webhook:controls -- log [count]                     this webhook's own access log (newest first)
 *   npm run webhook:controls -- status                          whether control-plane decisions are required
 *
 * Rules apply within about 5 seconds on every webhook instance using this database.
 */
import { userInfo } from 'node:os';
import { config } from '../config';
import { closeDatabase, runMigrations } from '../db/client';
import { DENY_KINDS, addRule, listRules, recentLog, removeRule, type DenyKind } from '../store/customer-controls';

const [cmd, ...args] = process.argv.slice(2);
const who = `${userInfo().username} (webhook:controls)`;

function usage(): never {
  console.error('Usage: npm run webhook:controls -- rules | deny <agent|secret|organization> <id> [reason] | freeze [reason] | allow <rule id> | unfreeze | log [count] | status');
  process.exit(2);
}

async function main() {
  await runMigrations();
  switch (cmd) {
    case 'rules': {
      const rules = await listRules();
      if (!rules.length) console.log('No deny rules: requests are decided by the control plane alone.');
      for (const r of rules) console.log(`${r.id}  ${r.kind.padEnd(12)} ${r.value.padEnd(24)} ${r.createdAt.slice(0, 19)}  by ${r.createdBy}${r.reason ? `  "${r.reason}"` : ''}`);
      break;
    }
    case 'deny': {
      const [kind, value, ...reason] = args;
      if (!kind || !DENY_KINDS.includes(kind as DenyKind) || kind === 'all' || !value) usage();
      const r = await addRule(kind as DenyKind, value, reason.join(' '), who);
      console.log(`Added ${r.id}: every request for ${kind} ${value} is refused by this webhook (DENIED_BY_CUSTOMER).`);
      break;
    }
    case 'freeze': {
      const r = await addRule('all', '*', args.join(' '), who);
      console.log(`Added ${r.id}: this webhook now refuses every request that releases or uses a value. Undo with: unfreeze`);
      break;
    }
    case 'allow': {
      if (!args[0]) usage();
      console.log((await removeRule(args[0])) ? `Removed ${args[0]}.` : `No rule ${args[0]}.`);
      break;
    }
    case 'unfreeze': {
      const frozen = (await listRules()).filter((r) => r.kind === 'all');
      for (const r of frozen) await removeRule(r.id);
      console.log(frozen.length ? `Removed ${frozen.length} freeze rule(s).` : 'Not frozen.');
      break;
    }
    case 'log': {
      const rows = await recentLog(Number(args[0] ?? 50));
      if (!rows.length) console.log('The access log is empty.');
      for (const e of rows) {
        const who = e.actorType ? `${e.actorType.toLowerCase()} ${e.actorName ?? e.actorId}` : 'unknown';
        console.log(`${e.at.slice(0, 19)}  ${e.outcome.padEnd(7)}  ${e.path.replace('/internal/v1/', '').padEnd(22)} ${who.slice(0, 32).padEnd(32)} ${(e.purpose ?? '').padEnd(26)} ${e.secretId ?? ''}${e.requestId ? `  req ${e.requestId}` : ''}${e.reason ? `  (${e.reason})` : ''}`);
      }
      break;
    }
    case 'status': {
      console.log(config.decisionKeys.length ? `Control-plane decisions are required (${config.decisionKeys.length} pinned key(s)).` : 'Control-plane decisions are NOT required: set CONTROL_PLANE_DECISION_KEYS (GET <control plane>/.well-known/token-vault-webhook-key).');
      console.log(`Deny rules: ${(await listRules()).length}.`);
      break;
    }
    default:
      usage();
  }
}

main()
  .catch((e) => {
    console.error(`[webhook:controls] ${(e as Error).message}`);
    process.exitCode = 1;
  })
  .finally(() => closeDatabase());
