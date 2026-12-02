#!/usr/bin/env node
// Fails (exit 1) when a SARIF report has a finding at or above a security severity (CVSS-like,
// 0-10; GitHub calls 7.0+ "high" and 9.0+ "critical"). Used after CodeQL so CI blocks on high
// findings without relying on repository code-scanning settings. Suppressed results are skipped.
//   node .github/scripts/sarif-gate.mjs <file-or-directory> [threshold=7.0]
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const [target, thresholdArg = '7.0'] = process.argv.slice(2);
if (!target) {
  console.error('usage: sarif-gate.mjs <file-or-directory> [threshold]');
  process.exit(2);
}
const threshold = Number(thresholdArg);
const files = statSync(target).isDirectory() ? readdirSync(target).filter((f) => f.endsWith('.sarif')).map((f) => join(target, f)) : [target];
if (files.length === 0) {
  console.error(`no .sarif files in ${target}`);
  process.exit(2);
}

const blocking = [];
let total = 0;
for (const file of files) {
  const sarif = JSON.parse(readFileSync(file, 'utf8'));
  for (const run of sarif.runs ?? []) {
    // Rules can live on the driver or on extensions (query packs); index both by id.
    const rules = new Map();
    for (const component of [run.tool?.driver, ...(run.tool?.extensions ?? [])]) for (const r of component?.rules ?? []) rules.set(r.id, r);
    for (const result of run.results ?? []) {
      total++;
      if ((result.suppressions ?? []).length > 0) continue;
      const rule = rules.get(result.ruleId ?? result.rule?.id) ?? {};
      const severity = Number(rule.properties?.['security-severity'] ?? NaN);
      if (!(severity >= threshold)) continue;
      const loc = result.locations?.[0]?.physicalLocation;
      blocking.push({ severity, rule: rule.id ?? result.ruleId, where: `${loc?.artifactLocation?.uri ?? '?'}:${loc?.region?.startLine ?? '?'}`, message: result.message?.text ?? '' });
    }
  }
}

blocking.sort((a, b) => b.severity - a.severity);
for (const b of blocking) console.log(`${b.severity.toFixed(1)}  ${b.rule}  ${b.where}\n      ${b.message.split('\n')[0]}`);
console.log(`${total} result(s) in ${files.length} file(s); ${blocking.length} at security severity ${threshold} or above.`);
process.exit(blocking.length > 0 ? 1 : 0);
