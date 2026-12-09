#!/usr/bin/env node
// CycloneDX SBOM of one workspace's production npm dependencies, from package-lock.json.
// The service images hold an esbuild bundle, not node_modules, so an image scanner cannot see these
// packages; this SBOM sits next to the image's own. (`npm sbom --omit dev` drops production packages
// that another workspace also uses for development, so the full SBOM is filtered here instead.)
//   node .github/scripts/npm-sbom.mjs <workspace> <output.json>
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';

const [workspace, out] = process.argv.slice(2);
if (!workspace || !out) {
  console.error('usage: npm-sbom.mjs <workspace> <output.json>');
  process.exit(2);
}
// Runs in CI (Linux); on Windows npm is a .cmd file and needs a shell, which this avoids.
const raw = execFileSync('npm', ['sbom', '--sbom-format', 'cyclonedx', '--package-lock-only', '--workspace', workspace], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const sbom = JSON.parse(raw);
const isDev = (c) => (c.properties ?? []).some((p) => p.name === 'cdx:npm:package:development' && p.value === 'true');
const dropped = new Set(sbom.components.filter(isDev).map((c) => c['bom-ref']));
sbom.components = sbom.components.filter((c) => !dropped.has(c['bom-ref']));
sbom.dependencies = (sbom.dependencies ?? []).filter((d) => !dropped.has(d.ref)).map((d) => ({ ...d, dependsOn: (d.dependsOn ?? []).filter((r) => !dropped.has(r)) }));
writeFileSync(out, `${JSON.stringify(sbom, null, 2)}\n`);
console.log(`${workspace}: ${sbom.components.length} production packages (${dropped.size} development packages left out) -> ${out}`);
