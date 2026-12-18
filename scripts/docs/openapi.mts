// Writes the control plane's OpenAPI description for the docs site, offline (no database):
// the server registers its routes, and buildSpec describes them, as /api-docs.json does.
//
//   (cd server && npx tsx ../scripts/docs/openapi.mts <out-file>)    run by scripts/docs/build.mts
//
// Adds what the site needs on top: a server URL for the playground, a summary per operation
// (Mintlify titles and paths come from it), and the management key scheme on the admin
// routes a management key may call.
import { writeFileSync } from 'node:fs';
import { App } from '../../server/src/app';
import { buildSpec } from '../../server/src/swagger';
import { managementKeyMayCall } from '../../server/src/services/managementKeyService/managementKeyAccess';

type Operation = { tags?: string[]; security?: Record<string, string[]>[]; summary?: string; operationId?: string; description?: string };

const out = process.argv[2];
if (!out) throw new Error('usage: openapi.mts <out-file>');

const app = new App();
app.build();
const spec = buildSpec(app.routes) as ReturnType<typeof buildSpec> & { paths: Record<string, Record<string, Operation>> };

spec.servers = [{ url: process.env.DOCS_API_URL ?? 'http://localhost:4000' }];
spec.info.description = 'The Token Vault control plane API. Admin routes (/api/v1) take a console session or a management key; agent routes (/agent/v1) take an agent credential. Every route answers with the GenericResponse envelope.';
(spec.components.securitySchemes as Record<string, object>).ManagementKey = { type: 'http', scheme: 'bearer', description: 'tvmk_… management key (admin SDK, automation)' };

const words = (s: string) => s.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[-_]/g, ' ').toLowerCase();
for (const [path, methods] of Object.entries(spec.paths)) {
  const several = Object.keys(methods).length > 1;
  const [, , , ...rest] = path.split('/'); // '', 'api'|'agent', 'v1', module, action, ...
  // Agent routes repeat some admin route names, so their titles say "agent".
  const label = `${path.startsWith('/agent/') ? 'agent ' : ''}${rest.filter((p) => !p.startsWith('{')).map(words).join(' ')}`;
  for (const [method, op] of Object.entries(methods)) {
    // Tags become page paths: "agent: secret" has a character Windows paths cannot hold.
    op.tags = op.tags?.map((t) => t.replace(/^agent: /, 'agent '));
    const summary = `${label.charAt(0).toUpperCase()}${label.slice(1)}${several ? ` (${method.toUpperCase()})` : ''}`;
    op.summary = summary;
    op.operationId = `${method}_${path.replace(/[{}]/g, '').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_|_$/g, '')}`;
    if (path.startsWith('/api/v1/') && op.security?.length && managementKeyMayCall(path.slice('/api/v1'.length))) op.security = [...op.security, { ManagementKey: [] }];
  }
}

writeFileSync(out, JSON.stringify(spec, null, 2) + '\n');
console.log(`[docs] wrote ${Object.keys(spec.paths).length} API paths to ${out}`);
process.exit(0);
