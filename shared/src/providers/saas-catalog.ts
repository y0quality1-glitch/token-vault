import type { ProviderDefinitionInput } from './schema';

/**
 * Thirty SaaS applications the CMS seeds as available (imported as
 * `@token-vault/shared/saas-catalog`, kept out of the main entry so consoles don't bundle it). Each is written against the
 * application's real API (hosts, paths, auth), so switching one to real calls is only
 * `PROVIDER_MODES=<key>=live` on the webhook plus a real credential. Until then every
 * operation answers with its simulated response (mock mode, the default).
 *
 * Lists nested in a response ({"data": [...]}) keep only the named properties of each
 * element (`items`), so nothing else leaves the customer's webhook.
 *
 * Writes that the application only accepts form-encoded (Stripe, Twilio) are left out: the
 * executor sends JSON bodies.
 */

type Def = ProviderDefinitionInput;

const list = (path: string, items: Record<string, string>, limit = 20) => ({ path, items, limit });
const mock = (body: unknown, status = 200) => ({ status, body });
const text = (maxLength: number, required = false, multiline = false) => ({ type: 'string' as const, required, maxLength, ...(multiline ? { multiline } : {}) });
const NOW = '2026-12-01T09:00:00Z';

// ---------------------------------------------------------------- Developer tools

const gitlab: Def = {
  key: 'gitlab',
  version: 1,
  name: 'GitLab',
  description: 'Issues, merge requests, pipelines and releases on gitlab.com.',
  catalog: { category: 'Developer tools', icon: 'git-branch', availability: 'available', docsUrl: 'https://docs.gitlab.com/ee/api/rest/', tags: ['git', 'ci', 'issues'] },
  api: { baseUrl: 'https://gitlab.com/api/v4', allowedHosts: ['gitlab.com'] },
  resource: { name: 'project', label: 'Project ID', pattern: '^[0-9]{1,12}$', example: '278964' },
  auth: [{ id: 'ACCESS_TOKEN', label: 'Personal or project access token', kind: 'header', header: 'PRIVATE-TOKEN', secretPattern: '^glpat-[A-Za-z0-9_-]{20,}$', secretHint: 'Starts with glpat-' }],
  credentialTest: { request: { method: 'GET', path: '/user' }, response: { fields: { username: 'username' } }, mock: mock({ username: 'deploy-bot' }) },
  operations: [
    {
      id: 'gitlab.issues.list',
      label: 'List open issues',
      risk: 'read',
      request: { method: 'GET', path: '/projects/{resource.project}/issues', query: { state: 'opened', per_page: 20 } },
      response: { fields: { iid: 'iid', title: 'title', state: 'state', author: 'author.username', web_url: 'web_url' }, limit: 20 },
      mock: mock([
        { iid: 41, title: 'Checkout times out under load', state: 'opened', author: { username: 'ada' }, web_url: 'https://gitlab.com/acme/orders/-/issues/41' },
        { iid: 40, title: 'Add retry to payment webhook', state: 'opened', author: { username: 'grace' }, web_url: 'https://gitlab.com/acme/orders/-/issues/40' },
      ]),
    },
    {
      id: 'gitlab.issues.create',
      label: 'Create an issue',
      risk: 'write',
      input: { title: text(255, true), description: text(10_000, false, true) },
      request: { method: 'POST', path: '/projects/{resource.project}/issues', body: { title: '{input.title}', description: '{input.description}' } },
      response: { fields: { iid: 'iid', title: 'title', web_url: 'web_url' } },
      mock: mock({ iid: 42, title: 'Created through Token Vault', web_url: 'https://gitlab.com/acme/orders/-/issues/42' }, 201),
    },
    {
      id: 'gitlab.pipelines.list',
      label: 'List recent pipelines',
      risk: 'read',
      request: { method: 'GET', path: '/projects/{resource.project}/pipelines', query: { per_page: 10 } },
      response: { fields: { id: 'id', status: 'status', ref: 'ref', sha: 'sha', web_url: 'web_url' }, limit: 10 },
      mock: mock([
        { id: 9001, status: 'success', ref: 'main', sha: '4f2a9c1', web_url: 'https://gitlab.com/acme/orders/-/pipelines/9001' },
        { id: 9000, status: 'failed', ref: 'feature/retry', sha: '1b7e0d3', web_url: 'https://gitlab.com/acme/orders/-/pipelines/9000' },
      ]),
    },
    {
      id: 'gitlab.pipelines.create',
      label: 'Run a pipeline',
      risk: 'write',
      input: { ref: text(255, true) },
      request: { method: 'POST', path: '/projects/{resource.project}/pipeline', body: { ref: '{input.ref}' } },
      response: { fields: { id: 'id', status: 'status', ref: 'ref', web_url: 'web_url' } },
      mock: mock({ id: 9002, status: 'created', ref: 'main', web_url: 'https://gitlab.com/acme/orders/-/pipelines/9002' }, 201),
    },
    {
      id: 'gitlab.releases.create',
      label: 'Create a release',
      risk: 'write',
      input: { tag_name: text(255, true), name: text(255), description: text(10_000, false, true) },
      request: { method: 'POST', path: '/projects/{resource.project}/releases', body: { tag_name: '{input.tag_name}', name: '{input.name}', description: '{input.description}' } },
      response: { fields: { tag_name: 'tag_name', name: 'name', created_at: 'created_at' } },
      mock: mock({ tag_name: 'v1.6.0', name: 'Orders 1.6.0', created_at: NOW }, 201),
    },
    {
      id: 'gitlab.branches.delete',
      label: 'Delete a branch',
      risk: 'destructive',
      input: { branch: text(255, true) },
      request: { method: 'DELETE', path: '/projects/{resource.project}/repository/branches/{input.branch}' },
      response: { fields: { message: 'message' } },
      mock: mock({}, 204),
    },
  ],
};

const bitbucket: Def = {
  key: 'bitbucket',
  version: 1,
  name: 'Bitbucket',
  description: 'Pull requests and pipelines in Bitbucket Cloud.',
  catalog: { category: 'Developer tools', icon: 'git-branch', availability: 'available', docsUrl: 'https://developer.atlassian.com/cloud/bitbucket/rest/', tags: ['git', 'ci', 'pull requests'] },
  api: { baseUrl: 'https://api.bitbucket.org/2.0', allowedHosts: ['api.bitbucket.org'] },
  resource: { name: 'repository', label: 'Repository (workspace/repo)', pattern: '^[a-z0-9_.-]{1,62}/[a-z0-9_.-]{1,62}$', example: 'acme/orders' },
  auth: [
    { id: 'ACCESS_TOKEN', label: 'Repository or workspace access token', kind: 'bearer', secretPattern: '^\\S{20,}$' },
    { id: 'APP_PASSWORD', label: 'Username and app password', kind: 'basic', secretPattern: '^[^:\\s]{1,100}:\\S{8,}$', secretHint: 'username:app-password' },
  ],
  credentialTest: { request: { method: 'GET', path: '/user' }, response: { fields: { username: 'username', display_name: 'display_name' } }, mock: mock({ username: 'deploy-bot', display_name: 'Deploy bot' }) },
  operations: [
    {
      id: 'bitbucket.pullrequests.list',
      label: 'List open pull requests',
      risk: 'read',
      request: { method: 'GET', path: '/repositories/{resource.repository}/pullrequests', query: { state: 'OPEN', pagelen: 20 } },
      response: { fields: { pullrequests: list('values', { id: 'id', title: 'title', state: 'state', author: 'author.display_name', branch: 'source.branch.name' }) } },
      mock: mock({ values: [{ id: 17, title: 'Retry failed payment webhooks', state: 'OPEN', author: { display_name: 'Grace Hopper' }, source: { branch: { name: 'feature/retry' } } }] }),
    },
    {
      id: 'bitbucket.pullrequests.comment',
      label: 'Comment on a pull request',
      risk: 'write',
      input: { pull_request: { type: 'number', required: true }, text: text(5_000, true, true) },
      request: { method: 'POST', path: '/repositories/{resource.repository}/pullrequests/{input.pull_request}/comments', body: { content: { raw: '{input.text}' } } },
      response: { fields: { id: 'id', url: 'links.html.href' } },
      mock: mock({ id: 5501, links: { html: { href: 'https://bitbucket.org/acme/orders/pull-requests/17#comment-5501' } } }, 201),
    },
    {
      id: 'bitbucket.pipelines.list',
      label: 'List recent pipelines',
      risk: 'read',
      request: { method: 'GET', path: '/repositories/{resource.repository}/pipelines', query: { sort: '-created_on', pagelen: 10 } },
      response: { fields: { pipelines: list('values', { build_number: 'build_number', state: 'state.name', result: 'state.result.name', ref: 'target.ref_name' }, 10) } },
      mock: mock({ values: [{ build_number: 311, state: { name: 'COMPLETED', result: { name: 'SUCCESSFUL' } }, target: { ref_name: 'main' } }] }),
    },
  ],
};

const sentry: Def = {
  key: 'sentry',
  version: 1,
  name: 'Sentry',
  description: 'Read and resolve error issues.',
  catalog: { category: 'Monitoring & incidents', icon: 'shield', availability: 'available', docsUrl: 'https://docs.sentry.io/api/', tags: ['errors', 'monitoring'] },
  api: { baseUrl: 'https://sentry.io/api/0', allowedHosts: ['sentry.io'] },
  resource: { name: 'project', label: 'Project (organization/project)', pattern: '^[a-z0-9_-]{1,50}/[a-z0-9_-]{1,50}$', example: 'acme/orders-api' },
  auth: [{ id: 'AUTH_TOKEN', label: 'Auth token', kind: 'bearer', secretPattern: '^\\S{32,}$', secretHint: 'An organization or user auth token' }],
  credentialTest: { request: { method: 'GET', path: '/' }, response: { fields: { version: 'version' } }, mock: mock({ version: '0' }) },
  operations: [
    {
      id: 'sentry.issues.list',
      label: 'List unresolved issues',
      risk: 'read',
      request: { method: 'GET', path: '/projects/{resource.project}/issues/', query: { query: 'is:unresolved', statsPeriod: '24h' } },
      response: { fields: { id: 'id', title: 'title', culprit: 'culprit', count: 'count', level: 'level', last_seen: 'lastSeen' }, limit: 20 },
      mock: mock([
        { id: '4012', title: "TypeError: Cannot read properties of undefined (reading 'total')", culprit: 'checkout/summary', count: '182', level: 'error', lastSeen: NOW },
        { id: '4011', title: 'TimeoutError: payment provider did not answer', culprit: 'payments/charge', count: '37', level: 'warning', lastSeen: NOW },
      ]),
    },
    {
      id: 'sentry.issues.resolve',
      label: 'Resolve an issue',
      risk: 'write',
      input: { issue_id: text(20, true) },
      request: { method: 'PUT', path: '/issues/{input.issue_id}/', body: { status: 'resolved' } },
      response: { fields: { id: 'id', status: 'status' } },
      mock: mock({ id: '4012', status: 'resolved' }),
    },
  ],
};

const vercel: Def = {
  key: 'vercel',
  version: 1,
  name: 'Vercel',
  description: 'Deployments and project settings.',
  catalog: { category: 'Cloud & hosting', icon: 'cloud', availability: 'available', docsUrl: 'https://vercel.com/docs/rest-api', tags: ['hosting', 'deploy'] },
  api: { baseUrl: 'https://api.vercel.com', allowedHosts: ['api.vercel.com'] },
  resource: { name: 'project', label: 'Project name or ID', pattern: '^[A-Za-z0-9_.-]{1,100}$', example: 'orders-web' },
  auth: [{ id: 'ACCESS_TOKEN', label: 'Access token', kind: 'bearer', secretPattern: '^[A-Za-z0-9]{24,}$' }],
  credentialTest: { request: { method: 'GET', path: '/v2/user' }, response: { fields: { username: 'user.username' } }, mock: mock({ user: { username: 'acme-deploy' } }) },
  operations: [
    {
      id: 'vercel.deployments.list',
      label: 'List deployments',
      risk: 'read',
      request: { method: 'GET', path: '/v6/deployments', query: { projectId: '{resource.project}', limit: 10 } },
      response: { fields: { deployments: list('deployments', { id: 'uid', url: 'url', state: 'state', target: 'target', created: 'created' }, 10) } },
      mock: mock({ deployments: [{ uid: 'dpl_7Hk2', url: 'orders-web-7hk2.vercel.app', state: 'READY', target: 'production', created: 1796000000000 }] }),
    },
    {
      id: 'vercel.deployments.promote',
      label: 'Promote a deployment to production',
      risk: 'write',
      input: { deployment_id: text(64, true) },
      request: { method: 'POST', path: '/v10/projects/{resource.project}/promote/{input.deployment_id}', body: {} },
      response: { fields: { promoted: { const: true } } },
      mock: mock({}, 201),
    },
    {
      id: 'vercel.deployments.delete',
      label: 'Delete a deployment',
      risk: 'destructive',
      requiresResource: false,
      input: { deployment_id: text(64, true) },
      request: { method: 'DELETE', path: '/v13/deployments/{input.deployment_id}' },
      response: { fields: { id: 'uid', state: 'state' } },
      mock: mock({ uid: 'dpl_7Hk2', state: 'DELETED' }),
    },
  ],
};

const netlify: Def = {
  key: 'netlify',
  version: 1,
  name: 'Netlify',
  description: 'Sites, deploys and builds.',
  catalog: { category: 'Cloud & hosting', icon: 'cloud', availability: 'available', docsUrl: 'https://docs.netlify.com/api/get-started/', tags: ['hosting', 'deploy'] },
  api: { baseUrl: 'https://api.netlify.com/api/v1', allowedHosts: ['api.netlify.com'] },
  resource: { name: 'site', label: 'Site ID', pattern: '^[a-f0-9-]{36}$', example: '3970e0fe-8564-4903-9a55-c5f8de49fb8b' },
  auth: [{ id: 'ACCESS_TOKEN', label: 'Personal access token', kind: 'bearer', secretPattern: '^\\S{20,}$' }],
  credentialTest: { request: { method: 'GET', path: '/user' }, response: { fields: { email: 'email' } }, mock: mock({ email: 'deploy@acme.example' }) },
  operations: [
    {
      id: 'netlify.deploys.list',
      label: 'List deploys',
      risk: 'read',
      request: { method: 'GET', path: '/sites/{resource.site}/deploys', query: { per_page: 10 } },
      response: { fields: { id: 'id', state: 'state', branch: 'branch', url: 'deploy_ssl_url', created_at: 'created_at' }, limit: 10 },
      mock: mock([{ id: '6571b2', state: 'ready', branch: 'main', deploy_ssl_url: 'https://6571b2--acme-docs.netlify.app', created_at: NOW }]),
    },
    {
      id: 'netlify.builds.create',
      label: 'Start a build',
      risk: 'write',
      request: { method: 'POST', path: '/sites/{resource.site}/builds', body: {} },
      response: { fields: { id: 'id', deploy_id: 'deploy_id', done: 'done' } },
      mock: mock({ id: 'b_82c1', deploy_id: '6571b3', done: false }),
    },
  ],
};

const cloudflare: Def = {
  key: 'cloudflare',
  version: 1,
  name: 'Cloudflare',
  description: 'DNS records and cache for a zone.',
  catalog: { category: 'Cloud & hosting', icon: 'cloud', availability: 'available', docsUrl: 'https://developers.cloudflare.com/api/', tags: ['dns', 'cdn'] },
  api: { baseUrl: 'https://api.cloudflare.com/client/v4', allowedHosts: ['api.cloudflare.com'] },
  resource: { name: 'zone', label: 'Zone ID', pattern: '^[a-f0-9]{32}$', example: '023e105f4ecef8ad9ca31a8372d0c353' },
  auth: [{ id: 'API_TOKEN', label: 'API token', kind: 'bearer', secretPattern: '^[A-Za-z0-9_-]{40}$', secretHint: '40 characters' }],
  credentialTest: { request: { method: 'GET', path: '/user/tokens/verify' }, response: { fields: { status: 'result.status' } }, mock: mock({ success: true, result: { status: 'active' } }) },
  operations: [
    {
      id: 'cloudflare.dns.list',
      label: 'List DNS records',
      risk: 'read',
      request: { method: 'GET', path: '/zones/{resource.zone}/dns_records', query: { per_page: 50 } },
      response: { fields: { records: list('result', { id: 'id', type: 'type', name: 'name', content: 'content', proxied: 'proxied' }, 50) } },
      mock: mock({ success: true, result: [{ id: 'rec1', type: 'A', name: 'shop.acme.example', content: '203.0.113.10', proxied: true }, { id: 'rec2', type: 'CNAME', name: 'www.acme.example', content: 'shop.acme.example', proxied: true }] }),
    },
    {
      id: 'cloudflare.dns.create',
      label: 'Create a DNS record',
      risk: 'write',
      input: { type: text(10, true), name: text(255, true), content: text(255, true), proxied: { type: 'boolean' } },
      request: { method: 'POST', path: '/zones/{resource.zone}/dns_records', body: { type: '{input.type}', name: '{input.name}', content: '{input.content}', proxied: '{input.proxied}', ttl: 1 } },
      response: { fields: { id: 'result.id', name: 'result.name', content: 'result.content' } },
      mock: mock({ success: true, result: { id: 'rec3', name: 'api.acme.example', content: '203.0.113.11' } }),
    },
    {
      id: 'cloudflare.cache.purge',
      label: 'Purge the whole cache',
      risk: 'destructive',
      request: { method: 'POST', path: '/zones/{resource.zone}/purge_cache', body: { purge_everything: true } },
      response: { fields: { id: 'result.id' } },
      mock: mock({ success: true, result: { id: '023e105f4ecef8ad9ca31a8372d0c353' } }),
    },
  ],
};

const digitalocean: Def = {
  key: 'digitalocean',
  version: 1,
  name: 'DigitalOcean',
  description: 'Apps, droplets and their deployments.',
  catalog: { category: 'Cloud & hosting', icon: 'cloud', availability: 'available', docsUrl: 'https://docs.digitalocean.com/reference/api/', tags: ['hosting', 'servers'] },
  api: { baseUrl: 'https://api.digitalocean.com/v2', allowedHosts: ['api.digitalocean.com'] },
  resource: { name: 'app', label: 'App ID', pattern: '^[a-f0-9-]{36}$', example: '4f6c71e2-1e90-4762-9fee-6cc4a0a9f2cf' },
  auth: [{ id: 'API_TOKEN', label: 'Personal access token', kind: 'bearer', secretPattern: '^dop_v1_[a-f0-9]{64}$', secretHint: 'Starts with dop_v1_' }],
  credentialTest: { request: { method: 'GET', path: '/account' }, response: { fields: { email: 'account.email', status: 'account.status' } }, mock: mock({ account: { email: 'ops@acme.example', status: 'active' } }) },
  operations: [
    {
      id: 'digitalocean.deployments.list',
      label: 'List app deployments',
      risk: 'read',
      request: { method: 'GET', path: '/apps/{resource.app}/deployments', query: { per_page: 10 } },
      response: { fields: { deployments: list('deployments', { id: 'id', phase: 'phase', cause: 'cause', created_at: 'created_at' }, 10) } },
      mock: mock({ deployments: [{ id: 'b6bdf840', phase: 'ACTIVE', cause: 'commit 4f2a9c1 pushed to main', created_at: NOW }] }),
    },
    {
      id: 'digitalocean.deployments.create',
      label: 'Deploy the app',
      risk: 'write',
      input: { force_build: { type: 'boolean' } },
      request: { method: 'POST', path: '/apps/{resource.app}/deployments', body: { force_build: '{input.force_build}' } },
      response: { fields: { id: 'deployment.id', phase: 'deployment.phase' } },
      mock: mock({ deployment: { id: 'c7a1e2f0', phase: 'PENDING_BUILD' } }),
    },
  ],
};

// ---------------------------------------------------------------- Project management

const atlassianOAuth = (scopes: string[]) => ({
  id: 'OAUTH',
  label: 'Sign in with Atlassian',
  kind: 'oauth2' as const,
  oauth: { authorizeUrl: 'https://auth.atlassian.com/authorize', tokenUrl: 'https://auth.atlassian.com/oauth/token', scopes: [...scopes, 'offline_access'], authorizeParams: { audience: 'api.atlassian.com', prompt: 'consent' } },
});

/** The sites (cloud IDs) the signed-in Atlassian account can reach. */
const ATLASSIAN_TEST = {
  request: { method: 'GET' as const, path: '/oauth/token/accessible-resources' },
  response: { fields: { id: 'id', name: 'name', url: 'url' }, limit: 20 },
  mock: mock([{ id: '11223344-a1b2-3b33-c444-def123456789', name: 'acme', url: 'https://acme.atlassian.net' }]),
};

const jira: Def = {
  key: 'jira',
  version: 1,
  name: 'Jira',
  description: 'Search, create and move issues in Jira Cloud.',
  catalog: { category: 'Project management', icon: 'ticket', availability: 'available', docsUrl: 'https://developer.atlassian.com/cloud/jira/platform/rest/v3/', tags: ['issues', 'atlassian'] },
  api: { baseUrl: 'https://api.atlassian.com', allowedHosts: ['api.atlassian.com', 'auth.atlassian.com'] },
  resource: { name: 'site', label: 'Site (cloud ID)', pattern: '^[a-f0-9-]{36}$', example: '11223344-a1b2-3b33-c444-def123456789' },
  resourceFields: { project: { label: 'Project key', pattern: '^[A-Z][A-Z0-9]{1,9}$', example: 'OPS' } },
  auth: [atlassianOAuth(['read:jira-work', 'write:jira-work'])],
  credentialTest: ATLASSIAN_TEST,
  operations: [
  {
    id: 'jira.issues.search',
    label: 'Search issues (JQL)',
    risk: 'read',
    input: { jql: text(2_000, true) },
    request: { method: 'POST', path: '/ex/jira/{resource.site}/rest/api/3/search/jql', body: { jql: '{input.jql}', maxResults: 20, fields: ['summary', 'status', 'assignee', 'priority'] } },
    response: { fields: { issues: list('issues', { key: 'key', summary: 'fields.summary', status: 'fields.status.name', assignee: 'fields.assignee.displayName', priority: 'fields.priority.name' }) } },
    mock: mock({
      issues: [
        { key: 'OPS-311', fields: { summary: 'Rotate the orders database password', status: { name: 'In Progress' }, assignee: { displayName: 'Ada Lovelace' }, priority: { name: 'High' } } },
        { key: 'OPS-309', fields: { summary: 'Checkout latency alert', status: { name: 'To Do' }, assignee: null, priority: { name: 'Medium' } } },
      ],
    }),
  },
  {
    id: 'jira.issues.create',
    label: 'Create an issue',
    risk: 'write',
    input: { summary: text(255, true), issue_type: text(50) },
    request: { method: 'POST', path: '/ex/jira/{resource.site}/rest/api/3/issue', body: { fields: { project: { key: '{resource.project}' }, summary: '{input.summary}', issuetype: { name: '{input.issue_type|Task}' } } } },
    response: { fields: { key: 'key', id: 'id' } },
    mock: mock({ id: '10312', key: 'OPS-312' }, 201),
  },
  {
    id: 'jira.issues.comment',
    label: 'Comment on an issue',
    risk: 'write',
    input: { issue: text(32, true), text: text(5_000, true, true) },
    request: {
      method: 'POST',
      path: '/ex/jira/{resource.site}/rest/api/3/issue/{input.issue}/comment',
      body: { body: { type: 'doc', version: 1, content: [{ type: 'paragraph', content: [{ type: 'text', text: '{input.text}' }] }] } },
    },
    response: { fields: { id: 'id', created: 'created' } },
    mock: mock({ id: '20441', created: NOW }, 201),
  },
  {
    id: 'jira.issues.transition',
    label: 'Move an issue to another status',
    risk: 'write',
    input: { issue: text(32, true), transition_id: text(10, true) },
    request: { method: 'POST', path: '/ex/jira/{resource.site}/rest/api/3/issue/{input.issue}/transitions', body: { transition: { id: '{input.transition_id}' } } },
    response: { fields: { message: 'message' } },
    mock: mock({}, 204),
  },
  ],
};

const confluence: Def = {
  key: 'confluence',
  version: 1,
  name: 'Confluence',
  description: 'Read and write pages in Confluence Cloud.',
  catalog: { category: 'Project management', icon: 'file-text', availability: 'available', docsUrl: 'https://developer.atlassian.com/cloud/confluence/rest/v2/', tags: ['wiki', 'docs', 'atlassian'] },
  api: { baseUrl: 'https://api.atlassian.com', allowedHosts: ['api.atlassian.com', 'auth.atlassian.com'] },
  resource: { name: 'site', label: 'Site (cloud ID)', pattern: '^[a-f0-9-]{36}$', example: '11223344-a1b2-3b33-c444-def123456789' },
  resourceFields: { space: { label: 'Space ID', pattern: '^[0-9]{1,20}$', example: '98306' } },
  auth: [atlassianOAuth(['read:page:confluence', 'write:page:confluence'])],
  credentialTest: ATLASSIAN_TEST,
  operations: [
    {
      id: 'confluence.pages.list',
      label: 'List pages in a space',
      risk: 'read',
      request: { method: 'GET', path: '/ex/confluence/{resource.site}/wiki/api/v2/spaces/{resource.space}/pages', query: { limit: 25 } },
      response: { fields: { pages: list('results', { id: 'id', title: 'title', status: 'status' }, 25) } },
      mock: mock({ results: [{ id: '557060', title: 'Runbook: orders database', status: 'current' }, { id: '557061', title: 'Incident review 2026-11', status: 'current' }] }),
    },
    {
      id: 'confluence.pages.read',
      label: 'Read a page',
      risk: 'read',
      input: { page_id: text(20, true) },
      request: { method: 'GET', path: '/ex/confluence/{resource.site}/wiki/api/v2/pages/{input.page_id}', query: { 'body-format': 'storage' } },
      response: { fields: { id: 'id', title: 'title', body: { path: 'body.storage.value', maxLength: 20_000 }, version: 'version.number' } },
      mock: mock({ id: '557060', title: 'Runbook: orders database', body: { storage: { value: '<p>Rotate the password from Token Vault, then restart the pods.</p>' } }, version: { number: 7 } }),
    },
    {
      id: 'confluence.pages.create',
      label: 'Create a page',
      risk: 'write',
      input: { title: text(255, true), body: text(50_000, true, true) },
      request: { method: 'POST', path: '/ex/confluence/{resource.site}/wiki/api/v2/pages', body: { spaceId: '{resource.space}', status: 'current', title: '{input.title}', body: { representation: 'storage', value: '{input.body}' } } },
      response: { fields: { id: 'id', title: 'title' } },
      mock: mock({ id: '557062', title: 'Deploy notes' }),
    },
  ],
};

const linear: Def = {
  key: 'linear',
  version: 1,
  name: 'Linear',
  description: 'Issues for a Linear team (GraphQL API).',
  catalog: { category: 'Project management', icon: 'ticket', availability: 'available', docsUrl: 'https://developers.linear.app/docs/graphql/working-with-the-graphql-api', tags: ['issues'] },
  api: { baseUrl: 'https://api.linear.app', allowedHosts: ['api.linear.app'] },
  resource: { name: 'team', label: 'Team ID', pattern: '^[a-f0-9-]{36}$', example: '9cfb482a-81e3-4154-b5b9-2c805e70a02d' },
  auth: [{ id: 'API_KEY', label: 'Personal API key', kind: 'header', header: 'Authorization', secretPattern: '^lin_api_[A-Za-z0-9]{40}$', secretHint: 'Starts with lin_api_' }],
  credentialTest: { request: { method: 'POST', path: '/graphql', body: { query: '{ viewer { name } }' } }, response: { fields: { name: 'data.viewer.name' } }, mock: mock({ data: { viewer: { name: 'Deploy bot' } } }) },
  operations: [
    {
      id: 'linear.issues.list',
      label: 'List open issues',
      risk: 'read',
      request: {
        method: 'POST',
        path: '/graphql',
        body: { query: 'query($team: String!) { team(id: $team) { issues(first: 20, filter: { state: { type: { nin: ["completed", "canceled"] } } }) { nodes { identifier title priority state { name } } } } }', variables: { team: '{resource.team}' } },
      },
      response: { fields: { issues: list('data.team.issues.nodes', { id: 'identifier', title: 'title', priority: 'priority', state: 'state.name' }) } },
      mock: mock({ data: { team: { issues: { nodes: [{ identifier: 'ENG-88', title: 'Flaky checkout test', priority: 2, state: { name: 'In Progress' } }] } } } }),
    },
    {
      id: 'linear.issues.create',
      label: 'Create an issue',
      risk: 'write',
      input: { title: text(255, true), description: text(10_000, false, true) },
      request: {
        method: 'POST',
        path: '/graphql',
        body: {
          query: 'mutation($team: String!, $title: String!, $description: String) { issueCreate(input: { teamId: $team, title: $title, description: $description }) { success issue { identifier url } } }',
          variables: { team: '{resource.team}', title: '{input.title}', description: '{input.description}' },
        },
      },
      response: { fields: { success: 'data.issueCreate.success', id: 'data.issueCreate.issue.identifier', url: 'data.issueCreate.issue.url' } },
      mock: mock({ data: { issueCreate: { success: true, issue: { identifier: 'ENG-89', url: 'https://linear.app/acme/issue/ENG-89' } } } }),
    },
  ],
};

const asana: Def = {
  key: 'asana',
  version: 1,
  name: 'Asana',
  description: 'Tasks in an Asana project.',
  catalog: { category: 'Project management', icon: 'briefcase', availability: 'available', docsUrl: 'https://developers.asana.com/reference/rest-api-reference', tags: ['tasks'] },
  api: { baseUrl: 'https://app.asana.com/api/1.0', allowedHosts: ['app.asana.com'] },
  resource: { name: 'project', label: 'Project ID', pattern: '^[0-9]{1,20}$', example: '1204567890123456' },
  auth: [{ id: 'ACCESS_TOKEN', label: 'Personal access token', kind: 'bearer', secretPattern: '^[0-9]/[0-9]+(:[A-Za-z0-9]+)?$|^\\S{30,}$' }],
  credentialTest: { request: { method: 'GET', path: '/users/me' }, response: { fields: { name: 'data.name' } }, mock: mock({ data: { name: 'Deploy bot' } }) },
  operations: [
    {
      id: 'asana.tasks.list',
      label: 'List tasks',
      risk: 'read',
      request: { method: 'GET', path: '/projects/{resource.project}/tasks', query: { opt_fields: 'name,completed,due_on,assignee.name', limit: 50 } },
      response: { fields: { tasks: list('data', { id: 'gid', name: 'name', completed: 'completed', due_on: 'due_on', assignee: 'assignee.name' }, 50) } },
      mock: mock({ data: [{ gid: '1205001', name: 'Prepare launch checklist', completed: false, due_on: '2026-12-20', assignee: { name: 'Ada Lovelace' } }] }),
    },
    {
      id: 'asana.tasks.create',
      label: 'Create a task',
      risk: 'write',
      input: { name: text(1_024, true), notes: text(10_000, false, true), due_on: text(10) },
      request: { method: 'POST', path: '/tasks', body: { data: { projects: ['{resource.project}'], name: '{input.name}', notes: '{input.notes}', due_on: '{input.due_on}' } } },
      response: { fields: { id: 'data.gid', name: 'data.name', url: 'data.permalink_url' } },
      mock: mock({ data: { gid: '1205002', name: 'Created through Token Vault', permalink_url: 'https://app.asana.com/0/1204567890123456/1205002' } }, 201),
    },
  ],
};

const clickup: Def = {
  key: 'clickup',
  version: 1,
  name: 'ClickUp',
  description: 'Tasks in a ClickUp list.',
  catalog: { category: 'Project management', icon: 'briefcase', availability: 'available', docsUrl: 'https://clickup.com/api/', tags: ['tasks'] },
  api: { baseUrl: 'https://api.clickup.com/api/v2', allowedHosts: ['api.clickup.com'] },
  resource: { name: 'list', label: 'List ID', pattern: '^[0-9]{1,20}$', example: '901204775' },
  auth: [{ id: 'API_TOKEN', label: 'Personal API token', kind: 'header', header: 'Authorization', secretPattern: '^pk_[0-9]+_[A-Z0-9]{32}$', secretHint: 'Starts with pk_' }],
  credentialTest: { request: { method: 'GET', path: '/user' }, response: { fields: { username: 'user.username' } }, mock: mock({ user: { username: 'deploy-bot' } }) },
  operations: [
    {
      id: 'clickup.tasks.list',
      label: 'List tasks',
      risk: 'read',
      request: { method: 'GET', path: '/list/{resource.list}/task', query: { archived: false } },
      response: { fields: { tasks: list('tasks', { id: 'id', name: 'name', status: 'status.status', url: 'url' }) } },
      mock: mock({ tasks: [{ id: '86b1x2', name: 'Update the pricing page', status: { status: 'in progress' }, url: 'https://app.clickup.com/t/86b1x2' }] }),
    },
    {
      id: 'clickup.tasks.create',
      label: 'Create a task',
      risk: 'write',
      input: { name: text(500, true), description: text(10_000, false, true) },
      request: { method: 'POST', path: '/list/{resource.list}/task', body: { name: '{input.name}', description: '{input.description}' } },
      response: { fields: { id: 'id', name: 'name', url: 'url' } },
      mock: mock({ id: '86b1x3', name: 'Created through Token Vault', url: 'https://app.clickup.com/t/86b1x3' }),
    },
  ],
};

const monday: Def = {
  key: 'monday',
  version: 1,
  name: 'monday.com',
  description: 'Items on a monday.com board (GraphQL API).',
  catalog: { category: 'Project management', icon: 'briefcase', availability: 'available', docsUrl: 'https://developer.monday.com/api-reference/', tags: ['boards', 'tasks'] },
  api: { baseUrl: 'https://api.monday.com/v2', allowedHosts: ['api.monday.com'], headers: { 'API-Version': '2024-10' } },
  resource: { name: 'board', label: 'Board ID', pattern: '^[0-9]{1,20}$', example: '1234567890' },
  auth: [{ id: 'API_TOKEN', label: 'API token', kind: 'header', header: 'Authorization', secretPattern: '^\\S{40,}$' }],
  credentialTest: { request: { method: 'POST', path: '/', body: { query: '{ me { name } }' } }, response: { fields: { name: 'data.me.name' } }, mock: mock({ data: { me: { name: 'Deploy bot' } } }) },
  operations: [
    {
      id: 'monday.items.list',
      label: 'List items',
      risk: 'read',
      request: { method: 'POST', path: '/', body: { query: 'query($board: [ID!]) { boards(ids: $board) { items_page(limit: 25) { items { id name state } } } }', variables: { board: ['{resource.board}'] } } },
      response: { fields: { items: list('data.boards.0.items_page.items', { id: 'id', name: 'name', state: 'state' }, 25) } },
      mock: mock({ data: { boards: [{ items_page: { items: [{ id: '4401', name: 'Q1 campaign brief', state: 'active' }] } }] } }),
    },
    {
      id: 'monday.items.create',
      label: 'Create an item',
      risk: 'write',
      input: { name: text(255, true) },
      request: { method: 'POST', path: '/', body: { query: 'mutation($board: ID!, $name: String!) { create_item(board_id: $board, item_name: $name) { id name } }', variables: { board: '{resource.board}', name: '{input.name}' } } },
      response: { fields: { id: 'data.create_item.id', name: 'data.create_item.name' } },
      mock: mock({ data: { create_item: { id: '4402', name: 'Created through Token Vault' } } }),
    },
  ],
};

const todoist: Def = {
  key: 'todoist',
  version: 1,
  name: 'Todoist',
  description: 'Tasks in a Todoist project.',
  catalog: { category: 'Project management', icon: 'briefcase', availability: 'available', docsUrl: 'https://developer.todoist.com/rest/v2/', tags: ['tasks', 'personal'] },
  api: { baseUrl: 'https://api.todoist.com/rest/v2', allowedHosts: ['api.todoist.com'] },
  resource: { name: 'project', label: 'Project ID', pattern: '^[0-9A-Za-z]{1,30}$', example: '2203306141' },
  auth: [{ id: 'API_TOKEN', label: 'API token', kind: 'bearer', secretPattern: '^[a-f0-9]{40}$' }],
  credentialTest: { request: { method: 'GET', path: '/projects' }, response: { fields: { id: 'id', name: 'name' }, limit: 1 }, mock: mock([{ id: '2203306141', name: 'Inbox' }]) },
  operations: [
    {
      id: 'todoist.tasks.list',
      label: 'List tasks',
      risk: 'read',
      request: { method: 'GET', path: '/tasks', query: { project_id: '{resource.project}' } },
      response: { fields: { id: 'id', content: 'content', due: 'due.date', priority: 'priority' }, limit: 50 },
      mock: mock([{ id: '7025', content: 'Review the access report', due: { date: '2026-12-18' }, priority: 3 }]),
    },
    {
      id: 'todoist.tasks.create',
      label: 'Add a task',
      risk: 'write',
      input: { content: text(500, true), due_string: text(100) },
      request: { method: 'POST', path: '/tasks', body: { project_id: '{resource.project}', content: '{input.content}', due_string: '{input.due_string}' } },
      response: { fields: { id: 'id', content: 'content', url: 'url' } },
      mock: mock({ id: '7026', content: 'Created through Token Vault', url: 'https://todoist.com/showTask?id=7026' }),
    },
  ],
};

const notion: Def = {
  key: 'notion',
  version: 1,
  name: 'Notion',
  description: 'Query databases and add pages.',
  catalog: { category: 'Project management', icon: 'file-text', availability: 'available', docsUrl: 'https://developers.notion.com/reference/intro', tags: ['wiki', 'docs', 'database'] },
  api: { baseUrl: 'https://api.notion.com/v1', allowedHosts: ['api.notion.com'], headers: { 'Notion-Version': '2022-06-28' } },
  resource: { name: 'database', label: 'Database ID', pattern: '^[a-f0-9]{32}$|^[a-f0-9-]{36}$', example: '668d797c76fa49349b05ad288df2d136' },
  auth: [{ id: 'INTEGRATION_TOKEN', label: 'Internal integration secret', kind: 'bearer', secretPattern: '^(secret_|ntn_)[A-Za-z0-9]{30,}$', secretHint: 'Starts with secret_ or ntn_' }],
  credentialTest: { request: { method: 'GET', path: '/users/me' }, response: { fields: { name: 'name', type: 'type' } }, mock: mock({ name: 'Token Vault', type: 'bot' }) },
  operations: [
    {
      id: 'notion.databases.query',
      label: 'Query a database',
      risk: 'read',
      request: { method: 'POST', path: '/databases/{resource.database}/query', body: { page_size: 25 } },
      response: { fields: { pages: list('results', { id: 'id', url: 'url', title: 'properties.Name.title.0.plain_text', last_edited: 'last_edited_time' }, 25) } },
      mock: mock({ results: [{ id: 'a1b2', url: 'https://www.notion.so/a1b2', properties: { Name: { title: [{ plain_text: 'Customer onboarding checklist' }] } }, last_edited_time: NOW }] }),
    },
    {
      id: 'notion.pages.create',
      label: 'Add a page to a database',
      risk: 'write',
      input: { title: text(2_000, true) },
      request: { method: 'POST', path: '/pages', body: { parent: { database_id: '{resource.database}' }, properties: { Name: { title: [{ text: { content: '{input.title}' } }] } } } },
      response: { fields: { id: 'id', url: 'url' } },
      mock: mock({ id: 'c3d4', url: 'https://www.notion.so/c3d4' }),
    },
  ],
};

const airtable: Def = {
  key: 'airtable',
  version: 1,
  name: 'Airtable',
  description: 'Records in an Airtable base.',
  catalog: { category: 'Project management', icon: 'database', availability: 'available', docsUrl: 'https://airtable.com/developers/web/api/introduction', tags: ['database', 'spreadsheet'] },
  api: { baseUrl: 'https://api.airtable.com/v0', allowedHosts: ['api.airtable.com'] },
  resource: { name: 'table', label: 'Table (base/table)', pattern: '^app[A-Za-z0-9]{14}/[A-Za-z0-9 _-]{1,100}$', example: 'appX1y2Z3a4B5c6D7/Leads' },
  auth: [{ id: 'ACCESS_TOKEN', label: 'Personal access token', kind: 'bearer', secretPattern: '^pat[A-Za-z0-9.]{30,}$', secretHint: 'Starts with pat' }],
  credentialTest: { request: { method: 'GET', path: '/meta/whoami' }, response: { fields: { id: 'id' } }, mock: mock({ id: 'usrDeployBot0001' }) },
  operations: [
    {
      id: 'airtable.records.list',
      label: 'List records',
      risk: 'read',
      request: { method: 'GET', path: '/{resource.table}', query: { pageSize: 25 } },
      response: { fields: { records: list('records', { id: 'id', fields: 'fields', created: 'createdTime' }, 25) } },
      mock: mock({ records: [{ id: 'rec01', fields: { Name: 'Globex', Stage: 'Proposal' }, createdTime: NOW }] }),
    },
    {
      id: 'airtable.records.create',
      label: 'Create a record',
      risk: 'write',
      input: { name: text(500, true), notes: text(10_000, false, true) },
      request: { method: 'POST', path: '/{resource.table}', body: { fields: { Name: '{input.name}', Notes: '{input.notes}' } } },
      response: { fields: { id: 'id', created: 'createdTime' } },
      mock: mock({ id: 'rec02', createdTime: NOW }),
    },
  ],
};

// ---------------------------------------------------------------- Monitoring & incidents

const pagerduty: Def = {
  key: 'pagerduty',
  version: 1,
  name: 'PagerDuty',
  description: 'Open incidents, services and on-call (read only: PagerDuty requires a per-user From header on writes).',
  catalog: { category: 'Monitoring & incidents', icon: 'bar-chart', availability: 'available', docsUrl: 'https://developer.pagerduty.com/api-reference/', tags: ['incidents', 'on-call'] },
  api: { baseUrl: 'https://api.pagerduty.com', allowedHosts: ['api.pagerduty.com'], headers: { Accept: 'application/vnd.pagerduty+json;version=2' } },
  resource: { name: 'service', label: 'Service ID', pattern: '^P[A-Z0-9]{6}$', example: 'PIJ90N7' },
  auth: [{ id: 'API_KEY', label: 'REST API key', kind: 'header', header: 'Authorization', prefix: 'Token token=', secretPattern: '^[A-Za-z0-9_+-]{20}$', secretHint: '20 characters' }],
  credentialTest: { request: { method: 'GET', path: '/abilities' }, response: { fields: { abilities: 'abilities' } }, mock: mock({ abilities: ['teams', 'urgencies'] }) },
  operations: [
    {
      id: 'pagerduty.incidents.list',
      label: 'List open incidents',
      risk: 'read',
      request: { method: 'GET', path: '/incidents', query: { 'service_ids[]': '{resource.service}', 'statuses[]': 'triggered', limit: 20 } },
      response: { fields: { incidents: list('incidents', { id: 'id', number: 'incident_number', title: 'title', status: 'status', urgency: 'urgency', created_at: 'created_at' }) } },
      mock: mock({ incidents: [{ id: 'Q1R2S3', incident_number: 1207, title: 'Checkout error rate above 5%', status: 'triggered', urgency: 'high', created_at: NOW }] }),
    },
    {
      id: 'pagerduty.services.read',
      label: 'Read a service',
      risk: 'read',
      request: { method: 'GET', path: '/services/{resource.service}' },
      response: { fields: { id: 'service.id', name: 'service.name', status: 'service.status', policy: 'service.escalation_policy.summary' } },
      mock: mock({ service: { id: 'PIJ90N7', name: 'Checkout API', status: 'critical', escalation_policy: { summary: 'Payments on-call' } } }),
    },
    {
      id: 'pagerduty.oncalls.list',
      label: 'See who is on call',
      risk: 'read',
      requiresResource: false,
      request: { method: 'GET', path: '/oncalls', query: { limit: 25 } },
      response: { fields: { oncalls: list('oncalls', { user: 'user.summary', policy: 'escalation_policy.summary', level: 'escalation_level', until: 'end' }, 25) } },
      mock: mock({ oncalls: [{ user: { summary: 'Grace Hopper' }, escalation_policy: { summary: 'Payments on-call' }, escalation_level: 1, end: '2026-12-18T09:00:00Z' }] }),
    },
  ],
};

const datadog: Def = {
  key: 'datadog',
  version: 1,
  name: 'Datadog',
  description: 'Post events and check API access.',
  catalog: { category: 'Monitoring & incidents', icon: 'bar-chart', availability: 'available', docsUrl: 'https://docs.datadoghq.com/api/latest/', tags: ['monitoring', 'events'] },
  api: { baseUrl: 'https://api.datadoghq.com/api', allowedHosts: ['api.datadoghq.com'] },
  resource: { name: 'service', label: 'Service tag', pattern: '^[a-z0-9_.-]{1,100}$', example: 'orders-api' },
  auth: [{ id: 'API_KEY', label: 'API key', kind: 'header', header: 'DD-API-KEY', secretPattern: '^[a-f0-9]{32}$', secretHint: '32 hexadecimal characters' }],
  credentialTest: { request: { method: 'GET', path: '/v1/validate' }, response: { fields: { valid: 'valid' } }, mock: mock({ valid: true }) },
  operations: [
    {
      id: 'datadog.events.create',
      label: 'Post an event',
      risk: 'write',
      input: { title: text(500, true), text: text(4_000, false, true), alert_type: text(10) },
      request: { method: 'POST', path: '/v1/events', body: { title: '{input.title}', text: '{input.text}', alert_type: '{input.alert_type|info}', tags: ['service:{resource.service}', 'source:token-vault'] } },
      response: { fields: { status: 'status', id: 'event.id', url: 'event.url' } },
      mock: mock({ status: 'ok', event: { id: 7340012, url: 'https://app.datadoghq.com/event/event?id=7340012' } }, 202),
    },
  ],
};

// ---------------------------------------------------------------- Communication

const discord: Def = {
  key: 'discord',
  version: 1,
  name: 'Discord',
  description: 'Post and read messages in a channel as a bot.',
  catalog: { category: 'Communication', icon: 'message-square', availability: 'available', docsUrl: 'https://discord.com/developers/docs/reference', tags: ['community', 'messages'] },
  api: { baseUrl: 'https://discord.com/api/v10', allowedHosts: ['discord.com'] },
  resource: { name: 'channel', label: 'Channel ID', pattern: '^[0-9]{17,20}$', example: '1101234567890123456' },
  auth: [{ id: 'BOT_TOKEN', label: 'Bot token', kind: 'header', header: 'Authorization', prefix: 'Bot ', secretPattern: '^[A-Za-z0-9_.-]{50,}$' }],
  credentialTest: { request: { method: 'GET', path: '/users/@me' }, response: { fields: { username: 'username', bot: 'bot' } }, mock: mock({ username: 'token-vault', bot: true }) },
  operations: [
    {
      id: 'discord.messages.list',
      label: 'Read recent messages',
      risk: 'read',
      request: { method: 'GET', path: '/channels/{resource.channel}/messages', query: { limit: 20 } },
      response: { fields: { id: 'id', author: 'author.username', content: { path: 'content', maxLength: 2_000 }, timestamp: 'timestamp' }, limit: 20 },
      mock: mock([{ id: '1180001', author: { username: 'grace' }, content: 'Is the 1.6 release out?', timestamp: NOW }]),
    },
    {
      id: 'discord.messages.post',
      label: 'Post a message',
      risk: 'write',
      input: { content: text(2_000, true, true) },
      request: { method: 'POST', path: '/channels/{resource.channel}/messages', body: { content: '{input.content}', allowed_mentions: { parse: [] } } },
      response: { fields: { id: 'id', timestamp: 'timestamp' } },
      mock: mock({ id: '1180002', timestamp: NOW }),
    },
  ],
};

const microsoftTeams: Def = {
  key: 'microsoft-teams',
  version: 1,
  name: 'Microsoft Teams',
  description: 'Read and post channel messages through Microsoft Graph.',
  catalog: { category: 'Communication', icon: 'users', availability: 'available', docsUrl: 'https://learn.microsoft.com/en-us/graph/api/resources/teams-api-overview', tags: ['messages', 'microsoft 365'] },
  api: { baseUrl: 'https://graph.microsoft.com/v1.0', allowedHosts: ['graph.microsoft.com', 'login.microsoftonline.com'] },
  resource: { name: 'team', label: 'Team ID', pattern: '^[a-f0-9-]{36}$', example: 'fbe2bf47-16c8-47cf-b4a5-4b9b187c508b' },
  resourceFields: { channel: { label: 'Channel ID', pattern: '^19:[A-Za-z0-9_.-]{10,80}@thread\\.(tacv2|skype)$', example: '19:4a95f7d8db4c4e7fae857bcebe0623e6@thread.tacv2' } },
  auth: [
    {
      id: 'OAUTH',
      label: 'Sign in with Microsoft',
      kind: 'oauth2',
      oauth: { authorizeUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize', tokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token', scopes: ['ChannelMessage.Read.All', 'ChannelMessage.Send', 'offline_access'] },
    },
  ],
  credentialTest: { request: { method: 'GET', path: '/me' }, response: { fields: { name: 'displayName', email: 'mail' } }, mock: mock({ displayName: 'Ada Lovelace', mail: 'ada@acme.example' }) },
  operations: [
  {
    id: 'microsoft-teams.messages.list',
    label: 'Read recent messages',
    risk: 'read',
    request: { method: 'GET', path: '/teams/{resource.team}/channels/{resource.channel}/messages', query: { $top: 20 } },
    response: { fields: { messages: list('value', { id: 'id', from: 'from.user.displayName', body: 'body.content', created: 'createdDateTime' }) } },
    mock: mock({ value: [{ id: '1616990032035', from: { user: { displayName: 'Grace Hopper' } }, body: { content: 'Deploy window opens at 14:00.' }, createdDateTime: NOW }] }),
  },
  {
    id: 'microsoft-teams.messages.post',
    label: 'Post a message',
    risk: 'write',
    input: { text: text(4_000, true, true) },
    request: { method: 'POST', path: '/teams/{resource.team}/channels/{resource.channel}/messages', body: { body: { contentType: 'text', content: '{input.text}' } } },
    response: { fields: { id: 'id', url: 'webUrl' } },
    mock: mock({ id: '1616990032036', webUrl: 'https://teams.microsoft.com/l/message/19:4a95f7d8@thread.tacv2/1616990032036' }, 201),
  },
  ],
};

const zoom: Def = {
  key: 'zoom',
  version: 1,
  name: 'Zoom',
  description: 'Schedule and list meetings for a user.',
  catalog: { category: 'Communication', icon: 'calendar', availability: 'available', docsUrl: 'https://developers.zoom.us/docs/api/', tags: ['meetings', 'video'] },
  api: { baseUrl: 'https://api.zoom.us/v2', allowedHosts: ['api.zoom.us', 'zoom.us'] },
  resource: { name: 'user', label: 'User (ID or email, or "me")', pattern: '^(me|[A-Za-z0-9_-]{10,40}|[^@\\s]{1,64}@[^@\\s]{1,190})$', example: 'me' },
  auth: [{ id: 'OAUTH', label: 'Sign in with Zoom', kind: 'oauth2', oauth: { authorizeUrl: 'https://zoom.us/oauth/authorize', tokenUrl: 'https://zoom.us/oauth/token', scopes: ['meeting:read:list_meetings', 'meeting:write:meeting'], clientAuth: 'basic' } }],
  credentialTest: { request: { method: 'GET', path: '/users/me' }, response: { fields: { email: 'email' } }, mock: mock({ email: 'ada@acme.example' }) },
  operations: [
    {
      id: 'zoom.meetings.list',
      label: 'List upcoming meetings',
      risk: 'read',
      request: { method: 'GET', path: '/users/{resource.user}/meetings', query: { type: 'upcoming', page_size: 30 } },
      response: { fields: { meetings: list('meetings', { id: 'id', topic: 'topic', start_time: 'start_time', duration: 'duration' }, 30) } },
      mock: mock({ meetings: [{ id: 85746065432, topic: 'Incident review', start_time: '2026-12-17T15:00:00Z', duration: 30 }] }),
    },
    {
      id: 'zoom.meetings.create',
      label: 'Schedule a meeting',
      risk: 'write',
      input: { topic: text(200, true), start_time: text(30, true), duration: { type: 'number' } },
      request: { method: 'POST', path: '/users/{resource.user}/meetings', body: { topic: '{input.topic}', type: 2, start_time: '{input.start_time}', duration: '{input.duration}' } },
      response: { fields: { id: 'id', join_url: 'join_url', start_time: 'start_time' } },
      mock: mock({ id: 85746065433, join_url: 'https://zoom.us/j/85746065433', start_time: '2026-12-18T10:00:00Z' }, 201),
    },
  ],
};

/** Built rather than written out: a literal in the shape of a real Account SID trips secret scanners. */
const TWILIO_EXAMPLE_SID = `AC${'0'.repeat(32)}`;

const twilio: Def = {
  key: 'twilio',
  version: 1,
  name: 'Twilio',
  description: 'Read SMS history and account usage (sending needs form-encoded requests, not supported yet).',
  catalog: { category: 'Communication', icon: 'message-square', availability: 'available', docsUrl: 'https://www.twilio.com/docs/usage/api', tags: ['sms', 'voice'] },
  api: { baseUrl: 'https://api.twilio.com/2010-04-01', allowedHosts: ['api.twilio.com'] },
  resource: { name: 'account', label: 'Account SID', pattern: '^AC[a-f0-9]{32}$', example: TWILIO_EXAMPLE_SID },
  auth: [{ id: 'AUTH_TOKEN', label: 'Account SID and auth token', kind: 'basic', secretPattern: '^AC[a-f0-9]{32}:[a-f0-9]{32}$', secretHint: 'AccountSID:AuthToken' }],
  credentialTest: { request: { method: 'GET', path: '/Accounts.json' }, response: { fields: { accounts: { path: 'accounts', pluck: 'friendly_name' } } }, mock: mock({ accounts: [{ friendly_name: 'Acme production' }] }) },
  operations: [
    {
      id: 'twilio.messages.list',
      label: 'List recent messages',
      risk: 'read',
      request: { method: 'GET', path: '/Accounts/{resource.account}/Messages.json', query: { PageSize: 20 } },
      response: { fields: { messages: list('messages', { sid: 'sid', to: 'to', status: 'status', direction: 'direction', sent: 'date_sent' }) } },
      mock: mock({ messages: [{ sid: 'SM1f0e', to: '+15550100', status: 'delivered', direction: 'outbound-api', date_sent: 'Tue, 01 Dec 2026 09:00:00 +0000' }] }),
    },
    {
      id: 'twilio.usage.list',
      label: 'Read this month’s usage',
      risk: 'read',
      request: { method: 'GET', path: '/Accounts/{resource.account}/Usage/Records/ThisMonth.json' },
      response: { fields: { usage: list('usage_records', { category: 'category', count: 'count', price: 'price', unit: 'price_unit' }, 50) } },
      mock: mock({ usage_records: [{ category: 'sms', count: '1840', price: '13.80', price_unit: 'usd' }] }),
    },
  ],
};

const sendgrid: Def = {
  key: 'sendgrid',
  version: 1,
  name: 'SendGrid',
  description: 'Send transactional email.',
  catalog: { category: 'Email', icon: 'mail', availability: 'available', docsUrl: 'https://www.twilio.com/docs/sendgrid/api-reference', tags: ['email', 'transactional'] },
  api: { baseUrl: 'https://api.sendgrid.com/v3', allowedHosts: ['api.sendgrid.com'] },
  resource: { name: 'sender', label: 'Verified sender address', pattern: '^[^@\\s]{1,64}@[A-Za-z0-9.-]{1,190}\\.[A-Za-z]{2,}$', example: 'noreply@acme.example' },
  auth: [{ id: 'API_KEY', label: 'API key', kind: 'bearer', secretPattern: '^SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}$', secretHint: 'Starts with SG.' }],
  credentialTest: { request: { method: 'GET', path: '/scopes' }, response: { fields: { scopes: 'scopes' } }, mock: mock({ scopes: ['mail.send'] }) },
  operations: [
    {
      id: 'sendgrid.mail.send',
      label: 'Send an email',
      risk: 'write',
      input: { to: text(254, true), subject: text(255, true), text: text(50_000, true, true) },
      request: {
        method: 'POST',
        path: '/mail/send',
        body: { personalizations: [{ to: [{ email: '{input.to}' }] }], from: { email: '{resource.sender}' }, subject: '{input.subject}', content: [{ type: 'text/plain', value: '{input.text}' }] },
      },
      response: { fields: { accepted: { const: true } } },
      mock: mock({}, 202),
    },
  ],
};

const postmark: Def = {
  key: 'postmark',
  version: 1,
  name: 'Postmark',
  description: 'Send email and read delivery statistics.',
  catalog: { category: 'Email', icon: 'mail', availability: 'available', docsUrl: 'https://postmarkapp.com/developer', tags: ['email', 'transactional'] },
  api: { baseUrl: 'https://api.postmarkapp.com', allowedHosts: ['api.postmarkapp.com'], headers: { Accept: 'application/json' } },
  resource: { name: 'sender', label: 'Sender signature', pattern: '^[^@\\s]{1,64}@[A-Za-z0-9.-]{1,190}\\.[A-Za-z]{2,}$', example: 'billing@acme.example' },
  auth: [{ id: 'SERVER_TOKEN', label: 'Server API token', kind: 'header', header: 'X-Postmark-Server-Token', secretPattern: '^[a-f0-9-]{36}$' }],
  credentialTest: { request: { method: 'GET', path: '/server' }, response: { fields: { name: 'Name' } }, mock: mock({ Name: 'Acme transactional' }) },
  operations: [
    {
      id: 'postmark.email.send',
      label: 'Send an email',
      risk: 'write',
      input: { to: text(254, true), subject: text(255, true), text: text(50_000, true, true) },
      request: { method: 'POST', path: '/email', body: { From: '{resource.sender}', To: '{input.to}', Subject: '{input.subject}', TextBody: '{input.text}', MessageStream: 'outbound' } },
      response: { fields: { message_id: 'MessageID', submitted_at: 'SubmittedAt', error_code: 'ErrorCode' } },
      mock: mock({ MessageID: 'b7bc2f4a-e38e-4336-af7d-e6c392c2f817', SubmittedAt: NOW, ErrorCode: 0 }),
    },
    {
      id: 'postmark.stats.outbound',
      label: 'Read delivery statistics',
      risk: 'read',
      requiresResource: false,
      request: { method: 'GET', path: '/stats/outbound' },
      response: { fields: { sent: 'Sent', bounced: 'Bounced', bounce_rate: 'BounceRate', spam_complaints: 'SpamComplaints' } },
      mock: mock({ Sent: 12840, Bounced: 61, BounceRate: 0.475, SpamComplaints: 2 }),
    },
  ],
};

// ---------------------------------------------------------------- CRM & support, payments

const hubspot: Def = {
  key: 'hubspot',
  version: 1,
  name: 'HubSpot',
  description: 'Contacts and deals in the HubSpot CRM.',
  catalog: { category: 'CRM & support', icon: 'users', availability: 'available', docsUrl: 'https://developers.hubspot.com/docs/api/overview', tags: ['crm', 'sales', 'contacts'] },
  api: { baseUrl: 'https://api.hubapi.com', allowedHosts: ['api.hubapi.com'] },
  resource: { name: 'object', label: 'CRM object', pattern: '^(contacts|companies|deals|tickets)$', example: 'contacts' },
  auth: [{ id: 'PRIVATE_APP_TOKEN', label: 'Private app access token', kind: 'bearer', secretPattern: '^pat-[a-z0-9]{2,4}-[a-f0-9-]{36}$', secretHint: 'Starts with pat-' }],
  credentialTest: { request: { method: 'GET', path: '/account-info/v3/details' }, response: { fields: { portal_id: 'portalId' } }, mock: mock({ portalId: 62515 }) },
  operations: [
    {
      id: 'hubspot.records.search',
      label: 'Search records',
      risk: 'read',
      input: { query: text(200, true) },
      request: { method: 'POST', path: '/crm/v3/objects/{resource.object}/search', body: { query: '{input.query}', limit: 20 } },
      response: { fields: { total: 'total', records: list('results', { id: 'id', properties: 'properties', updated: 'updatedAt' }) } },
      mock: mock({ total: 1, results: [{ id: '51', properties: { email: 'ada@globex.example', firstname: 'Ada', lifecyclestage: 'lead' }, updatedAt: NOW }] }),
    },
    {
      id: 'hubspot.notes.create',
      label: 'Add a note',
      risk: 'write',
      requiresResource: false,
      input: { body: text(65_000, true, true), timestamp: { type: 'string', label: 'Time of the note (ISO 8601)', required: true, maxLength: 30 } },
      request: { method: 'POST', path: '/crm/v3/objects/notes', body: { properties: { hs_note_body: '{input.body}', hs_timestamp: '{input.timestamp}' } } },
      response: { fields: { id: 'id', created: 'createdAt' } },
      mock: mock({ id: '7701', createdAt: NOW }, 201),
    },
  ],
};

const intercom: Def = {
  key: 'intercom',
  version: 1,
  name: 'Intercom',
  description: 'Customer conversations: read and reply.',
  catalog: { category: 'CRM & support', icon: 'message-square', availability: 'available', docsUrl: 'https://developers.intercom.com/docs/references/rest-api/api.intercom.io/', tags: ['support', 'conversations'] },
  api: { baseUrl: 'https://api.intercom.io', allowedHosts: ['api.intercom.io'], headers: { 'Intercom-Version': '2.11', Accept: 'application/json' } },
  resource: { name: 'admin', label: 'Replying admin ID', pattern: '^[0-9]{1,15}$', example: '814860' },
  auth: [{ id: 'ACCESS_TOKEN', label: 'Access token', kind: 'bearer', secretPattern: '^\\S{40,}$' }],
  credentialTest: { request: { method: 'GET', path: '/me' }, response: { fields: { name: 'name', email: 'email' } }, mock: mock({ name: 'Support bot', email: 'support@acme.example' }) },
  operations: [
    {
      id: 'intercom.conversations.list',
      label: 'List conversations',
      risk: 'read',
      requiresResource: false,
      request: { method: 'GET', path: '/conversations', query: { per_page: 20 } },
      response: { fields: { conversations: list('conversations', { id: 'id', state: 'state', title: 'title', updated_at: 'updated_at' }) } },
      mock: mock({ conversations: [{ id: '1911149811', state: 'open', title: 'Refund for order 1043', updated_at: 1796000000 }] }),
    },
    {
      id: 'intercom.conversations.reply',
      label: 'Reply to a conversation',
      risk: 'write',
      input: { conversation_id: text(20, true), body: text(10_000, true, true) },
      request: { method: 'POST', path: '/conversations/{input.conversation_id}/reply', body: { message_type: 'comment', type: 'admin', admin_id: '{resource.admin}', body: '{input.body}' } },
      response: { fields: { id: 'id', state: 'state' } },
      mock: mock({ id: '1911149811', state: 'open' }),
    },
  ],
};

const stripe: Def = {
  key: 'stripe',
  version: 1,
  name: 'Stripe',
  description: 'Read customers, charges and balance (Stripe only accepts form-encoded writes, which are not supported yet).',
  catalog: { category: 'Payments', icon: 'credit-card', availability: 'available', docsUrl: 'https://docs.stripe.com/api', tags: ['payments', 'billing'] },
  api: { baseUrl: 'https://api.stripe.com/v1', allowedHosts: ['api.stripe.com'] },
  resource: { name: 'customer', label: 'Customer ID', pattern: '^cus_[A-Za-z0-9]{8,30}$', example: 'cus_NffrFeUfNV2Hib' },
  auth: [{ id: 'RESTRICTED_KEY', label: 'Restricted API key (read only)', kind: 'bearer', secretPattern: '^(rk|sk)_(test|live)_[A-Za-z0-9]{20,}$', secretHint: 'Starts with rk_live_ or rk_test_' }],
  credentialTest: { request: { method: 'GET', path: '/balance' }, response: { fields: { livemode: 'livemode' } }, mock: mock({ livemode: false }) },
  operations: [
    {
      id: 'stripe.customers.read',
      label: 'Read a customer',
      risk: 'read',
      request: { method: 'GET', path: '/customers/{resource.customer}' },
      response: { fields: { id: 'id', name: 'name', email: 'email', delinquent: 'delinquent', currency: 'currency' } },
      mock: mock({ id: 'cus_NffrFeUfNV2Hib', name: 'Globex Ltd', email: 'billing@globex.example', delinquent: false, currency: 'usd' }),
    },
    {
      id: 'stripe.charges.list',
      label: 'List a customer’s charges',
      risk: 'read',
      request: { method: 'GET', path: '/charges', query: { customer: '{resource.customer}', limit: 10 } },
      response: { fields: { charges: list('data', { id: 'id', amount: 'amount', currency: 'currency', status: 'status', refunded: 'refunded', created: 'created' }, 10) } },
      mock: mock({ data: [{ id: 'ch_3MmlLr', amount: 4900, currency: 'usd', status: 'succeeded', refunded: false, created: 1796000000 }] }),
    },
    {
      id: 'stripe.balance.read',
      label: 'Read the account balance',
      risk: 'read',
      requiresResource: false,
      request: { method: 'GET', path: '/balance' },
      response: { fields: { available: list('available', { amount: 'amount', currency: 'currency' }, 10), pending: list('pending', { amount: 'amount', currency: 'currency' }, 10) } },
      mock: mock({ available: [{ amount: 1284000, currency: 'usd' }], pending: [{ amount: 98000, currency: 'usd' }] }),
    },
  ],
};

// ---------------------------------------------------------------- Files & design

const box: Def = {
  key: 'box',
  version: 1,
  name: 'Box',
  description: 'Files and folders in Box.',
  catalog: { category: 'Files & design', icon: 'file-text', availability: 'available', docsUrl: 'https://developer.box.com/reference/', tags: ['files', 'storage'] },
  api: { baseUrl: 'https://api.box.com/2.0', allowedHosts: ['api.box.com'] },
  resource: { name: 'folder', label: 'Folder ID', pattern: '^[0-9]{1,20}$', example: '0' },
  auth: [{ id: 'OAUTH', label: 'Sign in with Box', kind: 'oauth2', oauth: { authorizeUrl: 'https://account.box.com/api/oauth2/authorize', tokenUrl: 'https://api.box.com/oauth2/token', scopes: [] } }],
  credentialTest: { request: { method: 'GET', path: '/users/me' }, response: { fields: { login: 'login' } }, mock: mock({ login: 'ada@acme.example' }) },
  operations: [
    {
      id: 'box.folders.list',
      label: 'List a folder',
      risk: 'read',
      request: { method: 'GET', path: '/folders/{resource.folder}/items', query: { limit: 50, fields: 'id,type,name,modified_at' } },
      response: { fields: { total: 'total_count', entries: list('entries', { id: 'id', type: 'type', name: 'name', modified_at: 'modified_at' }, 50) } },
      mock: mock({ total_count: 2, entries: [{ id: '12345', type: 'file', name: 'Contract - Globex.pdf', modified_at: NOW }, { id: '12346', type: 'folder', name: 'Invoices', modified_at: NOW }] }),
    },
    {
      id: 'box.folders.create',
      label: 'Create a subfolder',
      risk: 'write',
      input: { name: text(255, true) },
      request: { method: 'POST', path: '/folders', body: { name: '{input.name}', parent: { id: '{resource.folder}' } } },
      response: { fields: { id: 'id', name: 'name' } },
      mock: mock({ id: '12347', name: 'Q4 reports' }, 201),
    },
  ],
};

const dropbox: Def = {
  key: 'dropbox',
  version: 1,
  name: 'Dropbox',
  description: 'List and organize files in a Dropbox folder.',
  catalog: { category: 'Files & design', icon: 'file-text', availability: 'available', docsUrl: 'https://www.dropbox.com/developers/documentation/http/documentation', tags: ['files', 'storage'] },
  api: { baseUrl: 'https://api.dropboxapi.com/2', allowedHosts: ['api.dropboxapi.com'] },
  resource: { name: 'folder', label: 'Folder path', pattern: '^/[^\\x00-\\x1f]{0,500}$', example: '/Shared/Finance' },
  auth: [
    { id: 'ACCESS_TOKEN', label: 'Access token', kind: 'bearer', secretPattern: '^sl\\.[A-Za-z0-9_-]{50,}$', secretHint: 'Starts with sl.' },
    { id: 'OAUTH', label: 'Sign in with Dropbox', kind: 'oauth2', oauth: { authorizeUrl: 'https://www.dropbox.com/oauth2/authorize', tokenUrl: 'https://api.dropboxapi.com/oauth2/token', scopes: ['files.metadata.read', 'files.content.write'], authorizeParams: { token_access_type: 'offline' } } },
  ],
  credentialTest: { request: { method: 'POST', path: '/users/get_current_account' }, response: { fields: { email: 'email' } }, mock: mock({ email: 'ada@acme.example' }) },
  operations: [
    {
      id: 'dropbox.files.list',
      label: 'List a folder',
      risk: 'read',
      request: { method: 'POST', path: '/files/list_folder', body: { path: '{resource.folder}', limit: 50 } },
      response: { fields: { entries: list('entries', { type: '.tag', name: 'name', path: 'path_display', modified: 'server_modified' }, 50) } },
      mock: mock({ entries: [{ '.tag': 'file', name: 'Budget 2027.xlsx', path_display: '/Shared/Finance/Budget 2027.xlsx', server_modified: NOW }] }),
    },
    {
      id: 'dropbox.folders.create',
      label: 'Create a subfolder',
      risk: 'write',
      input: { name: text(255, true) },
      request: { method: 'POST', path: '/files/create_folder_v2', body: { path: '{resource.folder}/{input.name}', autorename: false } },
      response: { fields: { name: 'metadata.name', path: 'metadata.path_display' } },
      mock: mock({ metadata: { name: 'Q4', path_display: '/Shared/Finance/Q4' } }),
    },
  ],
};

const figma: Def = {
  key: 'figma',
  version: 1,
  name: 'Figma',
  description: 'Read design files and comment on them.',
  catalog: { category: 'Files & design', icon: 'file-text', availability: 'available', docsUrl: 'https://www.figma.com/developers/api', tags: ['design'] },
  api: { baseUrl: 'https://api.figma.com/v1', allowedHosts: ['api.figma.com'] },
  resource: { name: 'file', label: 'File key', pattern: '^[A-Za-z0-9]{10,40}$', example: 'hEaRtAvQ1pXn2y8cB4kW' },
  auth: [{ id: 'ACCESS_TOKEN', label: 'Personal access token', kind: 'header', header: 'X-Figma-Token', secretPattern: '^figd_[A-Za-z0-9_-]{30,}$', secretHint: 'Starts with figd_' }],
  credentialTest: { request: { method: 'GET', path: '/me' }, response: { fields: { handle: 'handle' } }, mock: mock({ handle: 'Ada Lovelace' }) },
  operations: [
    {
      id: 'figma.files.read',
      label: 'Read file details',
      risk: 'read',
      request: { method: 'GET', path: '/files/{resource.file}', query: { depth: 1 } },
      response: { fields: { name: 'name', last_modified: 'lastModified', version: 'version', pages: { path: 'document.children', pluck: 'name' } } },
      mock: mock({ name: 'Checkout redesign', lastModified: NOW, version: '4890211', document: { children: [{ name: 'Cover' }, { name: 'Flows' }, { name: 'Components' }] } }),
    },
    {
      id: 'figma.comments.list',
      label: 'List comments',
      risk: 'read',
      request: { method: 'GET', path: '/files/{resource.file}/comments' },
      response: { fields: { comments: list('comments', { id: 'id', author: 'user.handle', message: 'message', resolved_at: 'resolved_at' }) } },
      mock: mock({ comments: [{ id: '880', user: { handle: 'Grace Hopper' }, message: 'Can the total move above the fold?', resolved_at: null }] }),
    },
    {
      id: 'figma.comments.create',
      label: 'Add a comment',
      risk: 'write',
      input: { message: text(5_000, true, true) },
      request: { method: 'POST', path: '/files/{resource.file}/comments', body: { message: '{input.message}' } },
      response: { fields: { id: 'id', created_at: 'created_at' } },
      mock: mock({ id: '881', created_at: NOW }),
    },
  ],
};

/** The thirty applications, in catalog order. */
export const SAAS_DEFINITIONS: Def[] = [
  // Developer tools, cloud and hosting
  gitlab,
  bitbucket,
  vercel,
  netlify,
  cloudflare,
  digitalocean,
  // Project management
  jira,
  confluence,
  linear,
  asana,
  clickup,
  monday,
  todoist,
  notion,
  airtable,
  // Monitoring and incidents
  sentry,
  pagerduty,
  datadog,
  // Communication and email
  discord,
  microsoftTeams,
  zoom,
  twilio,
  sendgrid,
  postmark,
  // CRM, support and payments
  hubspot,
  intercom,
  stripe,
  // Files and design
  box,
  dropbox,
  figma,
];
