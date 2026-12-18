import { asSystem, currentSourceIp, setScopeOrganization } from '../../databases/scope';
import { HttpError } from '../../lib/errors';
import { agentKeyHygiene, keyPolicyFor, recordKeyUse, upcomingKeyExpiry } from '../agentService/keyHygiene';
import { DEVELOPER_ACCESS_PREFIX, WORKLOAD_SESSION_PREFIX } from '@token-vault/shared';
import { resolveWorkloadSession } from '../workloadIdentityService/workloadIdentityService.service';
import { resolveDeveloperSession, type ResolvedDeveloperSession } from '../developerSignInService/developerSignInService.service';
import { z } from 'zod';
import {
  DECISION_CODES,
  type AccessMode,
  type AccessRequest,
  type HandedOffCredential,
  type ActingUser,
  type DelegationRef,
  type FilteringSummary,
  type TraceRef,
  MAX_SESSION_LABEL,
  SESSION_ID,
  formatTraceparent,
  parseTraceparent,
  applyResponseFilter,
  filterFingerprint,
  mergeFilters,
  type DecisionCheck,
  type AgentCapabilitiesBody,
  type AgentOperationsBody,
  type CredentialUseInfo,
  type ExecuteResponseBody,
  type MatchedRule,
} from '@token-vault/shared';
import { config } from '../../config';
import { getOperation, registry } from '../providerService/registry';
import { isCredentialRejection, reportCredentialRejected } from '../integrationService/credentialHealth';
import { parseAgentCredential, verifySecret } from '../../lib/crypto';
import { correlationId as newCorrelationId, nonce, requestId as newRequestId } from '../../lib/ids';
import { randomBytes } from 'node:crypto';
import { inputDigest, signDecisionToken } from '../../lib/decision-token';
import { transaction } from '../../databases/client';
import { agentRepo, approvalRepo, auditRepo, grantRepo, integrationRepo, orgRepo, policyRepo, userIssuerRepo, webhookRepo } from '../../store/repos';
import { USER_TOKEN_LIMITS, verifyUserToken } from '../../lib/user-token';
import { DELEGATION_TOKEN_PREFIX } from '../../lib/crypto';
import { delegationRepo } from '../../store/repos';
import { agentBody as delegationAgentBody, refOf, resolveDelegationToken, type DelegationContext } from '../delegationService/delegationService.service';
import { APPROVAL_LIMITS, announceRequested, approvalSummary, createPending, lookupApproval, requestDigest } from '../approvalService/approvalService.service';
import type { AgentRecord, GrantRecord, IntegrationRecord } from '../../store/types';
import { effectiveGrantStatus } from '../../store/views';
import { recordAccessRequest, recordEvent } from '../auditService/auditService.service';
import { CHECK_NAMES, evaluate, skippedChecks } from '../policyEngine/engine';
import { WebhookUnavailableError, callWebhook } from '../webhookService/webhook.client';

/**
 * Credential Broker. Authenticates the agent from its own credential, runs the
 * deterministic policy engine, and on ALLOW sends a signed short-lived execution
 * request to the customer webhook, which injects the credential upstream.
 * The control plane never sees the provider secret in this flow.
 */

const bodySchema = z.object({
  integration_id: z.string().min(1).max(64),
  operation: z.string().min(1).max(80),
  // Field names come from the provider definition (e.g. repository + path for GitHub).
  resource: z
    .record(z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,39}$/), z.string().max(500))
    .refine((r) => Object.keys(r).length <= 10, 'too many resource fields')
    .default({}),
  input: z.record(z.string(), z.unknown()).default({}),
  idempotency_key: z.string().min(1).max(128).optional(),
  approval_id: z.string().min(1).max(64).optional(),
  /** A signed user token (JWT): the agent acts on behalf of that user. */
  on_behalf_of: z.string().min(1).max(USER_TOKEN_LIMITS.MAX_TOKEN_LENGTH).optional(),
  /** The agent's session (conversation, task, job) this call is part of. */
  session_id: z.string().regex(SESSION_ID, 'use 1-128 letters, digits, ".", "_", ":" or "-"').optional(),
  session_label: z.string().trim().max(MAX_SESSION_LABEL).optional(),
});

// ---------------------------------------------------------------- rate limit + idempotency (in-memory)
const hits = new Map<string, number[]>();
function recentRequests(grantId: string, now = Date.now()): number {
  const list = (hits.get(grantId) ?? []).filter((t) => t > now - 60_000);
  hits.set(grantId, list);
  return list.length;
}
function recordHit(grantId: string) {
  hits.set(grantId, [...(hits.get(grantId) ?? []), Date.now()]);
}

const idempotency = new Map<string, { at: number; status: number; body: ExecuteResponseBody }>();
function idemKey(agentId: string, key: string) {
  return `${agentId}:${key}`;
}

export function resetBrokerState() {
  hits.clear();
  idempotency.clear();
}

// ---------------------------------------------------------------- main entry point
export interface ExecuteContext {
  authorization: string | undefined;
  orgHint: string | undefined;
  sourceIp: string;
  source: 'agent-api' | 'playground';
  body: unknown;
  /** W3C trace context from the caller (OpenTelemetry), if any. */
  traceparent?: string;
  /** Called with the expiry when the caller used a rotated key during its grace period. */
  onPreviousKey?: (expiresAt: string) => void;
}

export async function executeAgentRequest(ctx: ExecuteContext): Promise<{ status: number; body: ExecuteResponseBody }> {
  const started = Date.now();
  const requestId = newRequestId();
  const correlationId = newCorrelationId();
  /** Set once the user token is verified: every later decision is recorded as made for this user. */
  let actingUser: ActingUser | null = null;
  /** Set when a sub-agent sent the request with a delegation token. */
  let viaDelegation: DelegationRef | null = null;
  /** Hardening H6b: a developer session acts as the agent on behalf of the person who signed in. */
  let developer: ResolvedDeveloperSession | null = null;
  let delegationNote: { used: number; max: number | null } | null = null;
  /** Set when a Filter responses policy shaped the result. */
  let filtering: FilteringSummary | null = null;

  const respond = async (args: {
    status: number;
    orgId: string | null;
    agent: AgentRecord | null;
    integration: IntegrationRecord | null;
    grant: GrantRecord | null;
    operation: string;
    resource: Record<string, string>;
    decision: 'ALLOW' | 'DENY';
    code: string;
    reason: string;
    matchedRule: MatchedRule | null;
    checks: DecisionCheck[];
    executionStatus: AccessRequest['executionStatus'];
    webhookStatus: string;
    upstreamStatus: number | null;
    result: unknown;
    simulated?: boolean;
    credential?: CredentialUseInfo | null;
    idempotencyKey: string | null;
    approval?: ExecuteResponseBody['approval'];
    /** Not brokered: the decision token (and issued credential) the caller uses. Never stored. */
    authorization?: ExecuteResponseBody['authorization'];
  }) => {
    const durationMs = Date.now() - started;
    const body: ExecuteResponseBody = {
      request_id: requestId,
      correlation_id: correlationId,
      decision: args.decision,
      decision_code: args.code,
      reason: args.reason,
      matched_rule: args.matchedRule,
      grant_id: args.grant?.id ?? null,
      execution: {
        status: args.executionStatus,
        webhook_status: args.webhookStatus,
        upstream_status: args.upstreamStatus,
        duration_ms: durationMs,
        simulated: args.simulated ?? true,
        idempotent_replay: false,
        credential: args.credential ?? null,
      },
      result: args.result,
      checks: args.checks,
      ...(args.approval ? { approval: args.approval } : {}),
      ...(args.authorization ? { authorization: args.authorization } : {}),
      ...(actingUser ? { acting_for: { sub: actingUser.sub, email: actingUser.email ?? null, name: actingUser.name ?? null, issuer: actingUser.issuer } } : {}),
      ...(viaDelegation ? { delegation: { delegation_id: viaDelegation.id, label: viaDelegation.label, used: (delegationNote?.used ?? 0) + (args.decision === 'ALLOW' ? 1 : 0), max_requests: delegationNote?.max ?? null } } : {}),
      ...(trace ? { trace: { session_id: trace.sessionId, trace_id: trace.traceId, span_id: trace.spanId, parent_span_id: trace.parentSpanId } } : {}),
      ...(filtering ? { filtering: { policies: filtering.policyNames, masked: filtering.masked, removed_fields: filtering.removedFields, prompt_injection: filtering.injection, withheld: filtering.withheld } } : {}),
    };
    const waiting = args.code === DECISION_CODES.APPROVAL_REQUIRED;
    // Every decision is audited (when the organization can be attributed).
    if (args.orgId) {
      const orgId = args.orgId;
      const failed = args.executionStatus === 'FAILED';
      // The access record and its audit event are committed together.
      await transaction(async (tx) => {
        await recordAccessRequest({
          id: requestId,
          organizationId: orgId,
          agentId: args.agent?.id ?? null,
          agentName: args.agent?.name ?? 'Unknown agent',
          integrationId: args.integration?.id ?? null,
          integrationName: args.integration?.displayName ?? '—',
          grantId: args.grant?.id ?? null,
          grantName: args.grant?.name ?? null,
          operation: args.operation,
          resource: args.resource,
          decision: args.decision,
          decisionCode: args.code,
          decisionReason: args.reason,
          matchedRule: args.matchedRule,
          executionStatus: args.executionStatus,
          upstreamStatusCode: args.upstreamStatus,
          webhookStatus: args.webhookStatus,
          durationMs,
          correlationId,
          sourceIp: ctx.sourceIp,
          source: ctx.source,
          idempotencyKey: args.idempotencyKey,
          checks: args.checks,
          createdAt: new Date().toISOString(),
          onBehalfOf: actingUser,
          delegation: viaDelegation,
          filtering,
          trace,
        }, tx);
        await recordEvent({
          orgId,
          actor: args.agent ? { type: 'AGENT', id: args.agent.id, name: viaDelegation ? `${args.agent.name} via ${viaDelegation.label}` : args.agent.name } : { type: 'AGENT', id: 'unknown', name: 'Unknown agent' },
          eventType: waiting ? 'access.approval_required' : args.decision === 'DENY' ? 'access.denied' : failed ? 'access.execution_failed' : 'access.allowed',
          target: args.integration ? { type: 'integration', id: args.integration.id, name: args.integration.displayName } : { type: 'integration', id: 'unknown', name: '—' },
          outcome: args.decision === 'DENY' ? 'DENIED' : failed ? 'FAILURE' : 'SUCCESS',
          severity: (args.decision === 'ALLOW' && !failed) || waiting ? 'info' : ['AGENT_UNAUTHENTICATED', 'POLICY_DENIED', 'AGENT_DISABLED', 'GRANT_REVOKED', 'EMERGENCY_STOP'].includes(args.code) ? 'critical' : 'warning',
          metadata: { requestId, operation: args.operation, ...args.resource, decisionCode: args.code, grantId: args.grant?.id ?? null, upstreamStatus: args.upstreamStatus, ...(args.credential ? { credential: args.credential } : {}), ...(args.approval ? { approvalId: args.approval.approval_id } : {}), ...(args.authorization ? { accessMode: args.authorization.mode, handedOffUntil: args.authorization.expires_at } : {}), ...(actingUser ? { onBehalfOf: actingUser.sub, userIssuer: actingUser.issuer } : {}), ...(viaDelegation ? { delegationId: viaDelegation.id } : {}), ...(filtering ? { filtered: { masked: filtering.masked, removedFields: filtering.removedFields, promptInjection: filtering.injection.detected, withheld: filtering.withheld } } : {}) },
          correlationId,
        }, tx);
      });
    }
    return { status: args.status, body };
  };

  // ---- Session tracing: recorded when the agent sent a session id or a W3C traceparent (also for denials).
  const parent = parseTraceparent(ctx.traceparent);
  const rawSession = (ctx.body as { session_id?: unknown; session_label?: unknown } | null) ?? {};
  const sessionId = typeof rawSession.session_id === 'string' && SESSION_ID.test(rawSession.session_id) ? rawSession.session_id : null;
  const trace: TraceRef | null =
    sessionId || parent
      ? {
          traceId: parent?.traceId ?? randomBytes(16).toString('hex'),
          parentSpanId: parent?.parentSpanId ?? null,
          spanId: randomBytes(8).toString('hex'),
          sessionId: '',
          sessionLabel: typeof rawSession.session_label === 'string' && rawSession.session_label.trim() ? rawSession.session_label.trim().slice(0, MAX_SESSION_LABEL) : null,
        }
      : null;
  if (trace) trace.sessionId = sessionId ?? trace.traceId;

  const base = { grant: null, matchedRule: { type: 'default', name: 'Deny by default' } as MatchedRule, executionStatus: 'NOT_EXECUTED' as const, webhookStatus: 'NOT_CALLED', upstreamStatus: null, result: null, idempotencyKey: null };
  const rawBody = (ctx.body && typeof ctx.body === 'object' ? ctx.body : {}) as Record<string, any>;
  const opGuess = typeof rawBody.operation === 'string' ? rawBody.operation.slice(0, 80) : '(missing)';
  const resGuess: Record<string, string> = typeof rawBody.resource?.repository === 'string' ? { repository: rawBody.resource.repository.slice(0, 140) } : {};

  // ---- Step 1: authenticate the caller from its credential (never from a caller-supplied agent id)
  const token = /^Bearer\s+(\S+)$/i.exec(ctx.authorization ?? '')?.[1] ?? '';
  // A sub-agent authenticates with a delegation token; it acts as the delegating agent, narrowed.
  let delegation: DelegationContext | null = null;
  let verified: { agent: AgentRecord | null; ok: boolean; keyExpiresAt: string | null; reason?: string; maxAge?: boolean };
  if (token.startsWith(DELEGATION_TOKEN_PREFIX)) {
    const d = await resolveDelegationToken(token);
    if (!d.ok && d.delegation && d.agent) {
      // A genuine but revoked or expired delegation: denied, and recorded against its agent.
      viaDelegation = refOf(d.delegation);
      return respond({ ...base, status: 403, orgId: d.agent.organizationId, agent: d.agent, integration: null, operation: opGuess, resource: resGuess, decision: 'DENY', code: d.code, reason: d.reason, checks: [{ step: 1, name: CHECK_NAMES[0], passed: false, detail: d.reason }, ...skippedChecks(2)] });
    }
    verified = d.ok ? { agent: d.agent, ok: true, keyExpiresAt: null } : { agent: d.agent, ok: false, keyExpiresAt: null, reason: d.reason };
    if (d.ok) {
      delegation = d.ctx;
      viaDelegation = refOf(d.ctx.delegation);
    }
  } else if (token.startsWith(DEVELOPER_ACCESS_PREFIX)) {
    developer = await resolveDeveloperSession(token, ctx.sourceIp);
    verified = developer ? { agent: developer.agent, ok: true, keyExpiresAt: null } : { agent: null, ok: false, keyExpiresAt: null, reason: 'Developer session is invalid, expired or ended; sign in again (token-vault login).' };
  } else if (token.startsWith(WORKLOAD_SESSION_PREFIX)) {
    // A workload signed in with its platform identity: its session authenticates as the bound agent.
    const a = await resolveWorkloadSession(token);
    verified = a ? { agent: a, ok: true, keyExpiresAt: null } : { agent: null, ok: false, keyExpiresAt: null, reason: 'Workload session is invalid, expired or ended; sign in again.' };
  } else {
    verified = await verifyAgentKey(token);
  }
  const agent = verified.agent;
  if (!verified.ok || !agent) {
    // Attribute to an org only for audit visibility: the key's org if the key id is known, else the non-authoritative hint.
    const orgId = agent?.organizationId ?? (ctx.orgHint ? (await orgRepo.findOrganizationBySlug(ctx.orgHint))?.id ?? null : null);
    const reason = !token ? 'Missing agent credential (Authorization: Bearer tvak_...).' : (verified.reason ?? 'Agent credential is invalid, rotated or unknown.');
    return respond({
      ...base,
      status: 401,
      orgId,
      agent: null,
      integration: null,
      operation: opGuess,
      resource: resGuess,
      decision: 'DENY',
      code: DECISION_CODES.AGENT_UNAUTHENTICATED,
      reason,
      checks: [{ step: 1, name: CHECK_NAMES[0], passed: false, detail: reason }, ...skippedChecks(2)],
    });
  }
  await agentRepo.updateAgent(agent.id, { lastAccessAt: new Date().toISOString() });
  if (verified.keyExpiresAt) ctx.onPreviousKey?.(verified.keyExpiresAt);
  const orgId = agent.organizationId;
  const authCheck: DecisionCheck = {
    step: 1,
    name: CHECK_NAMES[0],
    passed: true,
    detail: `Authenticated as ${agent.name} (${agent.id}) from ${delegation ? `delegation ${delegation.delegation.id} to sub-agent "${delegation.delegation.label}"` : developer ? `developer session ${developer.session.id} of ${developer.actingUser.name} (${developer.session.clientName})` : 'credential'}${verified.keyExpiresAt ? (verified.maxAge ? `; this key reaches the organization's maximum age and stops working at ${verified.keyExpiresAt}` : `; this key was rotated and stops working at ${verified.keyExpiresAt}`) : ''}`,
  };

  // ---- Request validation (malformed requests are denied and audited)
  const parsedBody = bodySchema.safeParse(ctx.body);
  if (!parsedBody.success) {
    const reason = 'Malformed request: ' + parsedBody.error.issues.map((i) => `${i.path.join('.') || 'body'} ${i.message.toLowerCase()}`).join('; ');
    return respond({ ...base, status: 400, orgId, agent, integration: null, operation: opGuess, resource: resGuess, decision: 'DENY', code: DECISION_CODES.MALFORMED_REQUEST, reason, checks: [authCheck, ...skippedChecks(2)] });
  }
  const req = parsedBody.data;
  const resource: Record<string, string> = Object.fromEntries(Object.entries(req.resource).filter(([, v]) => v)); // own properties only

  const operation = getOperation(req.operation);
  if (!operation) {
    return respond({ ...base, status: 400, orgId, agent, integration: null, operation: req.operation, resource, decision: 'DENY', code: DECISION_CODES.UNKNOWN_OPERATION, reason: `Unknown operation "${req.operation}".`, checks: [authCheck, ...skippedChecks(2)] });
  }
  // The primary resource (what grants are scoped to) is named by the provider definition.
  const primary = resource[operation.resourceName] ?? '';
  if (operation.requiresRepository && !new RegExp(operation.resourcePattern).test(primary)) {
    const example = operation.resourceName === 'repository' ? ' in owner/repository format' : ` matching ${operation.resourcePattern}`;
    return respond({ ...base, status: 400, orgId, agent, integration: null, operation: req.operation, resource, decision: 'DENY', code: DECISION_CODES.MALFORMED_REQUEST, reason: `Malformed request: resource.${operation.resourceName} must be${example}.`, checks: [authCheck, ...skippedChecks(2)] });
  }

  // Integration lookup is org-scoped: an agent can never address another organization's integration.
  const integration = await integrationRepo.getIntegration(orgId, req.integration_id);
  if (!integration) {
    return respond({ ...base, status: 404, orgId, agent, integration: null, operation: operation.id, resource, decision: 'DENY', code: DECISION_CODES.INTEGRATION_NOT_FOUND, reason: `Integration "${req.integration_id}" does not exist in this organization.`, checks: [authCheck, ...skippedChecks(2)] });
  }
  if (integration.provider !== operation.provider) {
    return respond({ ...base, status: 400, orgId, agent, integration, operation: operation.id, resource, decision: 'DENY', code: DECISION_CODES.UNKNOWN_OPERATION, reason: `Operation "${operation.id}" belongs to ${operation.provider}, but integration "${integration.displayName}" is ${integration.provider}.`, checks: [authCheck, ...skippedChecks(2)] });
  }

  // ---- Acting on behalf of a user: verify the user token before anything is decided for that user.
  // A sub-agent acts for the user its delegation was created for (or for nobody), never another.
  if (delegation) {
    if (req.on_behalf_of !== undefined) {
      const reason = delegation.delegation.onBehalfOf
        ? `Sub-agent "${delegation.delegation.label}" acts for ${delegation.delegation.onBehalfOf.sub}, as its delegation says; it does not send a user token.`
        : `Sub-agent "${delegation.delegation.label}" was delegated access for the agent itself, not on behalf of a user.`;
      return respond({ ...base, status: 403, orgId, agent, integration, operation: operation.id, resource, decision: 'DENY', code: DECISION_CODES.DELEGATION_DENIED, reason, checks: [authCheck, ...skippedChecks(2)], idempotencyKey: req.idempotency_key ?? null });
    }
    actingUser = delegation.delegation.onBehalfOf;
  } else if (developer) {
    // The person who signed in is the acting user; grants that do not allow acting for users refuse it.
    if (req.on_behalf_of !== undefined) {
      const reason = `A developer session acts for ${developer.actingUser.name}, who signed in; it does not send a user token. Nothing was run.`;
      return respond({ ...base, status: 403, orgId, agent, integration, operation: operation.id, resource, decision: 'DENY', code: DECISION_CODES.USER_TOKEN_INVALID, reason, checks: [authCheck, ...skippedChecks(2)], idempotencyKey: req.idempotency_key ?? null });
    }
    actingUser = developer.actingUser;
  } else if (req.on_behalf_of !== undefined) {
    const issuers = await userIssuerRepo.listIssuers(orgId);
    const verifiedUser = verifyUserToken(req.on_behalf_of, issuers);
    if (!verifiedUser.ok) {
      const reason = `${verifiedUser.reason} Nothing was run.`;
      return respond({ ...base, status: 403, orgId, agent, integration, operation: operation.id, resource, decision: 'DENY', code: DECISION_CODES.USER_TOKEN_INVALID, reason, checks: [authCheck, ...skippedChecks(2)], idempotencyKey: req.idempotency_key ?? null });
    }
    actingUser = verifiedUser.user;
    await userIssuerRepo.updateIssuer(orgId, actingUser.issuerId, { lastUsedAt: new Date().toISOString() });
  }

  // ---- Human approval (REQUIRE_APPROVAL policies): find the approval for exactly this request (and user).
  const shape = { integrationId: integration.id, operation: operation.id, resource, input: req.input, onBehalfOf: actingUser, delegation: viaDelegation };
  const digest = requestDigest(shape);
  const approval = await lookupApproval(agent, digest, req.approval_id);
  if (approval.kind === 'invalid') {
    return respond({ ...base, status: 409, orgId, agent, integration, operation: operation.id, resource, decision: 'DENY', code: DECISION_CODES.APPROVAL_INVALID, reason: approval.reason, checks: [authCheck, ...skippedChecks(2)], idempotencyKey: req.idempotency_key ?? null, approval: approval.record ? approvalSummary(approval.record) : null });
  }

  // ---- Steps 2-11: deterministic policy evaluation (current state, every request)
  // Fresh reads on every request: revocation, expiry and policy edits apply immediately.
  const [pairGrants, orgPolicies, org] = await Promise.all([grantRepo.grantsForPair(orgId, agent.id, integration.id), policyRepo.listPolicies(orgId), orgRepo.getOrganization(orgId)]);
  const usage = await budgetUsageFor(pairGrants);
  const delegationUsed = delegation ? ((await delegationRepo.usage([delegation.delegation.id])).get(delegation.delegation.id) ?? 0) : 0;
  if (delegation) delegationNote = { used: delegationUsed, max: delegation.delegation.maxRequests };
  const evaluation = evaluate({
    agent,
    integration,
    grants: pairGrants,
    policies: orgPolicies,
    operation,
    resource: { repository: primary || undefined },
    sourceIp: ctx.sourceIp,
    now: Date.now(),
    recentRequests: (id) => recentRequests(id),
    approval: approval.kind === 'approved' ? { id: approval.record.id, approvedBy: approval.approvedBy } : null,
    request: { resource, input: req.input },
    organization: org,
    budgetUsage: (id) => usage.get(id) ?? { requestsLast24h: 0, writesLastHour: 0 },
    user: actingUser,
    delegation: delegation ? { id: delegation.delegation.id, label: delegation.delegation.label, grantId: delegation.delegation.grantId, operations: delegation.delegation.operations, resources: delegation.delegation.resources, maxRequests: delegation.delegation.maxRequests, used: delegationUsed } : null,
  });
  evaluation.checks[0] = authCheck;

  // Every other check allows the request, but a human must approve it first.
  if (evaluation.code === DECISION_CODES.APPROVAL_REQUIRED && evaluation.approvalPolicy) {
    const held = { ...base, orgId, agent, integration, grant: evaluation.grant, operation: operation.id, resource, decision: 'DENY' as const, matchedRule: evaluation.matchedRule, checks: evaluation.checks, idempotencyKey: req.idempotency_key ?? null };
    if (approval.kind === 'rejected') {
      const note = approval.record.decisionNote ? ` Note: "${approval.record.decisionNote}"` : '';
      return respond({ ...held, status: 403, code: DECISION_CODES.APPROVAL_REJECTED, reason: `A human rejected this request (approval ${approval.record.id}).${note}`, approval: approvalSummary(approval.record) });
    }
    const created = approval.kind === 'pending' ? { record: approval.record, created: false } : await createPending({ agent, integration, policy: evaluation.approvalPolicy, request: shape, digest, requestId, correlationId });
    if (!created) {
      return respond({ ...held, status: 429, code: DECISION_CODES.RATE_LIMITED, reason: `This agent already has ${APPROVAL_LIMITS.MAX_PENDING} requests waiting for approval; wait for decisions before sending more.` });
    }
    const pending = created.record;
    const out = await respond({ ...held, status: 202, code: DECISION_CODES.APPROVAL_REQUIRED, reason: `${evaluation.reason} Approval ${pending.id} is waiting for a human (until ${pending.expiresAt}); once approved, send the same request again.`, approval: approvalSummary(pending) });
    if (created.created) announceRequested(pending); // after the access record exists
    return out;
  }

  if (evaluation.decision === 'DENY') {
    const status = evaluation.code === DECISION_CODES.RATE_LIMITED || evaluation.code === DECISION_CODES.BUDGET_EXCEEDED ? 429 : 403;
    return respond({ ...base, status, orgId, agent, integration, grant: evaluation.grant, operation: operation.id, resource, decision: 'DENY', code: evaluation.code, reason: evaluation.reason, matchedRule: evaluation.matchedRule, checks: evaluation.checks, idempotencyKey: req.idempotency_key ?? null });
  }

  // Filter responses policies need the result to pass through Token Vault; when the caller makes
  // the call itself there is nothing to filter, so the request is refused rather than unfiltered.
  const filterPolicies = evaluation.filterPolicies ?? [];
  if (integration.accessMode !== 'BROKERED' && filterPolicies.length) {
    const names = filterPolicies.map((p) => `"${p.name}"`).join(', ');
    return respond({ ...base, status: 403, orgId, agent, integration, grant: evaluation.grant, operation: operation.id, resource, decision: 'DENY', code: DECISION_CODES.FILTER_NEEDS_BROKERED, reason: `The Filter responses ${filterPolicies.length > 1 ? 'policies' : 'policy'} ${names} must filter this result, but integration "${integration.displayName}" is in ${integration.accessMode === 'DECISION_ONLY' ? 'decision-only' : 'short-lived credential'} mode, so the result never passes through Token Vault. Switch the integration to Brokered, or narrow the policy. Nothing was run.`, matchedRule: { type: 'policy', id: filterPolicies[0]!.id, name: filterPolicies[0]!.name }, checks: evaluation.checks, idempotencyKey: req.idempotency_key ?? null });
  }

  const grant = evaluation.grant!;
  recordHit(grant.id);
  await grantRepo.recordGrantUse(grant.id);
  if (delegation) await delegationRepo.touch(delegation.delegation.id, new Date().toISOString());

  // Idempotency is honoured only AFTER authorization, so a revoked grant cannot replay a cached success.
  if (req.idempotency_key) {
    const cached = idempotency.get(idemKey(agent.id, req.idempotency_key));
    if (cached && cached.at > Date.now() - 24 * 3600e3) {
      return { status: cached.status, body: { ...cached.body, execution: { ...cached.body.execution, idempotent_replay: true } } };
    }
  }

  // An approval runs exactly one request: claim it before any credential is used.
  let usedApproval: ExecuteResponseBody['approval'] = null;
  if (approval.kind === 'approved') {
    const consumed = await approvalRepo.consumeApproval(approval.record.id, requestId, new Date().toISOString());
    if (!consumed) {
      return respond({ ...base, status: 409, orgId, agent, integration, grant, operation: operation.id, resource, decision: 'DENY', code: DECISION_CODES.APPROVAL_INVALID, reason: `Approval ${approval.record.id} was used by another request at the same time. Each approval runs one request.`, matchedRule: evaluation.matchedRule, checks: evaluation.checks, idempotencyKey: req.idempotency_key ?? null });
    }
    usedApproval = approvalSummary(consumed);
  }

  const allowArgs = { orgId, agent, integration, grant, operation: operation.id, resource, decision: 'ALLOW' as const, matchedRule: evaluation.matchedRule, checks: evaluation.checks, idempotencyKey: req.idempotency_key ?? null, approval: usedApproval };

  // ---- Not brokered: hand the decision (and, if configured, a short-lived credential) to the caller.
  if (integration.accessMode !== 'BROKERED') return handOff(integration.accessMode);

  // ---- Broker: signed, short-lived execution request to the customer webhook
  const webhook = await webhookRepo.getWebhook(orgId, integration.webhookId);
  if (!webhook || !webhook.instanceId) {
    return respond({ ...allowArgs, status: 503, code: DECISION_CODES.WEBHOOK_UNAVAILABLE, reason: 'Authorized, but no verified customer webhook is configured for this integration. No credential was used.', executionStatus: 'FAILED', webhookStatus: 'NOT_CONFIGURED', upstreamStatus: null, result: null });
  }
  // Filter responses policies: the webhook filters the result before it leaves the customer side.
  const responseFilter = mergeFilters(filterPolicies.map((p) => p.filter));
  const iat = Date.now();
  const claims = {
    request_id: requestId,
    correlation_id: correlationId,
    iat,
    exp: iat + config.executionTtlMs,
    nonce: nonce(),
    aud: webhook.instanceId,
    org_id: orgId,
    credential_ref: integration.credentialReference,
    operation: operation.id,
    resource: req.resource,
    input: req.input,
    // The webhook runs a destructive operation only for a request a human approved (and only if its operator allows them).
    ...(usedApproval ? { approval_id: usedApproval.approval_id } : {}),
    // Who the agent acts for, so the customer side can attribute the upstream call.
    ...(actingUser ? { acting_user: { sub: actingUser.sub, email: actingUser.email ?? null, issuer: actingUser.issuer } } : {}),
    ...(viaDelegation ? { delegation_id: viaDelegation.id } : {}),
    ...(responseFilter ? { response_filter: responseFilter, response_filter_id: filterFingerprint(responseFilter) } : {}),
    // W3C trace context, so the customer side can join its logs (and its upstream calls) to this trace.
    ...(trace ? { traceparent: formatTraceparent(trace.traceId, trace.spanId), session_id: trace.sessionId } : {}),
  };

  let wh;
  try {
    wh = await callWebhook(webhook, 'POST', '/internal/v1/execute', claims, { decision: { act: { type: 'AGENT', id: agent.id, name: agent.name }, purpose: `execute:${operation.id}`, requestId } });
  } catch (e) {
    const err = e as WebhookUnavailableError;
    const reasonCode = err instanceof WebhookUnavailableError ? err.reason : 'UNREACHABLE';
    return respond({ ...allowArgs, status: 503, code: DECISION_CODES.WEBHOOK_UNAVAILABLE, reason: `Authorized, but execution failed safely: ${err.message}. No credential was exposed.`, executionStatus: 'FAILED', webhookStatus: reasonCode, upstreamStatus: null, result: null });
  }

  const providerName = registry.get(integration.provider)?.name ?? integration.provider;
  // The provider no longer accepts the stored credential: mark the integration invalid
  // (later requests are denied until a test passes) and say so in this response.
  const rejection = { upstreamStatus: wh.status === 200 ? Number(wh.body.upstream_status) : null, errorCode: wh.status === 200 ? null : (wh.body?.error?.code ?? null), errorUpstreamStatus: wh.status === 200 ? null : (wh.body?.error?.upstream_status ?? null) };
  const rejected = isCredentialRejection(rejection) ? await reportCredentialRejected(integration, 'agent_request', { ...rejection, requestId }).then(() => true) : false;
  const rejectedNote = rejected ? ` ${providerName} rejected the stored credential; the integration "${integration.displayName}" is now marked invalid until an administrator rotates or re-tests it.` : '';

  if (wh.status !== 200) {
    const destructiveNote = operation.destructive && wh.body?.error?.code === 'UNSUPPORTED_OPERATION' ? ' The customer webhook does not run destructive operations; its operator can allow them with WEBHOOK_ALLOW_DESTRUCTIVE=true.' : '';
    return respond({ ...allowArgs, status: 502, code: DECISION_CODES.WEBHOOK_UNAVAILABLE, reason: `Authorized, but the webhook refused execution (${wh.body?.error?.code ?? wh.status}).${destructiveNote}${rejectedNote}`, executionStatus: 'FAILED', webhookStatus: wh.body?.error?.code ?? `HTTP_${wh.status}`, upstreamStatus: null, result: null });
  }

  const upstream = Number(wh.body.upstream_status);
  const ok = upstream >= 200 && upstream < 300;

  // Use the webhook's filtering when it applied exactly the requested filter; otherwise filter
  // here, so the agent never receives an unfiltered result (e.g. from an older webhook).
  let result: unknown = wh.body.result ?? null;
  if (responseFilter) {
    const fp = filterFingerprint(responseFilter);
    const byWebhook = wh.body.filter_applied === fp && wh.body.filter_report && typeof wh.body.filter_report === 'object';
    const applied = byWebhook ? { value: result, report: wh.body.filter_report } : applyResponseFilter(result, responseFilter);
    result = applied.value;
    filtering = {
      policyIds: filterPolicies.map((p) => p.id),
      policyNames: filterPolicies.map((p) => p.name),
      masked: Object.entries((applied.report.masked ?? {}) as Record<string, number>).map(([kind, count]) => ({ kind, count: Number(count) })),
      removedFields: Number(applied.report.removedFields ?? 0),
      injection: { detected: !!applied.report.injection?.detected, signals: (applied.report.injection?.signals ?? []).slice(0, 10) },
      withheld: !!applied.report.withheld,
      appliedBy: byWebhook ? 'webhook' : 'control-plane',
    };
    if (filtering.withheld) {
      return respond({
        ...allowArgs,
        status: 200,
        code: DECISION_CODES.RESPONSE_WITHHELD,
        reason: `${providerName} returned HTTP ${upstream}, but the result was withheld by ${filterPolicies.length > 1 ? `the Filter responses policies ${filterPolicies.map((p) => `"${p.name}"`).join(', ')}` : `the Filter responses policy "${filterPolicies[0]!.name}"`}: ${applied.report.withheldReason ?? 'it could not be passed on safely.'}${rejectedNote}`,
        executionStatus: ok ? 'SUCCEEDED' : 'FAILED',
        webhookStatus: 'OK',
        upstreamStatus: upstream,
        result: null,
        simulated: wh.body.simulated !== false,
        credential: wh.body.credential ?? null,
      });
    }
  }

  const out = await respond({
    ...allowArgs,
    status: ok ? 200 : 502,
    code: ok ? DECISION_CODES.ALLOWED : DECISION_CODES.UPSTREAM_ERROR,
    reason: ok ? evaluation.reason : `Authorized, but ${providerName} returned HTTP ${upstream}${(result as { message?: string } | null)?.message ? ` (${(result as { message: string }).message})` : ''}.${rejectedNote}`,
    executionStatus: ok ? 'SUCCEEDED' : 'FAILED',
    webhookStatus: 'OK',
    upstreamStatus: upstream,
    result,
    simulated: wh.body.simulated !== false,
    credential: wh.body.credential ?? null,
  });
  if (req.idempotency_key && operation.mutating && ok) {
    idempotency.set(idemKey(agent.id, req.idempotency_key), { at: Date.now(), status: out.status, body: out.body });
  }
  return out;

  /** DECISION_ONLY and SHORT_LIVED_CREDENTIAL: Token Vault decided; the caller makes the call. Never cached for idempotent replay. */
  async function handOff(mode: Exclude<AccessMode, 'BROKERED'>) {
    const appName = registry.get(integration!.provider)?.name ?? integration!.provider;
    const iat = Math.floor(Date.now() / 1000);
    const exp = iat + config.decisionTokenTtlS;
    const decisionToken = signDecisionToken({
      iss: config.apiPublicUrl,
      sub: agent!.id,
      jti: requestId,
      iat,
      exp,
      org_id: orgId,
      integration_id: integration!.id,
      provider: integration!.provider,
      operation: operation!.id,
      resource,
      input_sha256: inputDigest(req.input),
      mode,
      ...(actingUser ? { on_behalf_of: { sub: actingUser.sub, issuer: actingUser.issuer } } : {}),
      ...(viaDelegation ? { delegation_id: viaDelegation.id } : {}),
      ...(usedApproval ? { approval_id: usedApproval.approval_id } : {}),
    });
    const expiresAt = new Date(exp * 1000).toISOString();

    if (mode === 'DECISION_ONLY') {
      return respond({ ...allowArgs, status: 200, code: DECISION_CODES.ALLOWED, reason: `${evaluation.reason} Decision only: Token Vault did not call ${appName}; make the call with your own credentials (the decision token is valid until ${expiresAt}).`, executionStatus: 'HANDED_OFF', webhookStatus: 'NOT_CALLED', upstreamStatus: null, result: null, simulated: false, authorization: { mode, decision_token: decisionToken, expires_at: expiresAt } });
    }

    // SHORT_LIVED_CREDENTIAL: the customer webhook mints or refreshes a token for exactly this request.
    const hook = await webhookRepo.getWebhook(orgId, integration!.webhookId);
    if (!hook || !hook.instanceId) {
      return respond({ ...allowArgs, status: 503, code: DECISION_CODES.WEBHOOK_UNAVAILABLE, reason: 'Authorized, but no verified customer webhook is configured to issue a credential for this integration.', executionStatus: 'FAILED', webhookStatus: 'NOT_CONFIGURED', upstreamStatus: null, result: null });
    }
    const at = Date.now();
    let issued;
    try {
      issued = await callWebhook(hook, 'POST', '/internal/v1/credentials/issue', {
        request_id: requestId,
        correlation_id: correlationId,
        iat: at,
        exp: at + config.executionTtlMs,
        nonce: nonce(),
        aud: hook.instanceId,
        org_id: orgId,
        credential_ref: integration!.credentialReference,
        operation: operation!.id,
        resource: req.resource,
        ...(usedApproval ? { approval_id: usedApproval.approval_id } : {}),
        ...(actingUser ? { acting_user: { sub: actingUser.sub, email: actingUser.email ?? null, issuer: actingUser.issuer } } : {}),
        ...(trace ? { traceparent: formatTraceparent(trace.traceId, trace.spanId), session_id: trace.sessionId } : {}),
      });
    } catch (e) {
      const err = e as WebhookUnavailableError;
      return respond({ ...allowArgs, status: 503, code: DECISION_CODES.WEBHOOK_UNAVAILABLE, reason: `Authorized, but no credential could be issued: ${err.message}.`, executionStatus: 'FAILED', webhookStatus: err instanceof WebhookUnavailableError ? err.reason : 'UNREACHABLE', upstreamStatus: null, result: null });
    }
    if (issued.status !== 200 || typeof issued.body?.credential?.token !== 'string') {
      const code = String(issued.body?.error?.code ?? `HTTP_${issued.status}`);
      const hint = code === 'CREDENTIAL_ISSUE_DISABLED' ? ' The customer webhook does not hand out credentials; its operator can allow it with WEBHOOK_ALLOW_CREDENTIAL_ISSUE=true, or an administrator can switch the access mode of this integration.' : '';
      return respond({ ...allowArgs, status: 502, code: DECISION_CODES.WEBHOOK_UNAVAILABLE, reason: `Authorized, but the webhook did not issue a credential (${code}).${hint}`, executionStatus: 'FAILED', webhookStatus: code, upstreamStatus: null, result: null });
    }
    const c = issued.body.credential as HandedOffCredential;
    // The audit records what was issued, never the token itself.
    const used: CredentialUseInfo =
      c.type === 'github_app_installation_token'
        ? { type: 'github_app_installation_token', repositories: c.repositories ?? [], permissions: c.permissions ?? {}, expires_at: c.expires_at ?? expiresAt, revoked: false }
        : { type: 'oauth2_access_token', refreshed: issued.body.refreshed === true, expires_at: c.expires_at ?? null, scopes: c.scopes ?? [] };
    return respond({ ...allowArgs, status: 200, code: DECISION_CODES.ALLOWED, reason: `${evaluation.reason} A short-lived credential was issued (valid until ${c.expires_at ?? 'the provider expires it'}); make the call with it. Token Vault did not call ${appName}.`, executionStatus: 'HANDED_OFF', webhookStatus: 'OK', upstreamStatus: null, result: null, simulated: issued.body.simulated !== false, credential: used, authorization: { mode, decision_token: decisionToken, expires_at: expiresAt, credential: c } });
  }
}

/** Budget usage of the grants that have budgets (two small grouped queries each; none without budgets). */
export async function budgetUsageFor(grants: GrantRecord[]): Promise<Map<string, { requestsLast24h: number; writesLastHour: number }>> {
  const now = Date.now();
  const withBudgets = grants.filter((g) => g.storedStatus === 'ACTIVE' && (g.maxRequestsPerDay || g.maxWritesPerHour));
  const entries = await Promise.all(
    withBudgets.map(async (g) => {
      const [day, hour] = await Promise.all([
        g.maxRequestsPerDay ? auditRepo.authorizedByOperationSince(g.id, new Date(now - 24 * 3600e3).toISOString()) : Promise.resolve([]),
        g.maxWritesPerHour ? auditRepo.authorizedByOperationSince(g.id, new Date(now - 3600e3).toISOString()) : Promise.resolve([]),
      ]);
      const requestsLast24h = day.reduce((s, r) => s + Number(r.n), 0);
      // Anything that is not a read counts as a write (unknown operations included: fail closed).
      const writesLastHour = hour.filter((r) => getOperation(r.operation)?.mutating ?? true).reduce((s, r) => s + Number(r.n), 0);
      return [g.id, { requestsLast24h, writesLastHour }] as const;
    }),
  );
  return new Map(entries);
}

/**
 * Checks an agent API key: the agent's current key, or the key replaced by its last
 * rotation while that rotation's grace period lasts (one hash verification either way).
 * `agent` is set whenever the key id is known, for audit attribution, even if the key fails.
 * `keyExpiresAt`: when the key used stops working (a rotated key's grace period, or an enforced
 * maximum age within two weeks), for the Token-Vault-Key-Expires header. `refused`: a valid key the
 * organization's key rules refuse (too old or unused; hardening H6a), with the reason.
 */
export async function verifyAgentKey(token: string): Promise<{ agent: AgentRecord | null; ok: boolean; keyExpiresAt: string | null; reason?: string; refused?: boolean; maxAge?: boolean }> {
  const parsed = parseAgentCredential(token);
  // H4a: the key id names the agent before its organization is known; from then on the request acts in it.
  const agent = parsed ? await asSystem('agent key lookup', () => agentRepo.findAgentByKeyId(parsed.keyId)) : null;
  if (!parsed || !agent) return { agent: null, ok: false, keyExpiresAt: null };
  setScopeOrganization(agent.organizationId);
  if (agent.credentialKeyId === parsed.keyId) {
    if (!verifySecret(token, agent.credentialHash)) return { agent, ok: false, keyExpiresAt: null };
    const policy = await keyPolicyFor(agent.organizationId);
    const state = agentKeyHygiene(agent, policy);
    if (state.refusedBecause) return { agent, ok: false, keyExpiresAt: null, reason: state.refusedBecause, refused: true };
    await recordKeyUse(agent, currentSourceIp());
    const expires = upcomingKeyExpiry(state, policy);
    return { agent, ok: true, keyExpiresAt: expires, maxAge: !!expires };
  }
  const until = agent.previousCredentialExpiresAt;
  if (!agent.previousCredentialHash || !until || Date.parse(until) <= Date.now()) {
    return { agent, ok: false, keyExpiresAt: null, reason: `Agent credential was rotated${until ? ` and its grace period ended at ${until}` : ''}; use the new key.` };
  }
  if (!verifySecret(token, agent.previousCredentialHash)) return { agent, ok: false, keyExpiresAt: null };
  await agentRepo.updateAgent(agent.id, { previousCredentialLastUsedAt: new Date().toISOString() });
  return { agent, ok: true, keyExpiresAt: until };
}

/**
 * Resolves the agent from its own credential (the only source of agent identity).
 * `onPreviousKey` is called with the expiry when the caller used a rotated key in its grace period.
 */
export async function authenticate(authorization: string | undefined, onPreviousKey?: (expiresAt: string) => void): Promise<AgentRecord | null> {
  const token = /^Bearer\s+(\S+)$/i.exec(authorization ?? '')?.[1] ?? '';
  // A developer session (H6b) authenticates as its agent, on behalf of the person who signed in.
  if (token.startsWith(DEVELOPER_ACCESS_PREFIX)) return (await resolveDeveloperSession(token, currentSourceIp()))?.agent ?? null;
  // A workload session (signed in with its platform identity) authenticates as its agent.
  if (token.startsWith(WORKLOAD_SESSION_PREFIX)) return resolveWorkloadSession(token);
  const v = await verifyAgentKey(token);
  // A key the organization's key rules refuse: say why, so the owner knows to rotate it.
  if (v.refused && v.reason) throw new HttpError(401, 'AGENT_UNAUTHENTICATED', v.reason);
  if (!v.ok || !v.agent) return null;
  if (v.keyExpiresAt) onPreviousKey?.(v.keyExpiresAt);
  return v.agent;
}

/**
 * Resolves the caller of the agent API: an agent (by its API key) or a sub-agent (by a
 * delegation token, acting as that agent, narrowed), or a person's developer session (acting as that
 * agent on their behalf; `developer` is set). Null when none is valid and active.
 */
export async function authenticateCaller(authorization: string | undefined, onPreviousKey?: (expiresAt: string) => void): Promise<{ agent: AgentRecord; delegation: DelegationContext | null; developer?: ResolvedDeveloperSession | null } | null> {
  const token = /^Bearer\s+(\S+)$/i.exec(authorization ?? '')?.[1] ?? '';
  if (token.startsWith(DELEGATION_TOKEN_PREFIX)) {
    const d = await resolveDelegationToken(token);
    return d.ok ? { agent: d.agent, delegation: d.ctx } : null;
  }
  if (token.startsWith(DEVELOPER_ACCESS_PREFIX)) {
    const developer = await resolveDeveloperSession(token, currentSourceIp());
    return developer ? { agent: developer.agent, delegation: null, developer } : null;
  }
  const agent = await authenticate(authorization, onPreviousKey);
  return agent ? { agent, delegation: null } : null;
}

/** Agents may look up only their own requests; a sub-agent only those it sent. */
export async function getOwnRequest(authorization: string | undefined, id: string, onPreviousKey?: (expiresAt: string) => void) {
  const caller = await authenticateCaller(authorization, onPreviousKey);
  if (!caller) return { status: 401 as const };
  const r = await auditRepo.getAccessRequestForAgent(caller.agent.id, id);
  if (!r || (caller.delegation && r.delegation?.id !== caller.delegation.delegation.id)) return { status: 404 as const };
  return { status: 200 as const, body: r };
}

/**
 * The calling agent's own grants, with their current status (superseded versions omitted),
 * so agent tooling can tell a model which integrations, operations and repositories it
 * may use. Revoked and expired grants stay listed: tooling then still sends the request,
 * and /execute returns (and audits) the authoritative denial. Read-only; reveals nothing
 * about other agents.
 */
/** Operation shapes for the providers of the agent's grants (for typed agent tools). */
export async function getAgentOperations(authorization: string | undefined, onPreviousKey?: (expiresAt: string) => void): Promise<{ status: 200; body: AgentOperationsBody } | { status: 401 }> {
  const caller = await authenticateCaller(authorization, onPreviousKey);
  if (!caller) return { status: 401 };
  const agent = caller.agent;
  const [grants, integrations] = await Promise.all([grantRepo.listGrants(agent.organizationId, { agentId: agent.id }), integrationRepo.listIntegrations(agent.organizationId)]);
  const byId = new Map(integrations.map((i) => [i.id, i]));
  const keys = [...new Set(grants.filter((g) => g.storedStatus !== 'SUPERSEDED' && byId.has(g.integrationId) && (!caller.delegation || g.id === caller.delegation.delegation.grantId)).map((g) => byId.get(g.integrationId)!.provider))].sort();
  const entries = keys.flatMap((k) => registry.entry(k) ?? []);
  const field = (name: string, f: { label: string; pattern: string; caseInsensitive: boolean; example?: string }) => ({ name, label: f.label, pattern: f.pattern, case_insensitive: f.caseInsensitive, example: f.example ?? null });
  return {
    status: 200,
    body: {
      version: entries.map((e) => `${e.definition.key}@${e.definition.version}:${e.digest ?? 'bundled'}`).join(','),
      providers: entries.map(({ definition: d }) => ({
        key: d.key,
        name: d.name,
        description: d.description,
        version: d.version,
        resource: field(d.resource.name, d.resource),
        resource_fields: Object.entries(d.resourceFields).map(([n, f]) => field(n, f)),
        operations: d.operations.map((o) => ({
          id: o.id,
          label: o.label,
          description: o.description,
          risk: o.risk,
          requires_resource: o.requiresResource,
          input: Object.entries(o.input).map(([n, f]) => ({ name: n, type: f.type, label: f.label ?? null, required: f.required, max_length: f.maxLength ?? null })),
        })),
      })),
    },
  };
}

export async function getCapabilities(authorization: string | undefined, onPreviousKey?: (expiresAt: string) => void): Promise<{ status: 200; body: AgentCapabilitiesBody } | { status: 401 }> {
  const caller = await authenticateCaller(authorization, onPreviousKey);
  if (!caller) return { status: 401 };
  const agent = caller.agent;
  const dlg = caller.delegation?.delegation ?? null;
  const [org, grants, integrations] = await Promise.all([
    orgRepo.getOrganization(agent.organizationId),
    grantRepo.listGrants(agent.organizationId, { agentId: agent.id }),
    integrationRepo.listIntegrations(agent.organizationId),
  ]);
  const byId = new Map(integrations.map((i) => [i.id, i]));
  // A sub-agent sees only its delegated grant, narrowed to the delegation.
  const visible = grants.filter((g) => g.storedStatus !== 'SUPERSEDED' && byId.has(g.integrationId) && (!dlg || g.id === dlg.grantId));
  return {
    status: 200,
    body: {
      agent: { id: agent.id, name: agent.name, status: agent.status, organization: org?.slug ?? '' },
      ...(dlg ? { delegation: await delegationAgentBody(dlg) } : {}),
      grants: visible.map((g) => {
        const i = byId.get(g.integrationId)!;
        return {
          grant_id: g.id,
          name: g.name,
          status: effectiveGrantStatus(g),
          integration_id: i.id,
          integration_name: i.displayName,
          provider: i.provider,
          integration_available: i.credentialStatus === 'CONNECTED',
          operations: dlg ? g.scopes.filter((o) => dlg.operations.includes(o)) : g.scopes,
          repositories: dlg && dlg.resources.length ? dlg.resources : g.resourceConstraints.repositories,
          rate_limit_per_minute: g.rateLimitPerMinute,
          max_requests_per_day: g.maxRequestsPerDay ?? null,
          max_writes_per_hour: g.maxWritesPerHour ?? null,
          on_behalf_of: g.onBehalfOf ?? 'ALLOWED',
          allowed_user_groups: g.allowedUserGroups ?? [],
          valid_from: g.validFrom,
          expires_at: dlg && dlg.expiresAt < g.expiresAt ? dlg.expiresAt : g.expiresAt,
        };
      }),
    },
  };
}
