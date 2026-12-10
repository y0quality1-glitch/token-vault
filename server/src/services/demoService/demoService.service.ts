import { ownerTransaction } from '../../databases/client';
import { asSystem } from '../../databases/scope';
import { HttpError } from '../../lib/errors';
import { resetDatabase } from '../../store/seed';
import type { AdminContext } from '../../types/express';
import { anchorChains, publishAuditResets } from '../auditService/anchoring';
import { recordEvent, userActor } from '../auditService/auditService.service';
import { resetBrokerState } from '../brokerService/brokerService.service';
import { syncSeedCredentialMetadata } from '../webhookService/webhookService.service';

type OrgContext = AdminContext & { org: { id: string; name: string } };

/** Demonstration controls. */
export default class DemoService {
  /** Restores the seeded demonstration state atomically. Sessions are preserved (seed IDs are stable). */
  async reset(ctx: OrgContext) {
    await resetDatabase();
    await asSystem('demo reset: audit reset markers', publishAuditResets); // every organization's history was replaced (H4b)
    resetBrokerState();
    await syncSeedCredentialMetadata();
    await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'demo.reset', target: { type: 'organization', id: ctx.org.id, name: ctx.org.name }, severity: 'warning' });
    return { ok: true };
  }

  /**
   * Demo only: simulates an attacker with database write access editing the newest chained
   * audit event. It bypasses the append-only trigger (as a table owner could) to show that the
   * hash chain still detects the change. Owner only, and itself audited.
   * mode "truncate": deletes the newest records instead (see truncateAudit).
   */
  async tamperAudit(ctx: OrgContext, mode: unknown = 'edit') {
    if (mode === 'truncate') return this.truncateAudit(ctx);
    if (mode !== 'edit') throw new HttpError(400, 'VALIDATION_ERROR', 'mode must be "edit" or "truncate"');
    const target = await ownerTransaction(async (tx) => {
      const [raw]: { id: string; seq: string; actor_name: string }[] = await tx.query(
        'SELECT id, seq, actor_name FROM audit_events WHERE organization_id = $1 AND seq IS NOT NULL ORDER BY seq DESC LIMIT 1',
        [ctx.org.id],
      );
      if (!raw) throw new HttpError(409, 'NOTHING_TO_TAMPER', 'This organization has no chained audit events yet');
      const row = { id: raw.id, seq: Number(raw.seq), actorName: raw.actor_name };
      await tx.query('ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only');
      await tx.query('UPDATE audit_events SET actor_name = $1 WHERE id = $2', [row.actorName + ' [edited in database]', row.id]);
      await tx.query('ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only');
      return row;
    });
    await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'demo.audit_tampered', target: { type: 'audit_event', id: target.id, name: `audit record #${target.seq}` }, severity: 'critical', metadata: { simulated: true, seq: target.seq } });
    return { ok: true, tamperedEventId: target.id, seq: target.seq };
  }

  /**
   * Demo only (H4b): deletes the three newest chained security events, as someone with database
   * access could, switching the append-only trigger off. The chain that is left verifies on its own;
   * the anchor shows the deletion. The current head is anchored first, as the hourly job would have.
   */
  async truncateAudit(ctx: OrgContext) {
    await anchorChains(ctx.org.id);
    const deleted = await ownerTransaction(async (tx) => {
      const rows: { id: string; seq: string }[] = await tx.query('SELECT id, seq FROM audit_events WHERE organization_id = $1 AND seq IS NOT NULL ORDER BY seq DESC LIMIT 3', [ctx.org.id]);
      if (rows.length < 3) throw new HttpError(409, 'NOTHING_TO_TAMPER', 'This organization has too few chained audit events yet');
      await tx.query('ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only');
      await tx.query('DELETE FROM audit_events WHERE id = ANY($1)', [rows.map((r) => r.id)]);
      await tx.query('ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only');
      return rows.map((r) => Number(r.seq)).sort((a, b) => a - b);
    });
    await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'demo.audit_truncated', target: { type: 'organization', id: ctx.org.id, name: ctx.org.name }, severity: 'critical', metadata: { simulated: true, deletedSeqs: deleted } });
    return { ok: true, deletedSeqs: deleted };
  }
}
