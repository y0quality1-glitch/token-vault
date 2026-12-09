import { type AuditChainTable, type ChainVerification, type IntegrityReport } from '@token-vault/shared';
import { config } from '../../config';
import { auditAnchorSignatureValid, parseAuditAnchor } from '../../lib/audit-anchor';
import { HttpError } from '../../lib/errors';
import { auditRepo } from '../../store/repos';
import { anchorInput, anchorsFor } from './anchoring';
import { verify, type AnchorInput } from './chain';

/** The integrity of both audit hash chains (lists: AccessRequestService and AuditEventService). */
export default class AuditLogService {
  /**
   * Verifies both audit hash chains for the organization: signatures with a key outside the
   * database, and every anchor (database, file, S3) so that deleted newest records show (H4b).
   */
  async verifyIntegrity(orgId: string): Promise<IntegrityReport> {
    const tables: AuditChainTable[] = ['audit_events', 'access_requests'];
    const chains = await Promise.all(tables.map((table) => this.verifyChain(orgId, table)));
    return { ok: chains.every((c) => c.ok), verifiedAt: new Date().toISOString(), chains };
  }

  /**
   * Checks one chain against an anchor kept elsewhere (pasted in the console, or from the CLI):
   * the copy that matters most when the database's own anchors may have been removed too.
   */
  async verifyAnchor(orgId: string, raw: unknown): Promise<ChainVerification> {
    const anchor = parseAuditAnchor(typeof raw === 'string' ? safeJson(raw) : raw);
    if (!anchor) throw new HttpError(400, 'INVALID_ANCHOR', 'This is not a Token Vault audit anchor (a JSON object with "type": "token-vault.audit-anchor").');
    if (anchor.org !== orgId) throw new HttpError(400, 'ANCHOR_OTHER_ORGANIZATION', 'This anchor belongs to another organization.');
    if (!auditAnchorSignatureValid(anchor)) throw new HttpError(400, 'ANCHOR_SIGNATURE_INVALID', 'The anchor\'s signature does not verify: it was changed, or signed with a different anchor key.');
    return this.verifyChain(orgId, anchor.table, [anchorInput(anchor, 'provided', 'provided')]);
  }

  private async verifyChain(orgId: string, table: AuditChainTable, extra: AnchorInput[] = []): Promise<ChainVerification> {
    const { rows, legacy } = await auditRepo.chainRows(table, orgId);
    const { anchors, unavailable } = await anchorsFor(orgId, table, rows.at(-1)?.seq ?? 0);
    return { ...verify(config.auditSigningKey, table, orgId, rows, legacy, [...anchors, ...extra]), anchorSourcesUnavailable: unavailable };
  }
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}
