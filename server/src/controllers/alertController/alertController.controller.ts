import { PERMISSIONS } from '@token-vault/shared';
import { APP_ROUTES } from '../../core/AppRoutes';
import { addsSiemReader, dualControl, relaxesAlerting } from '../../middlewares/dual-control.middleware';
import { orgCtx, requirePermission, requireRecentMfa } from '../../middlewares/auth.middleware';
import AlertService from '../../services/alertService/alertService.service';
import { BaseController, Reply } from '../baseController';
import { adminGuards } from '../guards';

/**
 * /api/v1/alert: alerts on unusual agent activity, their rules, and SIEM readers (hardening H4c).
 *   POST /getall          `{status?, rule?, agentId?, limit?}` newest first, with open counts   audit:read
 *   GET  /getbyid/:id                                                                       audit:read
 *   POST /acknowledge     `{id, note?}` someone is looking                                    alert:manage
 *   POST /resolve         `{id, note?}` done                                                  alert:manage
 *   POST /checkNow        run the rules for this organization now                             alert:manage
 *   POST /getSettings     rules and working hours                                             audit:read
 *   POST /saveSettings    `{rules, workingHours}`; relaxing them can need a second person     alert:manage + recent MFA
 *   POST /getReaders      SIEM readers                                                        alert:manage
 *   POST /createReader    `{name}`; the key is returned once (201)                            alert:manage + recent MFA
 *   POST /revokeReader    `{id}`                                                              alert:manage
 */
export class AlertController extends BaseController {
  constructor(private readonly service = new AlertService()) {
    super(APP_ROUTES.ALERT, 'Alert', adminGuards);
  }

  protected _initialiseRoutes(): void {
    const read = requirePermission(PERMISSIONS.AUDIT_READ);
    const manage = requirePermission(PERMISSIONS.ALERT_MANAGE);
    const id = (body: unknown) => String((body as { id?: unknown } | undefined)?.id ?? '');
    const note = (body: unknown) => (body as { note?: string } | undefined)?.note;
    this.route('post', '/getall', [read], (req) => this.service.list(orgCtx(req).org.id, req.body ?? {}));
    this.route('get', '/getbyid/:id', [read], (req) => this.service.get(orgCtx(req).org.id, String(req.params.id)));
    this.route('post', '/acknowledge', [manage], (req) => this.service.setStatus(orgCtx(req), id(req.body), 'ACKNOWLEDGED', note(req.body)));
    this.route('post', '/resolve', [manage], (req) => this.service.setStatus(orgCtx(req), id(req.body), 'RESOLVED', note(req.body)));
    this.route('post', '/checkNow', [manage], (req) => this.service.checkNow(orgCtx(req)));
    this.route('post', '/getSettings', [read], (req) => this.service.settings(orgCtx(req).org.id));
    this.route('post', '/saveSettings', [manage, requireRecentMfa, dualControl('security_settings', relaxesAlerting)], (req) => this.service.saveSettings(orgCtx(req), req.body));
    this.route('post', '/getReaders', [manage], (req) => this.service.readers(orgCtx(req).org.id));
    this.route('post', '/createReader', [manage, requireRecentMfa, dualControl('security_settings', addsSiemReader)], async (req) => new Reply(await this.service.createReader(orgCtx(req), req.body?.name), 201));
    this.route('post', '/revokeReader', [manage], (req) => this.service.revokeReader(orgCtx(req), id(req.body)));
  }
}
