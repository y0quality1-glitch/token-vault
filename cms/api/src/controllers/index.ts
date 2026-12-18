import { APIHealthCheckController } from './apiHealthController/apiHealthController.controller';
import { ApplicationController } from './applicationController/applicationController.controller';
import { AuditController } from './auditController/auditController.controller';
import { AuthController } from './authController/authController.controller';
import type { BaseController } from './baseController';
import { APP_ROUTES } from '../core/AppRoutes';
import ApplicationService from '../services/applicationService/applicationService.service';
import { VersionController } from './versionController/versionController.controller';

/** Every admin controller, mounted under PATH. Register new modules here (and in APP_ROUTES). */
export const controllers = (): BaseController[] => [new APIHealthCheckController(), new AuthController(), new ApplicationController(), new ApplicationController(APP_ROUTES.SECRET_TYPE, new ApplicationService('secret_type')), new ApplicationController(APP_ROUTES.DOCS_PAGE, new ApplicationService('docs_page')), new VersionController(), new AuditController()];
