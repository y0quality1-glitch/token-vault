export { TokenVault, type AccessRequestResult, type DelegateOptions, type DelegationResult, type ExecuteOptions, type ExecuteResult, type GetSecretOptions, type GitHubOperation, type KeyOperationOptions, type KeyResult, type LeaseOptions, type SecretLease, type RequestAccessOptions, type SecretRef, type SecretValue, type TokenVaultOptions, type UserTokenSource, type WaitForApprovalOptions } from './client';
export { AccessDeniedError, ApprovalRequiredError, AuthenticationError, ExecutionFailedError, ResponseWithheldError, TokenVaultError } from './errors';
export type { WorkloadLoginResult, AgentAccessRequestBody, AgentApprovalBody, AgentCapabilitiesBody, AgentDelegationBody, AgentKeyOperationResult, AgentSecretInfo, AgentSecretLease, AgentSecretRetrieval, DecisionTokenClaims, ExecuteResponseBody, HandedOffCredential } from '@token-vault/shared';
export { DecisionTokenError, verifyDecisionToken, type VerifyDecisionOptions } from './decision';
export { injectSecrets, parseMapping, type InjectMapping, type InjectOptions } from './inject';
export { DeveloperSessionStore, completeDeviceSignIn, refreshDeveloperSession, signOutDeveloperSession, startDeviceSignIn, type DeviceSignInOptions, type StoredDeveloperSession } from './developer';
export { configDir, defaultCredentialStore, dpapiStore, fileStore, keychainStore, secretServiceStore, type CredentialStore, type Runner } from './credential-store';
export { AdminApprovalRequiredError, TokenVaultAdmin, type HeldAction, type Page, type TokenVaultAdminOptions } from './admin';
