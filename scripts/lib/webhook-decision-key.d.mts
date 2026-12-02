/** A new random seed for WEBHOOK_DECISION_KEY. */
export function newDecisionSeed(): string;
/** The public key ("ed25519:<x>") webhooks pin for a seed (CONTROL_PLANE_DECISION_KEYS). */
export function decisionPublicKey(seed: string): string;
