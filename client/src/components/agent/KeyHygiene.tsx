import type { KeyHygieneState } from '@token-vault/shared';
import { Badge } from '@/components/ui/badge';
import { formatDateTime } from '@/lib/utils';

/**
 * Hardening H6a: an agent API key's state under the organization's key rules (Settings → Alerts):
 * refused, old, unused, or nearing its maximum age. Renders nothing for a healthy key.
 */
export function KeyHygieneBadges({ state }: { state: KeyHygieneState | undefined }) {
  if (!state) return null;
  if (state.refusedBecause) {
    return (
      <Badge tone="red" dot>
        Key refused
      </Badge>
    );
  }
  return (
    <>
      {state.old && (
        <Badge tone="amber" dot>
          Old key · {state.ageDays} days
        </Badge>
      )}
      {state.unused && (
        <Badge tone="amber" dot>
          Unused · {state.unusedDays} days
        </Badge>
      )}
    </>
  );
}

/** One sentence on what happens next to the key, for the agent page. Null when there is nothing to say. */
export function keyHygieneNote(state: KeyHygieneState | undefined): { tone: 'red' | 'amber'; text: string } | null {
  if (!state) return null;
  if (state.refusedBecause) return { tone: 'red', text: `${state.refusedBecause} Requests with it fail until then.` };
  if (state.old) return { tone: 'amber', text: `This key is ${state.ageDays} days old, past the organization's maximum. Rotate it.` };
  if (state.unused) return { tone: 'amber', text: `This key has not been used for ${state.unusedDays} days. Rotate it, or disable the agent if nothing uses it.` };
  if (state.oldAt && Date.parse(state.oldAt) - Date.now() < 14 * 86_400_000) return { tone: 'amber', text: `This key reaches the maximum age on ${formatDateTime(state.oldAt)}. Rotate it before then.` };
  return null;
}
