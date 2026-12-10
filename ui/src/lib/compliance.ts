// Helpers for the Compliance screen: the end of a chosen day as the daemon
// wants it, and what can be done about a control in each state.
import type { CheckResult, ComplianceStatus, ControlResult } from '../gen/contracts';

/**
 * Unix seconds for the end (23:59:59 UTC) of a `YYYY-MM-DD` day, or null when
 * the text is not a real date. A day already over is refused by the screen,
 * not here.
 */
export function endOfDay(day: string): number | null {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!match) return null;
  const [year, month, date] = [Number(match[1]), Number(match[2]), Number(match[3])];
  const ms = Date.UTC(year, month - 1, date, 23, 59, 59);
  const back = new Date(ms);
  // Date.UTC rolls 2026-02-31 into March: that is not the day that was typed.
  if (back.getUTCFullYear() !== year || back.getUTCMonth() !== month - 1) return null;
  return Math.floor(ms / 1000);
}

export type Answer = 'attest' | 'except';

/** What a person can answer for a control in this state. */
export function answersFor(status: ComplianceStatus): Answer[] {
  switch (status) {
    case 'needs_attestation':
      return ['attest', 'except'];
    case 'non_compliant':
    case 'not_assessed':
      return ['except'];
    default:
      return [];
  }
}

/** The checks of a control that did not pass, not counting what does not apply. */
export function failing(control: ControlResult): CheckResult[] {
  return (control.checks ?? []).filter((c) => c.outcome === 'fail');
}
