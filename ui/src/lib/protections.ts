import type { CheckResult } from '../gen/contracts';

/** Overview cards group related checks under one plain-language heading. */
export type CardId =
  'boot' | 'disk' | 'firewall' | 'confinement' | 'accounts' | 'ports' | 'updates' | 'other';

export type CardState = 'ok' | 'attention' | 'unknown';

export interface Card {
  id: CardId;
  icon: string;
  state: CardState;
  checks: CheckResult[];
}

const GROUPS: { id: CardId; icon: string; ids: string[] }[] = [
  {
    id: 'boot',
    icon: 'lock-keyhole',
    ids: ['posture.secure_boot', 'posture.lockdown', 'posture.tpm2'],
  },
  { id: 'disk', icon: 'hard-drive', ids: ['posture.disk_encryption', 'posture.swap_encryption'] },
  { id: 'firewall', icon: 'brick-wall', ids: ['posture.firewall'] },
  {
    id: 'confinement',
    icon: 'box',
    ids: ['posture.mac', 'posture.tmp_mount', 'posture.shm_mount', 'posture.core_dumps'],
  },
  { id: 'accounts', icon: 'user-lock', ids: ['posture.sudo_nopasswd'] },
  { id: 'ports', icon: 'radio', ids: ['ports.exposed_services'] },
  {
    id: 'updates',
    icon: 'refresh-cw',
    // What the update and firmware plugins really report. The posture
    // plugin's three placeholders were always "not assessed".
    ids: ['vuln.cves', 'updates.automatic', 'updates.signatures', 'firmware.fwupd'],
  },
];

export function cardState(checks: CheckResult[]): CardState {
  if (checks.some((c) => c.outcome === 'fail')) return 'attention';
  if (checks.some((c) => c.outcome === 'pass')) return 'ok';
  return 'unknown';
}

/**
 * Cards only appear when at least one of their checks reported. With
 * `withOther`, the checks that belong to no card (ssh, sysctl, audit...) go
 * to a last one, so a score that falls is never caused by something that is
 * not on the screen.
 */
export function cardsFrom(results: CheckResult[], withOther = false): Card[] {
  const byId = new Map(results.map((r) => [r.id, r]));
  const cards = GROUPS.flatMap(({ id, icon, ids }) => {
    const checks = ids.flatMap((checkId) => {
      const result = byId.get(checkId);
      return result ? [result] : [];
    });
    return checks.length === 0 ? [] : [{ id, icon, state: cardState(checks), checks }];
  });
  if (withOther) {
    const grouped = new Set(GROUPS.flatMap((group) => group.ids));
    const rest = results.filter((r) => !grouped.has(r.id));
    if (rest.length > 0) {
      cards.push({
        id: 'other',
        icon: 'circle-question-mark',
        state: cardState(rest),
        checks: rest,
      });
    }
  }
  return cards;
}
