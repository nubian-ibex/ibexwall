// Pure helpers for findings: which ones are problems, which belong to a
// check, how to filter and order them, and the fix one of them carries
// (ADR-0054). Finding text is untrusted display text: nothing here builds
// markup from it.
import type { Finding } from '../gen/contracts';

export type SeverityName = Finding['severity'];

const ORDER: SeverityName[] = ['critical', 'high', 'medium', 'low', 'info'];

/** What a plugin found about the machine, not something wrong with it. */
export function isNote(finding: Finding): boolean {
  return finding.id.startsWith('detect.') || finding.id === 'hardening.state';
}

/** The problems: open and not a note. */
export function problems(findings: Finding[]): Finding[] {
  return findings.filter((f) => f.status === 'open' && !isNote(f));
}

/** Most serious first; the same severity keeps the order it came in. */
export function bySeverity(findings: Finding[]): Finding[] {
  const rank = (f: Finding) => ORDER.indexOf(f.severity);
  return [...findings].sort((a, b) => rank(a) - rank(b));
}

/**
 * The findings that explain a check: the one with its id, and those whose id
 * continues it (`mounts.tmp` is explained by `mounts.tmp.open`). Some plugins
 * report one check and name each finding by what they found
 * (`sysctl.hardening` and `sysctl.kernel.kptr_restrict`, `ports.exposed_services`
 * and `ports.tcp.22`): then the plugin's name is the link. The posture plugin
 * reports many checks and names each finding like its check, so it never gets
 * that fallback, or one failure would be explained by all the others.
 */
export function explaining(checkId: string, findings: Finding[]): Finding[] {
  const exact = findings.filter((f) => f.id === checkId || f.id.startsWith(`${checkId}.`));
  if (exact.length > 0) return exact;
  const [family] = checkId.split('.');
  if (!family || family === 'posture' || !checkId.includes('.')) return [];
  return findings.filter((f) => f.id.startsWith(`${family}.`));
}

export interface FindingFilter {
  severity: SeverityName | 'all';
  plugin: string | 'all';
}

export const NO_FILTER: FindingFilter = { severity: 'all', plugin: 'all' };

export function filterFindings(findings: Finding[], filter: FindingFilter): Finding[] {
  return findings.filter(
    (f) =>
      (filter.severity === 'all' || f.severity === filter.severity) &&
      (filter.plugin === 'all' || f.plugin === filter.plugin),
  );
}

/** The plugins that have a finding in the list, for the filter. */
export function pluginsOf(findings: Finding[]): string[] {
  return [...new Set(findings.map((f) => f.plugin))].sort();
}

/** The severities in use, most serious first, for the filter. */
export function severitiesOf(findings: Finding[]): SeverityName[] {
  const present = new Set(findings.map((f) => f.severity));
  return ORDER.filter((s) => present.has(s));
}

export interface Fix {
  plugin: string;
  patch: Record<string, unknown>;
}

/** The change that fixes a finding, when its plugin offered one to click. */
export function fixOf(finding: Finding): Fix | null {
  const patch = finding.remediation?.patch;
  return patch && typeof patch === 'object' ? { plugin: finding.plugin, patch } : null;
}

/** One fix per plugin and patch: the same change is never queued twice. */
export function uniqueFixes(findings: Finding[]): Fix[] {
  const seen = new Set<string>();
  const out: Fix[] = [];
  for (const finding of findings) {
    const fix = fixOf(finding);
    if (!fix) continue;
    const key = `${fix.plugin}\u0000${JSON.stringify(fix.patch)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(fix);
  }
  return out;
}
