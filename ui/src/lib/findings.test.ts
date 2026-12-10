import { describe, expect, it } from 'vitest';
import type { Finding } from '../gen/contracts';
import {
  NO_FILTER,
  bySeverity,
  explaining,
  filterFindings,
  fixOf,
  isNote,
  pluginsOf,
  problems,
  severitiesOf,
  uniqueFixes,
} from './findings';

const finding = (over: Partial<Finding>): Finding => ({
  id: 'posture.sudo_nopasswd',
  plugin: 'system.posture',
  severity: 'medium',
  title_key: 't',
  summary_key: 's',
  args: {},
  references: [],
  status: 'open',
  detected_at: '2026-12-09T12:00:00Z',
  ...over,
});

describe('findings', () => {
  it('keeps notes and settled findings out of the problems', () => {
    const list = [
      finding({ id: 'a' }),
      finding({ id: 'detect.dns' }),
      finding({ id: 'hardening.state' }),
      finding({ id: 'b', status: 'accepted_risk' }),
      finding({ id: 'c', status: 'resolved' }),
    ];
    expect(problems(list).map((f) => f.id)).toEqual(['a']);
    expect(isNote(list[1]!)).toBe(true);
  });

  it('orders by severity and keeps the order of equals', () => {
    const list = [
      finding({ id: 'l1', severity: 'low' }),
      finding({ id: 'c', severity: 'critical' }),
      finding({ id: 'l2', severity: 'low' }),
      finding({ id: 'h', severity: 'high' }),
    ];
    expect(bySeverity(list).map((f) => f.id)).toEqual(['c', 'h', 'l1', 'l2']);
  });

  it('finds what explains a check by its id or the ids that continue it', () => {
    const list = [
      finding({ id: 'sysctl.kernel.kptr_restrict' }),
      finding({ id: 'sysctl.hardening' }),
      finding({ id: 'sysctlx.other' }),
      finding({ id: 'ssh.password' }),
    ];
    expect(explaining('sysctl', list).map((f) => f.id)).toEqual([
      'sysctl.kernel.kptr_restrict',
      'sysctl.hardening',
    ]);
    expect(explaining('sysctl.hardening', list).map((f) => f.id)).toEqual(['sysctl.hardening']);
    expect(explaining('nothing', list)).toEqual([]);
    // One check per plugin, findings named by what was found.
    const found = [finding({ id: 'ports.tcp.22' }), finding({ id: 'posture.firewall' })];
    expect(explaining('ports.exposed_services', found).map((f) => f.id)).toEqual(['ports.tcp.22']);
    // The posture plugin's checks are not explained by each other's findings.
    expect(explaining('posture.lockdown', found)).toEqual([]);
  });

  it('filters by severity and plugin, and lists what is in use', () => {
    const list = [
      finding({ id: 'a', severity: 'high', plugin: 'x' }),
      finding({ id: 'b', severity: 'low', plugin: 'y' }),
      finding({ id: 'c', severity: 'high', plugin: 'y' }),
    ];
    expect(filterFindings(list, NO_FILTER)).toHaveLength(3);
    expect(filterFindings(list, { severity: 'high', plugin: 'all' }).map((f) => f.id)).toEqual([
      'a',
      'c',
    ]);
    expect(filterFindings(list, { severity: 'high', plugin: 'y' }).map((f) => f.id)).toEqual(['c']);
    expect(pluginsOf(list)).toEqual(['x', 'y']);
    expect(severitiesOf(list)).toEqual(['high', 'low']);
  });

  it('offers a fix only when the plugin gave a patch, and never twice', () => {
    const withFix = (id: string, patch: Record<string, unknown>) =>
      finding({ id, plugin: 'system.sysctl', remediation: { patch, plan_template: 'x' } });
    const list = [
      withFix('a', { preset: 'recommended' }),
      withFix('b', { preset: 'recommended' }),
      withFix('c', {}),
      finding({ id: 'd', remediation: { plan_template: 'ssh.harden' } }),
      finding({ id: 'e' }),
    ];
    expect(fixOf(list[0]!)).toEqual({
      plugin: 'system.sysctl',
      patch: { preset: 'recommended' },
    });
    expect(fixOf(list[3]!)).toBeNull();
    expect(fixOf(list[4]!)).toBeNull();
    expect(uniqueFixes(list)).toHaveLength(2);
  });
});
