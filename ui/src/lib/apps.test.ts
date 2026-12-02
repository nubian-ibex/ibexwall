import { describe, expect, it } from 'vitest';
import type { AppEntry } from '../gen/contracts';
import {
  canBlock,
  chartBars,
  counts,
  displayName,
  filterApps,
  formatBytes,
  initialOf,
  isActive,
  isNew,
  kindKey,
  modeAvailable,
  unavailableKey,
  volumeOf,
} from './apps';

const NOW = new Date('2026-11-03T12:00:00Z');

const app = (over: Partial<AppEntry>): AppEntry => ({
  key: 'cli:/usr/bin/curl',
  kind: 'cli',
  id: '',
  exe_path: '/usr/bin/curl',
  package: 'curl',
  first_seen: '2026-11-01T00:00:00Z',
  last_seen: '2026-11-03T11:58:00Z',
  connections: 3,
  destinations: 2,
  mode: 'monitor',
  ...over,
});

describe('modeAvailable', () => {
  const running = { running: true, reason: null };

  it('needs the monitor running', () => {
    expect(modeAvailable(app({}), null)).toBe(false);
    expect(modeAvailable(app({}), { running: false, reason: 'off' })).toBe(false);
    expect(modeAvailable(app({}), running)).toBe(true);
  });

  it('does not offer Ask for containers, and says why', () => {
    const container = app({ kind: 'container' });
    expect(modeAvailable(container, running, 'ask')).toBe(false);
    expect(unavailableKey(container, running, 'ask')).toBe('apps-mode-unavailable-container');
    expect(modeAvailable(container, running, 'block')).toBe(true);
    expect(modeAvailable(app({ kind: 'cli' }), running, 'ask')).toBe(true);
  });

  it('withholds executable-matched apps when the kernel gives no exec tracing', () => {
    const limited = { running: true, reason: 'kernel-side exec capture is off (x)' };
    expect(modeAvailable(app({ kind: 'cli' }), limited)).toBe(false);
    // Services, Flatpaks, snaps and containers are matched by cgroup.
    for (const kind of ['flatpak', 'snap', 'system_service', 'container']) {
      expect(modeAvailable(app({ kind }), limited)).toBe(true);
    }
  });
});

describe('displayName', () => {
  it('derives a readable name from each kind of identity', () => {
    expect(displayName(app({ kind: 'flatpak', id: 'org.mozilla.firefox' }))).toBe('Firefox');
    expect(displayName(app({ kind: 'desktop_app', id: 'firefox' }))).toBe('Firefox');
    expect(displayName(app({ kind: 'flatpak', id: 'org.telegram.desktop' }))).toBe('Telegram');
    expect(displayName(app({ kind: 'flatpak', id: 'com.spotify.Client' }))).toBe('Spotify');
    // Nothing before the generic word: keep it rather than show nothing.
    expect(displayName(app({ kind: 'flatpak', id: 'desktop' }))).toBe('Desktop');
    expect(displayName(app({ kind: 'snap', id: 'snap.snap-store.ubuntu-software' }))).toBe(
      'Snap-store',
    );
    expect(displayName(app({ kind: 'system_service', id: 'sshd.service' }))).toBe('sshd');
    expect(displayName(app({ kind: 'container', id: 'container:0123456789ab' }))).toBe(
      'container:0123456789ab',
    );
    expect(displayName(app({}))).toBe('curl');
    expect(displayName(app({ kind: 'unknown', exe_path: null, key: 'unknown:?' }))).toBe(
      'unknown:?',
    );
  });

  it('picks a letter, even for odd names', () => {
    expect(initialOf(app({}))).toBe('C');
    expect(initialOf(app({ kind: 'unknown', exe_path: '/tmp/éclair' }))).toBe('É');
    expect(initialOf(app({ kind: 'unknown', exe_path: null, key: '' }))).toBe('?');
  });
});

describe('kinds, filters and search', () => {
  it('maps every known kind to a label and falls back for the rest', () => {
    expect(kindKey(app({ kind: 'flatpak' }))).toBe('apps-kind-flatpak');
    expect(kindKey(app({ kind: 'system_service' }))).toBe('apps-kind-system_service');
    expect(kindKey(app({ kind: 'something-new' }))).toBe('apps-kind-unknown');
  });

  it('knows what is connected now and what is new', () => {
    expect(isActive(app({}), NOW)).toBe(true);
    expect(isActive(app({ last_seen: '2026-11-03T11:00:00Z' }), NOW)).toBe(false);
    expect(isActive(app({ last_seen: 'garbage' }), NOW)).toBe(false);
    expect(isNew(app({ first_seen: '2026-11-03T08:00:00Z' }), NOW)).toBe(true);
    expect(isNew(app({}), NOW)).toBe(false);
  });

  it('counts and filters consistently', () => {
    const apps = [
      app({ key: 'a', id: 'a' }),
      app({ key: 'b', last_seen: '2026-11-02T00:00:00Z', first_seen: '2026-11-03T10:00:00Z' }),
    ];
    expect(counts(apps, NOW)).toEqual({ all: 2, active: 1, new: 1 });
    expect(filterApps(apps, 'active', '', NOW).map((a) => a.key)).toEqual(['a']);
    expect(filterApps(apps, 'new', '', NOW).map((a) => a.key)).toEqual(['b']);
  });

  it('searches name, key, executable and package without caring about case', () => {
    const apps = [
      app({
        key: 'flatpak:org.a.Telegram',
        kind: 'flatpak',
        id: 'org.a.Telegram',
        exe_path: null,
        package: null,
      }),
      app({}),
    ];
    expect(filterApps(apps, 'all', 'TELEG', NOW)).toHaveLength(1);
    expect(filterApps(apps, 'all', '/usr/bin', NOW)).toHaveLength(1);
    expect(filterApps(apps, 'all', 'curl', NOW)).toHaveLength(1);
    expect(filterApps(apps, 'all', '  ', NOW)).toHaveLength(2);
    expect(filterApps(apps, 'all', 'zzz', NOW)).toHaveLength(0);
  });

  it('offers blocking only for Flatpak apps', () => {
    expect(canBlock(app({ kind: 'flatpak' }))).toBe(true);
    for (const kind of ['snap', 'cli', 'system_service', 'container', 'desktop_app']) {
      expect(canBlock(app({ kind }))).toBe(false);
    }
  });
});

describe('traffic volume', () => {
  it('writes bytes in decimal units, in the language of the person', () => {
    expect(formatBytes(0, 'en')).toBe('0 byte');
    expect(formatBytes(999, 'en')).toBe('999 byte');
    expect(formatBytes(1_500, 'en')).toBe('1.5 kB');
    expect(formatBytes(412_000_000, 'en')).toBe('412 MB');
    expect(formatBytes(1_500_000_000, 'pt-BR')).toBe('1,5 GB');
    expect(formatBytes(-5, 'en')).toBe('0 byte');
    // Past the largest unit it stays in terabytes.
    expect(formatBytes(3e15, 'en')).toBe('3,000 TB');
  });

  it('sums both ways, and counts an app the kernel never counted as zero', () => {
    expect(volumeOf(app({ sent_24h: 5, received_24h: 7 }))).toBe(12);
    expect(volumeOf(app({}))).toBe(0);
  });

  const point = (sent: number, received: number) => ({
    start: '2026-11-03T12:00:00Z',
    sent,
    received,
  });

  it('scales the bars to the busiest step, received below and sent above', () => {
    const { bars, peak } = chartBars([point(0, 0), point(50, 50), point(0, 100)], 30, 10);
    expect(peak).toBe(100);
    expect(bars).toHaveLength(3);
    expect(bars[0]!.receivedHeight + bars[0]!.sentHeight).toBe(0);
    expect(bars[1]).toMatchObject({ receivedHeight: 5, sentHeight: 5, receivedY: 5, sentY: 0 });
    expect(bars[2]).toMatchObject({ receivedHeight: 10, sentHeight: 0, receivedY: 0 });
    expect(bars.map((bar) => bar.x)).toEqual([0, 10, 20]);
  });

  it('keeps a trickle visible and never draws outside the chart', () => {
    const { bars } = chartBars([point(1, 0), point(0, 1_000_000)], 20, 40);
    expect(bars[0]!.sentHeight).toBe(1);
    for (const bar of bars) {
      expect(bar.sentY).toBeGreaterThanOrEqual(0);
      expect(bar.receivedY + bar.receivedHeight).toBeLessThanOrEqual(40);
    }
  });

  it('draws nothing for no points and flat bars for no traffic', () => {
    expect(chartBars([], 20, 40)).toEqual({ bars: [], peak: 0 });
    const flat = chartBars([point(0, 0), point(0, 0)], 20, 40);
    expect(flat.bars.every((bar) => bar.receivedHeight === 0 && bar.sentHeight === 0)).toBe(true);
  });
});
