// Pure helpers for the Apps and network screen. Everything here treats the
// strings it receives (names, paths, domains) as untrusted display text.
import type { AppEntry, TrafficPoint } from '../gen/contracts';

export type AppFilter = 'all' | 'active' | 'new';

/** "Connected now": activity within the last five minutes. */
export const ACTIVE_WINDOW_SECONDS = 300;
/** "New": first seen within the last day. */
export const NEW_WINDOW_SECONDS = 86_400;

const KINDS = [
  'flatpak',
  'snap',
  'desktop_app',
  'system_service',
  'container',
  'cli',
  'unknown',
] as const;

/** The Fluent key of the badge that says what kind of program this is. */
export function kindKey(app: AppEntry): string {
  const kind = (KINDS as readonly string[]).includes(app.kind) ? app.kind : 'unknown';
  return `apps-kind-${kind}`;
}

const GENERIC_LAST = new Set(['desktop', 'client', 'app', 'application', 'gui', 'qt', 'gtk']);

function capitalize(text: string): string {
  return text.length === 0 ? text : text[0]!.toUpperCase() + text.slice(1);
}

function basename(path: string | null | undefined): string {
  if (!path) return '';
  const trimmed = path.replace(/\/+$/, '');
  return trimmed.slice(trimmed.lastIndexOf('/') + 1);
}

/** What the desktop entries say, by app key (see `getAppInfo`). */
export type AppDisplays = Record<string, { name?: string | null; icon?: string | null }>;

/** A readable name for an app: the desktop entry's own when it has one,
 * else derived from its identity. */
export function displayName(app: AppEntry, displays: AppDisplays = {}): string {
  const given = displays[app.key]?.name?.trim();
  if (given) return given;
  switch (app.kind) {
    case 'flatpak':
    case 'desktop_app': {
      // org.telegram.desktop and com.spotify.Client name the product one
      // segment earlier than the generic last word.
      const parts = app.id.split('.').filter((part) => part !== '');
      let name = parts.pop() ?? app.id;
      if (GENERIC_LAST.has(name.toLowerCase()) && parts.length > 0) name = parts.pop()!;
      return capitalize(name || app.id);
    }
    case 'snap': {
      // snap.<name>.<app>
      const parts = app.id.split('.');
      return capitalize(parts[1] ?? app.id);
    }
    case 'system_service':
      return app.id.replace(/\.service$/, '');
    case 'container':
      return app.id;
    default:
      return basename(app.exe_path) || app.key;
  }
}

/** The letter shown in the app's tile. */
export function initialOf(app: AppEntry, displays: AppDisplays = {}): string {
  const name = displayName(app, displays).trim();
  return name.length === 0 ? '?' : [...name][0]!.toUpperCase();
}

function secondsSince(iso: string, now: Date): number {
  const then = new Date(iso).getTime();
  return Number.isNaN(then) ? Number.POSITIVE_INFINITY : (now.getTime() - then) / 1000;
}

export function isActive(app: AppEntry, now: Date): boolean {
  return secondsSince(app.last_seen, now) <= ACTIVE_WINDOW_SECONDS;
}

export function isNew(app: AppEntry, now: Date): boolean {
  return secondsSince(app.first_seen, now) <= NEW_WINDOW_SECONDS;
}

export function counts(apps: AppEntry[], now: Date): Record<AppFilter, number> {
  return {
    all: apps.length,
    active: apps.filter((app) => isActive(app, now)).length,
    new: apps.filter((app) => isNew(app, now)).length,
  };
}

export function filterApps(
  apps: AppEntry[],
  filter: AppFilter,
  query: string,
  now: Date,
): AppEntry[] {
  const needle = query.trim().toLowerCase();
  return apps.filter((app) => {
    if (filter === 'active' && !isActive(app, now)) return false;
    if (filter === 'new' && !isNew(app, now)) return false;
    if (needle === '') return true;
    return [displayName(app), app.key, app.id, app.exe_path ?? '', app.package ?? ''].some((text) =>
      text.toLowerCase().includes(needle),
    );
  });
}

export type NetMode = 'allow' | 'monitor' | 'ask' | 'block';

/** Kinds the kernel recognises by their cgroup; the rest by executable. */
const CGROUP_KINDS = new Set(['flatpak', 'snap', 'system_service', 'container']);

/**
 * Whether a mode can be chosen for an app. Needs the monitor running; apps
 * identified by their executable also need the kernel's exec tracing, which
 * some kernels withhold (the monitor says so in its reason).
 */
export function modeAvailable(
  app: AppEntry,
  monitor: { running: boolean; reason?: string | null } | null,
  mode?: NetMode,
): boolean {
  return unavailableKey(app, monitor, mode) === null;
}

/**
 * The Fluent key that says why a mode cannot be chosen, or null when it
 * can. Ask cannot hold a container's first packet: it leaves through
 * another network namespace, where the queue rule does not run.
 */
export function unavailableKey(
  app: AppEntry,
  monitor: { running: boolean; reason?: string | null } | null,
  mode?: NetMode,
): string | null {
  if (!monitor?.running) return 'apps-mode-unavailable';
  if (mode === 'ask' && app.kind === 'container') return 'apps-mode-unavailable-container';
  if (CGROUP_KINDS.has(app.kind)) return null;
  return (monitor.reason ?? '').includes('exec capture') ? 'apps-mode-unavailable' : null;
}

/** Blocking is only offered where it works: Flatpak, system-wide. */
export function canBlock(app: AppEntry): boolean {
  return app.kind === 'flatpak';
}

const BYTE_UNITS = ['byte', 'kilobyte', 'megabyte', 'gigabyte', 'terabyte'] as const;

/** "412 MB": decimal units, as network counters give them, in the person's language. */
export function formatBytes(bytes: number, locale: string): string {
  let value = Math.max(0, bytes);
  let unit = 0;
  while (value >= 1000 && unit < BYTE_UNITS.length - 1) {
    value /= 1000;
    unit += 1;
  }
  return new Intl.NumberFormat(locale, {
    style: 'unit',
    unit: BYTE_UNITS[unit],
    unitDisplay: 'short',
    maximumFractionDigits: unit === 0 || value >= 100 ? 0 : 1,
  }).format(value);
}

/** What the app moved in the last 24 hours, both ways. */
export function volumeOf(app: AppEntry): number {
  return (app.sent_24h ?? 0) + (app.received_24h ?? 0);
}

export interface Bar {
  x: number;
  width: number;
  receivedY: number;
  receivedHeight: number;
  sentY: number;
  sentHeight: number;
}

/**
 * The bars of a chart `width` by `height`, one per point, received below
 * and sent above, scaled to the busiest step. A step that moved something
 * is at least one unit tall, so a trickle does not vanish.
 */
export function chartBars(
  points: TrafficPoint[],
  width: number,
  height: number,
): { bars: Bar[]; peak: number } {
  const peak = points.reduce((most, point) => Math.max(most, point.sent + point.received), 0);
  if (points.length === 0) return { bars: [], peak };
  const slot = width / points.length;
  const barWidth = Math.max(slot - 1, 1);
  const tall = (bytes: number) =>
    peak === 0 || bytes === 0 ? 0 : Math.max((bytes / peak) * height, 1);
  const bars = points.map((point, index) => {
    const receivedHeight = Math.min(tall(point.received), height);
    const sentHeight = Math.min(tall(point.sent), height - receivedHeight);
    return {
      x: index * slot,
      width: barWidth,
      receivedY: height - receivedHeight,
      receivedHeight,
      sentY: height - receivedHeight - sentHeight,
      sentHeight,
    };
  });
  return { bars, peak };
}
