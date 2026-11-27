import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import type { Finding } from '../gen/contracts';
import { app } from '../lib/app.svelte';
import { changes } from '../lib/changes.svelte';
import { FixtureTransport } from '../lib/fixtures';
import { i18n } from '../lib/i18n.svelte';
import Detected from './Detected.svelte';

function note(args: Record<string, string>): Finding {
  return {
    id: 'detect.rootkit',
    plugin: 'endpoint.rootkit',
    severity: 'info',
    title_key: 'detect-dns-title',
    summary_key: 'detect-dns-title',
    args,
    references: [],
    remediation: null,
    status: 'open',
    detected_at: '2026-11-27T00:00:00Z',
  };
}

/** Shows the note the plugin has now; `state.scan` changes what it says. */
function show(scan?: string) {
  const state = { scan };
  const checked: (string | undefined)[] = [];
  const transport = new FixtureTransport('attention');
  transport.listFindings = async () => [note(state.scan ? { scan: state.scan } : {})];
  transport.runChecks = async (plugin?: string) => {
    checked.push(plugin);
    state.scan = 'available';
    return { findings: [], failed: [] };
  };
  app.useTransport(transport);
  render(Detected, { plugin: 'endpoint.rootkit' });
  return { state, checked };
}

const button = (name: string) => screen.queryByRole('button', { name });

describe('Detected, scans', () => {
  beforeEach(() => {
    i18n.set('en');
    changes.close();
  });

  it('opens the review for a scan now, or on the chosen schedule', async () => {
    show('available');
    await fireEvent.click(await screen.findByRole('button', { name: 'Scan now' }));
    expect(changes.panel?.[0]).toMatchObject({
      plugin: 'endpoint.rootkit',
      patch: { action: 'scan' },
    });
    changes.close();
    await fireEvent.change(screen.getByRole('combobox', { name: 'Repeat' }), {
      target: { value: 'weekly' },
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Schedule' }));
    expect(changes.panel?.[0]).toMatchObject({ patch: { action: 'schedule', every: 'weekly' } });
  });

  it('follows a scan: running after the change, then its end when asked', async () => {
    const { state, checked } = show('available');
    await screen.findByRole('button', { name: 'Scan now' });
    state.scan = 'running';
    changes.notify();
    await fireEvent.click(await screen.findByRole('button', { name: 'Check again' }));
    await waitFor(() => expect(button('Scan now')).not.toBeNull());
    expect(button('Check again')).toBeNull();
    expect(checked).toEqual(['endpoint.rootkit']);
  });

  it('offers no scan where the plugin cannot run one', async () => {
    show();
    await screen.findByRole('heading');
    expect(button('Scan now')).toBeNull();
    expect(button('Check again')).toBeNull();
  });
});
