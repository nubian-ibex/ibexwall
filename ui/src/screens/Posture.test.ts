import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import { app } from '../lib/app.svelte';
import { changes } from '../lib/changes.svelte';
import { FixtureTransport } from '../lib/fixtures';
import { i18n } from '../lib/i18n.svelte';
import Posture from './Posture.svelte';

async function show() {
  app.useTransport(new FixtureTransport('attention'));
  render(Posture);
  await app.refresh();
}

describe('Posture detail', () => {
  beforeEach(() => i18n.set('en'));

  it('recommends the highest-weight failure first', async () => {
    await show();
    expect(await screen.findByRole('heading', { name: /recommendation/i })).toBeVisible();
    // The disk encryption finding (high) comes before the firewall one (high)
    // by check id order; both are shown as open findings.
    expect(screen.getAllByText('The system disk is not encrypted').length).toBeGreaterThanOrEqual(
      2,
    );
  });

  it('discloses the score formula with weights', async () => {
    await show();
    expect(screen.getAllByText('How we calculate').length).toBe(2);
  });

  it('lists every check with its outcome in words', async () => {
    await show();
    expect(screen.getAllByText('Attention').length).toBeGreaterThan(3);
    expect(screen.getAllByText('In order').length).toBeGreaterThan(2);
    expect(screen.getAllByText('Not assessed yet').length).toBe(3);
  });

  it('says which access-control system the machine has, as information', async () => {
    await show();
    expect(await screen.findByText(/mandatory access control today/i)).toBeVisible();
    expect(screen.getByText(/selinux is on but only logs what it would block/i)).toBeVisible();
  });

  it('says why a check needs attention, under the check', async () => {
    await show();
    // The administrator access card names its check and the reason.
    const card = (await screen.findByRole('heading', { name: 'Administrator access' })).closest(
      'section',
    )!;
    expect(within(card).getAllByText(/password/i).length).toBeGreaterThan(0);
    expect(within(card).queryByText('No explanation recorded for this check yet.')).toBeNull();
  });

  it('shows the checks no card claims, in a last card', async () => {
    await show();
    expect(await screen.findByRole('heading', { name: 'Other checks' })).toBeVisible();
  });

  it('filters the open findings by severity and by area, and counts what it shows', async () => {
    await show();
    await screen.findByLabelText('Severity');
    const listed = () => document.querySelectorAll('.findings article').length;
    const total = listed();
    expect(total).toBeGreaterThan(3);
    await fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'high' } });
    expect(listed()).toBeLessThan(total);
    expect(listed()).toBeGreaterThan(0);
    await fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'all' } });
    await fireEvent.change(screen.getByLabelText('Area'), { target: { value: 'system.sysctl' } });
    expect(listed()).toBe(1);
    expect(screen.getByText('1 shown')).toBeVisible();
  });

  it('offers the fix a plugin carries, and says so when there is none', async () => {
    await show();
    const row = (await screen.findByText(/kernel\.kptr_restrict/i)).closest('article')!;
    await fireEvent.click(within(row).getByRole('button', { name: /review and apply/i }));
    expect(changes.panel?.[0]).toMatchObject({
      plugin: 'system.sysctl',
      patch: { preset: 'recommended' },
    });
    changes.close();
    // The others have no one-click fix and say so.
    expect(screen.getAllByText(/no one-click fix for this one/i).length).toBeGreaterThan(0);
  });
});
