import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import type { ComplianceStatus } from '../gen/contracts';
import { app } from '../lib/app.svelte';
import { changes } from '../lib/changes.svelte';
import { FixtureTransport } from '../lib/fixtures';
import { i18n } from '../lib/i18n.svelte';
import Compliance from './Compliance.svelte';

async function open(statuses: ComplianceStatus[]) {
  const transport = new FixtureTransport('attention');
  transport.getCompliance = async (framework: string) => ({
    framework,
    version: '1.0',
    evaluated_at: '2026-11-01T12:00:00Z',
    controls: statuses.map((status, n) => ({ control_id: `t.${n}`, title: `t ${n}`, status })),
  });
  app.useTransport(transport);
  render(Compliance);
  await fireEvent.click(await screen.findByRole('button', { name: /IbexWall Baseline/ }));
  await screen.findByText('t.0');
}

describe('Compliance', () => {
  beforeEach(() => i18n.set('en'));

  it('says every control holds, leaving out the ones that do not apply', async () => {
    await open(['compliant', 'compliant', 'not_applicable']);
    expect(screen.getByRole('status')).toHaveTextContent('100%');
  });

  it('never counts an accepted exception as compliant', async () => {
    await open(['compliant', 'excepted']);
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('claims nothing when no control applies', async () => {
    await open(['not_applicable']);
    expect(screen.queryByRole('status')).toBeNull();
  });

  async function show() {
    const transport = new FixtureTransport('attention');
    app.useTransport(transport);
    render(Compliance);
    await app.refresh();
    // The first framework opens by itself.
    await screen.findByText('baseline.secure-boot');
    return transport;
  }

  it('opens the first framework at once', async () => {
    await show();
    expect(screen.getByRole('button', { name: /IbexWall Baseline/ })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
  });

  it('lists the checks of a control and why the failing ones fail', async () => {
    await show();
    const control = screen.getByText('baseline.secure-boot').closest('details')!;
    await fireEvent.click(within(control).getByText('Secure Boot and kernel lockdown are active'));
    // The checks, each with its outcome in words.
    expect(within(control).getAllByText('Attention').length).toBeGreaterThan(0);
    // And the finding that explains the failing one.
    expect(within(control).getAllByRole('article').length).toBeGreaterThan(0);
  });

  it('queues every fix the unmet controls offer and opens one review', async () => {
    await show();
    await fireEvent.click(screen.getByRole('button', { name: /apply what is missing \(1\)/i }));
    expect(changes.panel).toHaveLength(1);
    expect(changes.panel?.[0]).toMatchObject({
      plugin: 'system.sysctl',
      patch: { preset: 'recommended' },
    });
    changes.close();
    changes.discard();
  });

  it("takes a person's attestation and the control then holds", async () => {
    const transport = await show();
    const control = screen.getByText('baseline.backups').closest('details')!;
    await fireEvent.click(within(control).getByText('Backups are taken and tested'));
    await fireEvent.click(within(control).getByRole('button', { name: /confirm this holds/i }));
    await fireEvent.input(within(control).getByLabelText('Who answers for it'), {
      target: { value: 'Ana' },
    });
    await fireEvent.input(within(control).getByLabelText('What holds'), {
      target: { value: 'Nightly backup, restore tested in November' },
    });
    await fireEvent.click(within(control).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(transport.answers.get('baseline.backups')).toBe('attested'));
    await waitFor(() =>
      expect(
        within(screen.getByText('baseline.backups').closest('li')!).getByText('Compliant'),
      ).toBeVisible(),
    );
  });

  it('refuses an exception with no end date, and a day that has passed', async () => {
    const transport = await show();
    const control = screen.getByText('baseline.backups').closest('details')!;
    await fireEvent.click(within(control).getByText('Backups are taken and tested'));
    await fireEvent.click(within(control).getByRole('button', { name: /record an exception/i }));
    await fireEvent.input(within(control).getByLabelText('Who answers for it'), {
      target: { value: 'Ana' },
    });
    await fireEvent.input(within(control).getByLabelText('Why it is accepted'), {
      target: { value: 'Offsite copy is being set up' },
    });
    await fireEvent.click(within(control).getByRole('button', { name: 'Save' }));
    expect(await within(control).findByRole('alert')).toHaveTextContent(/end date/i);
    await fireEvent.input(within(control).getByLabelText(/ends on/i), {
      target: { value: '2020-01-01' },
    });
    await fireEvent.click(within(control).getByRole('button', { name: 'Save' }));
    expect(await within(control).findByRole('alert')).toHaveTextContent(
      /date that has not passed/i,
    );
    expect(transport.answers.size).toBe(0);
  });
});
