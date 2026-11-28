import { fireEvent, render, screen } from '@testing-library/svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import type { ComplianceStatus } from '../gen/contracts';
import { app } from '../lib/app.svelte';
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
});
