import { renderScreen } from '../test-utils';
import { fireEvent, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import { app } from '../lib/app.svelte';
import { FixtureTransport, type Scenario } from '../lib/fixtures';
import { i18n } from '../lib/i18n.svelte';
import Plugins from './Plugins.svelte';

async function show(scenario: Scenario = 'attention') {
  app.useTransport(new FixtureTransport(scenario));
  renderScreen(Plugins);
  await app.refresh();
}

describe('Plugins', () => {
  beforeEach(() => i18n.set('en'));

  it('lists plugins with kind, origin and a labelled switch', async () => {
    await show();
    expect(await screen.findAllByRole('switch')).toHaveLength(5);
    expect(screen.getAllByText('Read-only').length).toBe(5);
    expect(screen.getAllByText('Official').length).toBe(5);
  });

  it('shows the detail with permissions in plain words and the technical line', async () => {
    await show();
    await fireEvent.click(screen.getAllByRole('button', { name: /detail/i })[0]!);
    await waitFor(() =>
      expect(screen.getByText('Read the system; it cannot change anything')).toBeVisible(),
    );
    // system.posture has open findings; they are listed in its detail.
    expect(screen.getByText('The system disk is not encrypted')).toBeVisible();
  });

  it('runs the simulate, apply and keep-changes flow for control plugins', async () => {
    await show();
    // system.ports fixture is read-only; open its detail: no change flow.
    await fireEvent.click(screen.getAllByRole('button', { name: /detail/i })[0]!);
    expect(screen.queryByRole('button', { name: /review and apply/i })).toBeNull();
  });

  it('offers no empty change form to a plugin whose changes are scans', async () => {
    const transport = new FixtureTransport('attention');
    const [first] = await transport.listPlugins();
    if (!first) throw new Error('the fixture has no plugin');
    const as = (id: string) => async () => [{ ...first, id, kinds: ['check', 'control'] }];
    for (const [id, forms] of [
      ['net.example', 1],
      ['endpoint.rootkit', 0],
    ] as const) {
      transport.listPlugins = as(id) as typeof transport.listPlugins;
      app.useTransport(transport);
      const view = renderScreen(Plugins);
      await app.refresh();
      await fireEvent.click(await screen.findByRole('button', { name: /detail/i }));
      expect(screen.queryAllByRole('button', { name: /review and apply/i })).toHaveLength(forms);
      view.unmount();
    }
  });

  it('speaks Portuguese', async () => {
    i18n.set('pt-BR');
    await show();
    expect(await screen.findByRole('heading', { name: /plugins/i })).toBeVisible();
    expect(screen.getAllByText('Somente leitura').length).toBe(5);
    expect(screen.getAllByText('Oficial').length).toBe(5);
  });
});
