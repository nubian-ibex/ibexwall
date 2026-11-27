<script lang="ts">
  // Starting a scan, now or on a schedule, through the usual review. While
  // one runs there is nothing to start, only a way to ask whether it ended.
  import { app } from '../lib/app.svelte';
  import { changes } from '../lib/changes.svelte';
  import { t } from '../lib/i18n.svelte';
  import Button from './Button.svelte';

  let {
    plugin,
    state: scan,
    onchecked,
  }: {
    plugin: string;
    /** What the plugin's note says: `available` or `running`. */
    state: string;
    onchecked: () => void;
  } = $props();

  let every = $state('daily');
  let checking = $state(false);

  async function checkAgain() {
    checking = true;
    try {
      await app.change(() => app.runChecks(plugin));
      onchecked();
      await app.refresh();
    } finally {
      checking = false;
    }
  }
</script>

<div class="scan">
  {#if scan === 'running'}
    <Button busy={checking} onclick={checkAgain}>{t('scan-check-again')}</Button>
  {:else}
    <Button variant="primary" onclick={() => changes.propose(plugin, { action: 'scan' })}>
      {t('scan-now')}
    </Button>
    <label>
      <span>{t('scan-every')}</span>
      <select bind:value={every}>
        <option value="hourly">{t('scan-hourly')}</option>
        <option value="daily">{t('scan-daily')}</option>
        <option value="weekly">{t('scan-weekly')}</option>
      </select>
    </label>
    <Button onclick={() => changes.propose(plugin, { action: 'schedule', every })}>
      {t('scan-schedule')}
    </Button>
  {/if}
</div>

<style>
  .scan {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }
  label {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
  select {
    min-height: var(--target);
    padding: 0 var(--space-3);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-control);
    background: var(--surface);
    color: var(--text);
    font: inherit;
  }
</style>
