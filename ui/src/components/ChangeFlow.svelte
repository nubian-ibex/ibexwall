<script lang="ts">
  // A deliberate single action: the button opens the review panel (Review,
  // Apply, Keep) for this plugin and patch. Nothing changes until the
  // person applies there. `ondone` runs when the machine changed (applied,
  // kept or undone), so the screen can read its state again.
  import { onMount } from 'svelte';
  import { changes } from '../lib/changes.svelte';
  import { t } from '../lib/i18n.svelte';
  import Button from './Button.svelte';

  let {
    plugin,
    patch = {},
    label = '',
    ondone,
  }: {
    plugin: string;
    patch?: Record<string, unknown>;
    label?: string;
    ondone?: () => void;
  } = $props();

  // Only the flow that opened the panel says "applied": a screen can hold
  // several (a key, a certificate, the switch), each a separate step.
  const me = {};
  let done = $state(false);

  onMount(() =>
    changes.onApplied(() => {
      if (changes.owner === me) done = true;
      ondone?.();
    }),
  );
</script>

{#if done}
  <p class="done" role="status">{t('change-done')}</p>
{:else}
  <div class="actions">
    <Button variant="primary" onclick={() => changes.propose(plugin, patch, label, me)}>
      {t('change-review')}
    </Button>
    <span class="muted">{t('change-review-hint')}</span>
  </div>
{/if}

<style>
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }
  .done {
    margin: 0;
    font-weight: 600;
    color: var(--primary-strong);
  }
  .muted {
    color: var(--muted);
    font-size: 14px;
  }
</style>
