<script lang="ts">
  // A small flag for a compliance framework: the body that publishes it.
  // Inline SVG on purpose: emoji flags render as letters on many Linux
  // desktops, and the app's icons are line drawings.
  let { name }: { name: string } = $props();
</script>

{#if name === 'br'}
  <svg class="flag" viewBox="0 0 24 16" role="img" aria-label="Brasil">
    <rect width="24" height="16" fill="#1c8a3c" />
    <path d="M12 2.4 21 8l-9 5.6L3 8Z" fill="#f5d55a" />
    <circle cx="12" cy="8" r="3.1" fill="#2a4b9b" />
    <path d="M9.4 8.6c1.6-1.3 3.6-1.6 5.2-.9" stroke="#f5f5f5" stroke-width="0.7" fill="none" />
  </svg>
{:else if name === 'eu'}
  <svg class="flag" viewBox="0 0 24 16" role="img" aria-label="União Europeia">
    <rect width="24" height="16" fill="#26439c" />
    {#each [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] as star (star)}
      <path
        transform={`translate(12 8) rotate(${star * 30}) translate(0 -5.4)`}
        d="M0-.7.2-.22.7-.25.32.08.45.55 0 .28-.45.55-.32.08-.7-.25-.2-.22Z"
        fill="#f5d55a"
      />
    {/each}
  </svg>
{:else if name === 'de'}
  <svg class="flag" viewBox="0 0 24 16" role="img" aria-label="Alemanha">
    <rect width="24" height="16" fill="#2a2a2a" />
    <rect y="5.33" width="24" height="5.33" fill="#c8102e" />
    <rect y="10.66" width="24" height="5.34" fill="#f5c400" />
  </svg>
{:else if name === 'fr'}
  <svg class="flag" viewBox="0 0 24 16" role="img" aria-label="França">
    <rect width="8" height="16" fill="#26339c" />
    <rect x="8" width="8" height="16" fill="#f5f5f5" />
    <rect x="16" width="8" height="16" fill="#c8102e" />
  </svg>
{:else if name === 'us'}
  <svg class="flag" viewBox="0 0 24 16" role="img" aria-label="Estados Unidos">
    <rect width="24" height="16" fill="#f5f5f5" />
    {#each [0, 2, 4, 6, 8, 10, 12, 14] as stripe (stripe)}
      <rect y={stripe} width="24" height="1.23" fill="#b22234" />
    {/each}
    <rect width="10" height="7" fill="#26339c" />
  </svg>
{:else if name === 'ibex'}
  <svg class="flag" viewBox="0 0 24 16" role="img" aria-label="IbexWall">
    <rect width="24" height="16" rx="2.5" fill="#1f7a55" />
    <path
      d="M12 3.4 15.2 9l-3.2 5.6L8.8 9Z M12 5.6 10.4 9l1.6 3.2L13.6 9Z"
      fill="#f5f5f5"
      fill-rule="evenodd"
    />
  </svg>
{:else}
  <svg class="flag" viewBox="0 0 24 16" role="img" aria-label="Internacional">
    <rect width="24" height="16" fill="#3d6b8f" />
    <ellipse cx="12" cy="8" rx="5.2" ry="5.2" fill="none" stroke="#f5f5f5" stroke-width="0.8" />
    <path
      d="M6.8 8h10.4M12 2.8c-1.7 1.4-2.6 3.2-2.6 5.2s.9 3.8 2.6 5.2c1.7-1.4 2.6-3.2 2.6-5.2s-.9-3.8-2.6-5.2Z"
      fill="none"
      stroke="#f5f5f5"
      stroke-width="0.8"
    />
  </svg>
{/if}

<style>
  .flag {
    width: 18px;
    height: 12px;
    border-radius: 2px;
    flex: none;
    border: 1px solid var(--border-strong);
  }
</style>
