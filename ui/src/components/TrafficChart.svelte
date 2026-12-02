<script lang="ts">
  import type { TrafficPoint } from '../gen/contracts';
  import { chartBars } from '../lib/apps';

  let { points, label }: { points: TrafficPoint[]; label: string } = $props();

  const WIDTH = 288;
  const HEIGHT = 72;
  const shape = $derived(chartBars(points, WIDTH, HEIGHT));
</script>

<svg viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-label={label} preserveAspectRatio="none">
  <line class="base" x1="0" y1={HEIGHT} x2={WIDTH} y2={HEIGHT} />
  {#each shape.bars as bar (bar.x)}
    {#if bar.receivedHeight > 0}
      <rect
        class="received"
        x={bar.x}
        y={bar.receivedY}
        width={bar.width}
        height={bar.receivedHeight}
      />
    {/if}
    {#if bar.sentHeight > 0}
      <rect class="sent" x={bar.x} y={bar.sentY} width={bar.width} height={bar.sentHeight} />
    {/if}
  {/each}
</svg>

<style>
  svg {
    display: block;
    width: 100%;
    height: 72px;
  }
  .base {
    stroke: var(--border);
    stroke-width: 1;
  }
  .received {
    fill: var(--primary-strong);
  }
  .sent {
    fill: var(--info);
  }
</style>
