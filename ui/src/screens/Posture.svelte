<script lang="ts">
  import { app } from '../lib/app.svelte';
  import { has, i18n, t } from '../lib/i18n.svelte';
  import { cardsFrom } from '../lib/protections';
  import {
    NO_FILTER,
    bySeverity,
    explaining,
    filterFindings,
    pluginsOf,
    problems,
    severitiesOf,
    type FindingFilter,
  } from '../lib/findings';
  import { topRecommendation } from '../lib/status';
  import { relativeTime } from '../lib/time';
  import type { CheckResult } from '../gen/contracts';
  import Icon from '../components/Icon.svelte';
  import FindingRow from '../components/FindingRow.svelte';
  import SeverityBadge from '../components/SeverityBadge.svelte';
  import Detected from '../components/Detected.svelte';
  import StateMessage from '../components/StateMessage.svelte';

  const WEIGHTS: [CheckResult['severity'], string][] = [
    ['critical', '10'],
    ['high', '6'],
    ['medium', '3'],
    ['low', '1'],
    ['info', '0'],
  ];

  const posture = $derived(app.posture);
  const results = $derived(posture.status === 'ready' ? (posture.data.results ?? []) : []);
  const findings = $derived(app.findings.status === 'ready' ? app.findings.data : []);
  /** Groups whose every check passes fold away, so the screen shows what
   * needs attention. */
  const cards = $derived(cardsFrom(results, true));
  // What is wrong, most serious first. Notes (what a plugin detected) are
  // information and are not counted or listed here.
  const open = $derived(bySeverity(problems(findings)));
  let filter = $state<FindingFilter>({ ...NO_FILTER });
  const shown = $derived(filterFindings(open, filter));

  /** The check's own name, or its id when no language has one: never a bare key. */
  function checkName(id: string): string {
    const key = `${id.replace(/[._]/g, '-')}-name`;
    return has(key) ? t(key) : id;
  }
  const openCards = $derived(cards.filter((c) => c.checks.some((k) => k.outcome !== 'pass')));
  const okCards = $derived(cards.filter((c) => c.checks.every((k) => k.outcome === 'pass')));
</script>

<header class="page-head">
  <div>
    <h1>{t('posture-title')}</h1>
    <p class="muted">
      {posture.status === 'ready'
        ? t('overview-last-check', {
            when: relativeTime(posture.data.generated_at, i18n.locale),
          })
        : t('posture-subtitle')}
    </p>
  </div>
</header>

<Detected plugin="system.posture" />

{#if posture.status === 'loading'}
  <StateMessage kind="loading" />
{:else if posture.status === 'error'}
  <StateMessage kind="error" onretry={() => app.refresh()} />
{:else}
  {@const recommendation = topRecommendation(results)}
  {#if recommendation}
    <section class="recommendation" aria-labelledby="rec-title">
      <h2 id="rec-title">{t('posture-recommendation')}</h2>
      {#each findings.filter((f) => f.id === recommendation.id) as finding (finding.id)}
        <FindingRow {finding} />
      {/each}
    </section>
  {/if}

  <details class="how">
    <summary><Icon name="circle-question-mark" size={18} />{t('posture-how-title')}</summary>
    <p>{t('posture-how-intro')}</p>
    <table>
      <caption class="visually-hidden">{t('posture-how-title')}</caption>
      <thead>
        <tr
          ><th scope="col">{t('severity-medium')}</th><th scope="col">{t('posture-how-weight')}</th
          ></tr
        >
      </thead>
      <tbody>
        {#each WEIGHTS as [severity, weight] (severity)}
          <tr><td><SeverityBadge {severity} /></td><td class="mono">{weight}</td></tr>
        {/each}
      </tbody>
    </table>
    <p class="muted">{t('posture-how-na')}</p>
  </details>

  <h2 class="section">{t('posture-checks')}</h2>
  <div class="grid">
    {#each openCards as card (card.id)}
      <section class="card" aria-labelledby="group-{card.id}">
        <h3 id="group-{card.id}">{t(`card-${card.id}`)}</h3>
        <ul>
          {#each card.checks as check (check.id)}
            <li>
              <span>{checkName(check.id)}</span>
              <span class="mono">{t(`outcome-${check.outcome.replace(/_/g, '-')}`)}</span>
              {#if check.outcome === 'fail'}
                {#each explaining(check.id, findings).slice(0, 3) as why (why.id)}
                  <p class="why">
                    <strong>{t(why.title_key, why.args)}</strong>
                    {t(why.summary_key, why.args)}
                  </p>
                {:else}
                  <p class="why">{t('posture-check-no-detail')}</p>
                {/each}
              {/if}
            </li>
          {/each}
        </ul>
      </section>
    {/each}
  </div>

  {#if okCards.length > 0}
    <details class="ok" aria-labelledby="ok-title">
      <summary id="ok-title">{t('posture-ok-summary', { count: okCards.length })}</summary>
      <div class="grid">
        {#each okCards as card (card.id)}
          <section class="card" aria-labelledby="ok-{card.id}">
            <h3 id="ok-{card.id}">{t(`card-${card.id}`)}</h3>
            <ul>
              {#each card.checks as check (check.id)}
                <li>
                  <span>{checkName(check.id)}</span>
                  <span class="mono">{t(`outcome-${check.outcome.replace(/_/g, '-')}`)}</span>
                </li>
              {/each}
            </ul>
          </section>
        {/each}
      </div>
    </details>
  {/if}

  <h2 class="section">{t('posture-open-findings', { count: open.length })}</h2>
  {#if app.findings.status === 'error'}
    <StateMessage kind="error" onretry={() => app.refresh()} />
  {:else if open.length === 0}
    <StateMessage kind="empty" />
  {:else}
    <div class="filters">
      <label>
        <span>{t('posture-filter-severity')}</span>
        <select bind:value={filter.severity}>
          <option value="all">{t('posture-filter-all')}</option>
          {#each severitiesOf(open) as severity (severity)}
            <option value={severity}>{t(`severity-${severity}`)}</option>
          {/each}
        </select>
      </label>
      <label>
        <span>{t('posture-filter-plugin')}</span>
        <select bind:value={filter.plugin}>
          <option value="all">{t('posture-filter-all')}</option>
          {#each pluginsOf(open) as plugin (plugin)}
            <option value={plugin}>{plugin}</option>
          {/each}
        </select>
      </label>
      <span class="muted" role="status">{t('posture-filter-count', { count: shown.length })}</span>
    </div>
    <div class="findings">
      {#each shown as finding (finding.id)}
        <FindingRow {finding} />
      {/each}
    </div>
  {/if}
{/if}

<style>
  .page-head {
    margin-bottom: var(--space-6);
  }
  h1 {
    font-size: 28px;
  }
  .muted {
    color: var(--muted);
  }
  .why {
    flex-basis: 100%;
    margin: 0;
    font-size: 13px;
    color: var(--text-2);
  }
  .filters {
    display: flex;
    flex-wrap: wrap;
    align-items: end;
    gap: var(--space-4);
    margin-bottom: var(--space-3);
  }
  .filters label {
    display: grid;
    gap: var(--space-1);
    font-size: 13px;
  }
  .filters select {
    min-height: var(--target);
    padding: 0 var(--space-3);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-control);
    background: var(--surface);
    color: inherit;
    font: inherit;
  }
  .recommendation {
    display: grid;
    gap: var(--space-3);
    margin-bottom: var(--space-5);
  }
  .recommendation h2 {
    font-size: 20px;
  }
  .how {
    border: 1px solid var(--border);
    border-radius: var(--radius-card);
    background: var(--surface);
    padding: var(--space-4);
    margin-bottom: var(--space-5);
  }
  summary {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    cursor: pointer;
    font-weight: 600;
    min-height: var(--target);
  }
  table {
    border-collapse: collapse;
    margin-top: var(--space-3);
  }
  th,
  td {
    padding: var(--space-2) var(--space-4);
    text-align: left;
    border-bottom: 1px solid var(--divider);
  }
  .section {
    margin: var(--space-8) 0 var(--space-4);
    font-size: 20px;
  }
  .grid {
    display: grid;
    gap: var(--space-4);
    grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
  }
  .ok {
    margin-top: var(--space-4);
    border: 1px solid var(--border);
    border-radius: var(--radius-card);
    background: var(--surface);
    padding: var(--space-4);
  }
  .ok summary {
    font-weight: 600;
    min-height: var(--target);
    display: flex;
    align-items: center;
    cursor: pointer;
  }
  .ok .grid {
    margin-top: var(--space-3);
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-card);
    padding: var(--space-5);
  }
  .card h3 {
    margin-bottom: var(--space-3);
    font-size: 16px;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    gap: var(--space-1);
    font-size: 14px;
    color: var(--text-2);
  }
  li {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: var(--space-3);
  }
  .findings {
    display: grid;
    gap: var(--space-3);
  }
</style>
