<script lang="ts">
  import { onMount } from 'svelte';
  import { app } from '../lib/app.svelte';
  import { changes } from '../lib/changes.svelte';
  import { answersFor, endOfDay, failing, type Answer } from '../lib/compliance';
  import { explaining, problems, uniqueFixes } from '../lib/findings';
  import { has, i18n, t } from '../lib/i18n.svelte';
  import { relativeTime } from '../lib/time';
  import { TransportError, changeErrorKey, type ComplianceProfileSummary } from '../lib/transport';
  import type { ComplianceReport, ComplianceStatus, ControlResult } from '../gen/contracts';
  import Button from '../components/Button.svelte';
  import FindingRow from '../components/FindingRow.svelte';
  import Icon from '../components/Icon.svelte';
  import Flag from '../components/Flag.svelte';
  import StateMessage from '../components/StateMessage.svelte';

  /** One icon per state: colour alone must not be the only difference. */
  const ICONS: Record<ComplianceStatus, string> = {
    compliant: 'circle-check-big',
    non_compliant: 'circle-alert',
    not_assessed: 'circle-question-mark',
    needs_attestation: 'circle-question-mark',
    excepted: 'shield',
    not_applicable: 'circle-question-mark',
  };

  type Load<T> =
    | { status: 'loading' }
    | { status: 'ready'; data: T }
    | { status: 'error'; error: TransportError };

  const ORDER: ComplianceStatus[] = [
    'compliant',
    'non_compliant',
    'not_assessed',
    'needs_attestation',
    'excepted',
    'not_applicable',
  ];

  let profiles = $state<Load<ComplianceProfileSummary[]>>({ status: 'loading' });
  let selected = $state<string | null>(null);
  let report = $state<Load<ComplianceReport>>({ status: 'loading' });

  /** The flag of the body that publishes the framework, or the product
   * mark for our own. Matched on the name the profile files carry. */
  function flagOf(framework: string): string {
    if (framework.includes('IbexWall')) return 'ibex';
    if (/(LGPD|CMN)/.test(framework)) return 'br';
    if (/NIST|NSA|CISA/.test(framework)) return 'us';
    if (/27001/.test(framework)) return 'globe';
    if (/BSI|Grundschutz/.test(framework)) return 'de';
    if (/ANSSI/.test(framework)) return 'fr';
    if (/GDPR|RGPD/.test(framework)) return 'eu';
    return 'globe';
  }

  async function loadProfiles() {
    profiles = { status: 'loading' };
    try {
      profiles = { status: 'ready', data: await app.transport.listCompliance() };
    } catch (error) {
      profiles = { status: 'error', error: error as TransportError };
    }
  }

  async function open(profile: string, quiet = false) {
    selected = profile;
    // A re-evaluation keeps what is on screen until the new report is in.
    if (!quiet) report = { status: 'loading' };
    try {
      report = { status: 'ready', data: await app.transport.getCompliance(profile) };
    } catch (error) {
      report = { status: 'error', error: error as TransportError };
    }
  }

  $effect(() => {
    void loadProfiles();
  });

  // The first framework is shown at once, and the report follows what the
  // person changes elsewhere (a fix applied here or on another screen).
  $effect(() => {
    if (profiles.status === 'ready' && selected === null && profiles.data[0]) {
      void open(profiles.data[0].framework);
    }
  });
  onMount(() => changes.onApplied(() => selected && void open(selected, true)));

  const openFindings = $derived(app.findings.status === 'ready' ? problems(app.findings.data) : []);

  /** The findings that say why a control is not met. */
  function whyNot(control: ControlResult) {
    return failing(control).flatMap((check) => explaining(check.id, openFindings));
  }

  function checkName(id: string): string {
    const key = `${id.replace(/[._]/g, '-')}-name`;
    return has(key) ? t(key) : id;
  }

  /** What one click can queue: every fix of every control that is not met. */
  const fixes = $derived(
    report.status === 'ready'
      ? uniqueFixes(
          report.data.controls
            .filter((control) => control.status === 'non_compliant')
            .flatMap(whyNot),
        )
      : [],
  );

  function applyMissing() {
    if (report.status !== 'ready') return;
    changes.setSource(
      'compliance',
      fixes.map((fix, index) => ({
        id: `compliance-${index}`,
        plugin: fix.plugin,
        patch: fix.patch,
        count: 1,
        label: report.status === 'ready' ? report.data.framework : '',
      })),
    );
    changes.review();
  }

  // A person's answer for one control at a time.
  let answering = $state<{ id: string; kind: Answer } | null>(null);
  let owner = $state('');
  let text = $state('');
  let day = $state('');
  let busy = $state(false);
  let failed = $state<string | null>(null);

  function startAnswer(id: string, kind: Answer) {
    answering = answering?.id === id && answering.kind === kind ? null : { id, kind };
    owner = text = day = '';
    failed = null;
  }

  async function sendAnswer() {
    if (!answering || report.status !== 'ready') return;
    const expires = day === '' ? null : endOfDay(day);
    const past = expires !== null && expires * 1000 < Date.now();
    if (owner.trim() === '' || text.trim() === '' || (day !== '' && (expires === null || past))) {
      failed = 'compliance-answer-invalid';
      return;
    }
    if (answering.kind === 'except' && expires === null) {
      failed = 'compliance-answer-expiry';
      return;
    }
    busy = true;
    failed = null;
    const { id, kind } = answering;
    try {
      await app.waiting(() =>
        kind === 'attest'
          ? app.transport.setAttestation({
              control_id: id,
              owner: owner.trim(),
              statement: text.trim(),
              expires_at: expires,
            })
          : app.transport.setException({
              control_id: id,
              owner: owner.trim(),
              justification: text.trim(),
              expires_at: expires!,
            }),
      );
      answering = null;
      if (selected) await open(selected, true);
    } catch (error) {
      failed = changeErrorKey(error);
    } finally {
      busy = false;
    }
  }

  const counts = $derived.by(() => {
    if (report.status !== 'ready') return null;
    const tally: Partial<Record<ComplianceStatus, number>> = {};
    for (const control of report.data.controls) {
      tally[control.status] = (tally[control.status] ?? 0) + 1;
    }
    return tally;
  });
</script>

<header class="page-head">
  <div>
    <h1>{t('compliance-title')}</h1>
    <p class="muted">{t('compliance-subtitle')}</p>
  </div>
</header>

{#if profiles.status === 'loading'}
  <StateMessage kind="loading" />
{:else if profiles.status === 'error'}
  <StateMessage kind="error" onretry={() => loadProfiles()} />
{:else if profiles.data.length === 0}
  <p class="muted">{t('compliance-empty')}</p>
{:else}
  <nav class="profiles" aria-label={t('compliance-profiles')}>
    {#each profiles.data as profile (profile.framework)}
      <button
        type="button"
        class:active={selected === profile.framework}
        aria-pressed={selected === profile.framework}
        onclick={() => open(profile.framework)}
      >
        <span class="name"><Flag name={flagOf(profile.framework)} />{profile.framework}</span>
        <span class="version">{profile.version}</span>
        <span class="count">{t('compliance-controls', { count: profile.controls })}</span>
      </button>
    {/each}
  </nav>

  {#if selected}
    {#if report.status === 'loading'}
      <StateMessage kind="loading" />
    {:else if report.status === 'error'}
      <StateMessage kind="error" onretry={() => open(selected!)} />
    {:else}
      <div class="bar">
        <p class="evaluated muted">
          {t('compliance-evaluated', {
            when: relativeTime(report.data.evaluated_at, i18n.locale),
          })}
        </p>
        <Button onclick={() => selected && open(selected, true)}>
          {t('compliance-reevaluate')}
        </Button>
        {#if fixes.length > 0}
          <Button variant="primary" onclick={applyMissing}>
            {t('compliance-apply-missing', { count: fixes.length })}
          </Button>
        {/if}
      </div>
      {#if fixes.length > 0}
        <p class="muted small">{t('compliance-apply-note')}</p>
      {/if}

      {#if counts}
        <!-- An accepted exception is never compliance. -->
        {@const applicable = report.data.controls.length - (counts.not_applicable ?? 0)}
        {#if applicable > 0 && counts.compliant === applicable}
          <p class="complete" role="status">
            <Icon name="circle-check-big" size={18} />
            {t('compliance-complete', { percent: 100 })}
          </p>
        {/if}
        <ul class="summary">
          {#each ORDER as status (status)}
            {@const n = counts[status] ?? 0}
            {#if n > 0}
              <li class="chip {status}">
                <Icon name={ICONS[status]} size={14} />
                {t(`compliance-status-${status.replace(/_/g, '-')}`)}
                <span class="mono">{n}</span>
              </li>
            {/if}
          {/each}
        </ul>
      {/if}

      <ul class="controls">
        {#each report.data.controls as control (control.control_id)}
          {@const why = whyNot(control)}
          {@const answers = answersFor(control.status)}
          <li>
            <details>
              <summary>
                <span class="badge {control.status}">
                  <Icon name={ICONS[control.status]} size={12} />
                  {t(`compliance-status-${control.status.replace(/_/g, '-')}`)}
                </span>
                <span class="who">
                  <span class="title">{control.title}</span>
                  <span class="id mono">{control.control_id}</span>
                </span>
              </summary>
              <div class="more">
                {#if (control.checks ?? []).length > 0}
                  <ul class="checks">
                    {#each control.checks ?? [] as check (check.id)}
                      <li>
                        <span>{checkName(check.id)}</span>
                        <span class="mono">
                          {t(`outcome-${check.outcome.replace(/_/g, '-')}`)}
                        </span>
                      </li>
                    {/each}
                  </ul>
                {:else if control.status === 'needs_attestation'}
                  <p class="muted small">{t('compliance-needs-answer')}</p>
                {/if}
                {#each why.slice(0, 4) as finding (finding.id)}
                  <FindingRow {finding} />
                {/each}
                {#if control.doc}
                  <a
                    class="doc"
                    href={`https://ibexwall.com${control.doc}`}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {t('compliance-doc')}
                    <Icon name="external-link" size={12} />
                  </a>
                {/if}
                {#if answers.length > 0}
                  <div class="answers">
                    {#each answers as kind (kind)}
                      <Button
                        onclick={() => startAnswer(control.control_id, kind)}
                        pressed={answering?.id === control.control_id && answering.kind === kind}
                      >
                        {t(`compliance-${kind}`)}
                      </Button>
                    {/each}
                  </div>
                {/if}
                {#if answering?.id === control.control_id}
                  <form
                    class="form"
                    onsubmit={(event) => {
                      event.preventDefault();
                      void sendAnswer();
                    }}
                  >
                    <p class="muted small">{t(`compliance-${answering.kind}-help`)}</p>
                    <label>
                      <span>{t('compliance-owner')}</span>
                      <input type="text" bind:value={owner} autocomplete="off" maxlength="80" />
                    </label>
                    <label>
                      <span>{t(`compliance-${answering.kind}-text`)}</span>
                      <textarea bind:value={text} rows="3" maxlength="500"></textarea>
                    </label>
                    <label>
                      <span>
                        {t(
                          answering.kind === 'except'
                            ? 'compliance-expiry-required'
                            : 'compliance-expiry-optional',
                        )}
                      </span>
                      <input type="date" bind:value={day} />
                    </label>
                    {#if failed}
                      <p class="error" role="alert">{t(failed)}</p>
                    {/if}
                    <Button variant="primary" type="submit" {busy}>{t('compliance-save')}</Button>
                  </form>
                {/if}
              </div>
            </details>
          </li>
        {/each}
      </ul>
    {/if}
  {/if}

  <p class="limit muted">
    <Icon name="circle-question-mark" size={14} />{t('compliance-not-certified')}
  </p>
{/if}

<style>
  .doc {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    font-size: 13px;
  }
  .complete {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    color: var(--accent);
    font-weight: 600;
    margin: 0 0 var(--space-4);
  }
  .profiles .name {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }
  .page-head {
    margin-bottom: var(--space-6);
  }
  h1 {
    font-size: 28px;
  }
  .muted {
    color: var(--muted);
  }
  .profiles {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
    margin-bottom: var(--space-6);
  }
  .profiles button {
    border: 1px solid var(--border);
    border-radius: var(--radius-card);
    background: var(--surface);
    padding: var(--space-3) var(--space-4);
    cursor: pointer;
    display: grid;
    gap: var(--space-1);
    text-align: left;
    min-width: 220px;
  }
  .profiles button.active {
    border-color: var(--accent);
    box-shadow: inset 0 0 0 1px var(--accent);
  }
  .profiles .name {
    font-weight: 600;
  }
  .profiles .version,
  .profiles .count,
  .evaluated {
    font-size: 13px;
  }
  .summary {
    list-style: none;
    margin: 0 0 var(--space-5);
    padding: 0;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: var(--space-1) var(--space-3);
    font-size: 13px;
  }
  .controls {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    gap: var(--space-2);
  }
  .controls > li {
    display: block;
    border: 1px solid var(--border);
    border-radius: var(--radius-card);
    background: var(--surface);
    padding: var(--space-3) var(--space-4);
  }
  .bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
    margin-bottom: var(--space-3);
  }
  .bar .evaluated {
    margin: 0;
    margin-right: auto;
  }
  .small {
    font-size: 13px;
  }
  .controls summary {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    cursor: pointer;
    min-height: var(--target);
  }
  .controls .who {
    display: grid;
  }
  .more {
    display: grid;
    gap: var(--space-3);
    padding: var(--space-3) 0 var(--space-1);
  }
  .checks {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    gap: var(--space-1);
  }
  .checks li {
    display: flex;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 0;
    border: 0;
    background: none;
    font-size: 14px;
  }
  .answers {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }
  .form {
    display: grid;
    gap: var(--space-3);
    max-width: 520px;
  }
  .form label {
    display: grid;
    gap: var(--space-1);
    font-size: 14px;
  }
  .form input,
  .form textarea {
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-control);
    background: var(--surface);
    color: inherit;
    font: inherit;
    padding: var(--space-2) var(--space-3);
  }
  .error {
    color: var(--danger);
    margin: 0;
  }
  .controls .badge {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    flex: none;
    font-size: 12px;
    border-radius: 999px;
    padding: var(--space-1) var(--space-2);
    border: 1px solid var(--border);
    white-space: nowrap;
  }
  .controls .title {
    display: block;
  }
  .controls .id {
    display: block;
    font-size: 12px;
    color: var(--muted);
  }
  .compliant {
    color: var(--ok, #1a7f37);
  }
  .non_compliant {
    color: var(--danger, #cf222e);
  }
  .excepted,
  .not_applicable {
    color: var(--muted);
  }
  .needs_attestation,
  .not_assessed {
    color: var(--warning, #9a6700);
  }
  .limit {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    margin-top: var(--space-5);
    font-size: 13px;
  }
</style>
