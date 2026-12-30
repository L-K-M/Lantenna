<!--
  Owner: unit C (spec 8.4). Spec: 2.7 (Fingerprint), 3.1 (1.18, 1.22).
  The Fingerprint panel for `row` (null: no selection): Type, OS, Model
  and the confidence word, then the fingerprint's sources and notes in
  a read-only Osmium text view.
  The root element is Osmium-owned once HostInfoPane runs mountTabs:
  static class only, and no display on it. The notes view's host
  belongs to mountTextView.
-->
<svelte:options runes={true} />

<script module lang="ts">
  import type { DeviceFingerprint } from '#lib/types.ts';

  /** The notes view's text: "Sources: a, b, c", a blank line, one note
   * per line; "Not identified yet." without a fingerprint (or with
   * nothing in it). */
  export function notesText(fp: DeviceFingerprint | null): string {
    const sources = fp?.sources ?? [];
    const notes = fp?.notes ?? [];
    const parts: string[] = [];

    if (sources.length > 0) parts.push(`Sources: ${sources.join(', ')}`);
    if (notes.length > 0) parts.push(notes.join('\n'));

    return parts.length > 0 ? parts.join('\n\n') : 'Not identified yet.';
  }

  /** Low, Medium or High: a coarse word because the backend confidence is
   * an additive score, not a calibrated probability. */
  export function confidenceLevel(fp: DeviceFingerprint): 'Low' | 'Medium' | 'High' {
    const value = Number.isFinite(fp.confidence) ? Math.min(100, Math.max(0, fp.confidence)) : 0;
    if (value >= 70) return 'High';
    if (value >= 40) return 'Medium';
    return 'Low';
  }
</script>

<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { centerText, mountTextView, type OsmiumTextView } from 'osmium-ui';
  import { NOTES_BALLOON } from '#lib/app/balloonTexts.ts';
  import type { HostRow } from '#lib/app/hostModel.ts';
  import { areaBalloon } from '#lib/osm/actions.ts';

  let { row }: { row: HostRow | null } = $props();

  let notesHost: HTMLDivElement;
  let view: OsmiumTextView | null = null;

  const fp = $derived(row?.host.fingerprint ?? null);
  const notes = $derived(notesText(fp));
  const level = $derived(fp ? confidenceLevel(fp) : null);

  onMount(() => {
    view = mountTextView(notesHost, {
      label: 'Sources and notes',
      text: notes,
      mode: 'read-only',
      font: 'geneva-10'
    });
    const help = areaBalloon(view.textarea, NOTES_BALLOON);

    return () => {
      help.destroy?.();
      view?.destroy();
      view = null;
    };
  });

  $effect(() => {
    const text = notes;
    untrack(() => {
      // setText resets the scroll and the selection: only for new text.
      if (view && view.text !== text) view.setText(text);
    });
  });

  function centered(node: HTMLElement): void {
    centerText(node);
  }
</script>

<div class="lan-info-fingerprint">
  <div class="lan-none osm-small" hidden={row !== null} use:centered>Select a host to see its information.</div>

  <div class="lan-body" hidden={row === null}>
    <div class="osm-fields osm-small lan-fields">
      <span class="osm-label">Type:</span><span class="lan-value">{fp?.device_type || 'Unknown'}</span>
      <span class="osm-label">OS:</span><span class="lan-value">{fp?.os_guess || 'Unknown'}</span>
      <span class="osm-label">Model:</span><span class="lan-value">{fp?.model_guess || 'Unknown'}</span>
      <span class="osm-label">Confidence:</span>
      {#if level === null}
        <span class="lan-value">n/a</span>
      {:else}
        <span class="lan-confidence-chip" aria-label="Confidence">{level}</span>
      {/if}
    </div>

    <div class="osm-separator lan-rule"></div>
    <div class="osm-label osm-small lan-notes-title">Sources and notes:</div>
    <div class="lan-notes" bind:this={notesHost}></div>
  </div>
</div>

<style>
  .lan-info-fingerprint {
    position: absolute;
    inset: 0;
  }

  .lan-none {
    position: absolute;
    left: 0;
    right: 0;
    top: 24px;
    color: #888;
    white-space: nowrap;
    overflow: hidden;
  }

  .lan-body {
    position: absolute;
    inset: 0;
  }

  /* Labels end at x 96, as on the General panel. */
  .lan-fields {
    position: absolute;
    left: 10px;
    right: 10px;
    top: 12px;
    grid-template-columns: minmax(86px, max-content) minmax(0, 1fr);
  }

  .lan-value {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    user-select: text;
    -webkit-user-select: text;
    cursor: text;
  }

  /* A small boxed word in the System 7 control style, not a percentage. */
  .lan-confidence-chip {
    display: inline-block;
    justify-self: start;
    align-self: start;
    border: 1px solid #000;
    background: #fff;
    padding: 0 5px;
    line-height: 13px;
    white-space: nowrap;
    user-select: text;
    -webkit-user-select: text;
    cursor: text;
  }

  .lan-rule {
    position: absolute;
    left: 10px;
    right: 10px;
    top: 88px;
  }

  .lan-notes-title {
    position: absolute;
    left: 10px;
    right: 10px;
    top: 96px;
    line-height: 13px;
  }

  /* A framed scrolling text box: the scroll bar's black edges lie on the
     frame (Osmium puts them 1px outside the host's padding box). The
     document window's bottom strip, which leaves room for a grow box,
     has no place in a panel. */
  .lan-notes {
    position: absolute;
    left: 10px;
    right: 10px;
    top: 112px;
    bottom: 10px;
    border: 1px solid #000;
  }

  /* The document text view draws no ring and a read-only one no caret,
     so the box is ringed while it has the keyboard, as the Ports list's
     grid is (2px out, inside the panel's 10px margin). */
  :global(.osm-kbd) .lan-notes:focus-within {
    outline: 2px solid var(--osm-focus-ring);
    outline-offset: 2px;
  }

  .lan-notes > :global(.osm-textview-strip) {
    display: none;
  }

  .lan-notes > :global(.osm-scrollbar) {
    bottom: -1px;
  }

  .lan-notes > :global(textarea),
  .lan-notes > :global(.osm-textview-highlight),
  .lan-notes > :global(.osm-textview-mirror) {
    bottom: 4px;
  }
</style>
