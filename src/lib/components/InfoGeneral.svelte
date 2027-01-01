<!--
  Owner: unit C (spec 8.4). Spec: 2.7 (General), 3.1 (1.10 to 1.12,
  1.18, 1.22), 3.2 (name field keys).
  The General panel for `row` (null: no selection): the 32 x 32 icon,
  the name field (the rename control), the icon label, the Get Info
  fields and the Favorite and Hidden checkboxes.
  The root element is Osmium-owned once HostInfoPane runs mountTabs (it
  sets hidden, id, role and aria-labelledby): static class only, and no
  display on it.
-->
<svelte:options runes={true} />

<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { centerText } from 'osmium-ui';
  import { CAUTION_BALLOON, FAVORITE_BALLOON, HIDDEN_BALLOON, NAME_BALLOON } from '#lib/app/balloonTexts.ts';
  import type { HostRow } from '#lib/app/hostModel.ts';
  import { NARROW_WINDOW_QUERY } from '#lib/app/layout.ts';
  import { commitName, nameFieldValue } from '#lib/app/nameCommit.ts';
  import { balloon, checkboxBalloon, highlight } from '#lib/osm/actions.ts';
  import { formatLongDate, reachableText } from '#lib/util/format.ts';
  import { isImeKey } from '#lib/util/keyboard.ts';
  import { scanStore } from '#lib/util/scanStore.ts';

  let { row }: { row: HostRow | null } = $props();

  let field: HTMLInputElement | undefined = $state();
  let cautionsScroll: HTMLDivElement | undefined = $state();
  let cautionsOverflow = $state(false);
  let narrow = $state(false);

  // The draft belongs to `draftRow`. `shown` is the value the field last
  // took from the model: the draft differs from it only while the reader
  // has an edit in progress. Without one, the field follows the model (a
  // name cleared from a menu shows at once; BUG-7); with one, a
  // selection change commits it to the host it was typed for.
  let draft = $state('');
  let shown = '';
  let draftRow: HostRow | null = null;

  $effect.pre(() => {
    const next = row;
    untrack(() => follow(next));
  });

  function follow(next: HostRow | null): void {
    const previous = draftRow;
    const sameHost = previous !== null && next !== null && previous.ip === next.ip;
    draftRow = next;

    if (!sameHost && previous !== null && draft !== shown) commit(previous);

    const value = next ? nameFieldValue(next.host, next.customName) : '';
    if (!sameHost || draft === shown) draft = value;
    shown = value;
  }

  // Tell the reader when the hint list has more than fits: keep a footer
  // with the total and make the list scrollable.
  $effect(() => {
    const el = cautionsScroll;
    row?.cautions.length;
    if (!el) {
      cautionsOverflow = false;
      return;
    }

    const measure = () => {
      cautionsOverflow = el.scrollHeight > el.clientHeight + 1;
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  });

  /** Apply the draft to `target`'s custom name (2.7's rule) and show
   * the value the model will have. */
  function commit(target: HostRow): void {
    const result = commitName(draft, target.host, target.customName);

    switch (result.action) {
      case 'none':
        draft = shown = nameFieldValue(target.host, target.customName);
        return;
      case 'clear':
        draft = shown = nameFieldValue(target.host, null);
        scanStore.setCustomName(target.ip, '');
        return;
      case 'set':
        draft = shown = result.name;
        scanStore.setCustomName(target.ip, result.name);
        return;
    }
  }

  function onKeydown(e: KeyboardEvent): void {
    // The Return that ends an input method's composition is the method's.
    if (isImeKey(e)) return;

    if (e.key === 'Enter') {
      // Keeps bindDialogKeys from pressing Open.
      e.preventDefault();
      if (draftRow && draft !== shown) commit(draftRow);
      return;
    }

    // Escape drops the edit in progress: back to `shown`, which is the
    // value on focus unless a Return commit or the model (a menu's
    // rename or Clear Custom Name) changed the name since. Going back to
    // the older value would let the next commit undo that change.
    if (e.key === 'Escape') {
      // An open help balloon took this Escape to close itself.
      if (e.defaultPrevented) return;
      e.preventDefault();
      draft = shown;
    }
  }

  function onFocusOut(): void {
    if (draftRow && draft !== shown) commit(draftRow);
  }

  /** Host > Rename… (through HostInfoPane's InfoPaneApi): the field
   * takes the keyboard with its text selected. */
  export function focusName(): void {
    if (!field) return;

    field.focus();
    field.select();
  }

  onMount(() => {
    const media = typeof window.matchMedia === 'function' ? window.matchMedia(NARROW_WINDOW_QUERY) : null;
    narrow = media?.matches ?? false;

    const onBreakpoint = (e: MediaQueryListEvent) => {
      narrow = e.matches;
    };
    media?.addEventListener('change', onBreakpoint);
    return () => media?.removeEventListener('change', onBreakpoint);
  });

  /** Centered on a whole pixel, as Osmium centers a list's placeholder. */
  function centered(node: HTMLElement): void {
    centerText(node);
  }

  function reachableOf(r: HostRow): string {
    // The longer note needs 147 px, and the narrow inspector has 116.
    if (r.stale && narrow) return 'No (not in last scan)';
    return reachableText(r.host, r.stale);
  }
</script>

<div class="lan-info-general">
  <div class="lan-none osm-small" hidden={row !== null} use:centered>Select a host to see its information.</div>

  {#if row}
    {@const ip = row.ip}
    <div class="lan-icon" role="img" aria-label={row.icon.label} style:background-image={`url("${row.icon.large}")`}></div>
    <input
      class="osm-edit lan-name"
      type="text"
      aria-label="Name"
      autocomplete="off"
      spellcheck="false"
      bind:this={field}
      bind:value={draft}
      onkeydown={onKeydown}
      onfocusout={onFocusOut}
      use:balloon={NAME_BALLOON}
    />
    <div class="lan-kind osm-small">{row.icon.label}</div>

    <div class="osm-separator lan-rule"></div>

    <div class="osm-fields osm-small lan-fields">
      <span class="osm-label">IP Address:</span><span class="lan-value">{row.ip}</span>
      <span class="osm-label">MAC Address:</span><span class="lan-value">{row.host.fingerprint?.mac_address || 'Unknown'}</span>
      <span class="osm-label">Vendor:</span><span class="lan-value">{row.vendorFull}</span>
      <span class="osm-label">Detected Name:</span><span class="lan-value">{row.host.name || 'None'}</span>
      <span class="osm-label">DNS Name:</span><span class="lan-value">{row.host.dns_name || 'None'}</span>
      <span class="osm-label">Reachable:</span><span class="lan-value">{reachableOf(row)}</span>
      <span class="osm-label">Last Seen:</span><span class="lan-value">{formatLongDate(row.host.last_seen, { omitCurrentYear: narrow })}</span>
    </div>

    <label class="osm-checkbox lan-check lan-favorite" use:highlight use:checkboxBalloon={FAVORITE_BALLOON}>
      <input type="checkbox" checked={row.favorite} onchange={() => scanStore.toggleFavorite(ip)} />Favorite
    </label>
    <label class="osm-checkbox lan-check lan-hidden" use:highlight use:checkboxBalloon={HIDDEN_BALLOON}>
      <input type="checkbox" checked={row.hidden} onchange={() => scanStore.toggleHidden(ip)} />Hidden
    </label>

    {#if row.cautions.length > 0}
      <div class="lan-cautions osm-small" role="note" aria-label={`Worth a look (${row.cautions.length})`}>
        <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
        <div class="lan-cautions-scroll" role="region" tabindex="0" aria-label="Worth a look" bind:this={cautionsScroll}>
          <div class="lan-cautions-title" use:balloon={CAUTION_BALLOON}>Worth a look ({row.cautions.length}):</div>
          {#each row.cautions as caution (caution.id)}
            <div class="lan-caution-line">{caution.detail}</div>
          {/each}
        </div>
        {#if cautionsOverflow}
          <div class="lan-caution-more" aria-hidden="true">{row.cautions.length} hints; scroll to see all.</div>
        {/if}
      </div>
    {/if}
  {/if}
</div>

<style>
  /* Panel-local coordinates of 2.7: 10px sides, 12px top. */
  .lan-info-general {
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

  .lan-icon {
    position: absolute;
    left: 10px;
    top: 12px;
    width: 32px;
    height: 32px;
    background: center / 32px 32px no-repeat;
    image-rendering: pixelated;
  }

  .lan-name {
    position: absolute;
    left: 52px;
    top: 17px;
    width: calc(100% - 62px);
  }

  .lan-kind {
    position: absolute;
    left: 52px;
    right: 10px;
    top: 43px;
    line-height: 13px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .lan-rule {
    position: absolute;
    left: 10px;
    right: 10px;
    top: 62px;
  }

  /* Labels end at x 96 ("Detected Name:" is 86px wide), the same edge
     as the Fingerprint panel's. */
  .lan-fields {
    position: absolute;
    left: 10px;
    right: 10px;
    top: 72px;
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

  .lan-check {
    position: absolute;
    left: 100px;
    white-space: nowrap;
  }

  .lan-favorite {
    top: 198px;
  }

  .lan-hidden {
    top: 216px;
  }

  .lan-cautions {
    position: absolute;
    left: 10px;
    right: 10px;
    top: 236px;
    bottom: 4px;
    display: flex;
    flex-direction: column;
    min-height: 0;
  }

  .lan-cautions-scroll {
    flex: 1 1 auto;
    min-height: 0;
    overflow-x: hidden;
    overflow-y: auto;
    padding-right: 4px;
    scrollbar-width: thin;
    scrollbar-color: #888 #fff;
    outline: none;
  }

  .lan-cautions-scroll::-webkit-scrollbar {
    width: 8px;
  }

  .lan-cautions-scroll::-webkit-scrollbar-track {
    background: #fff;
    border-left: 1px solid #ccc;
  }

  .lan-cautions-scroll::-webkit-scrollbar-thumb {
    background: #888;
    border: 1px solid #000;
  }

  :global(.osm-kbd) .lan-cautions-scroll:focus-visible {
    outline: 2px solid var(--osm-focus-ring);
    outline-offset: -2px;
  }

  .lan-caution-more {
    flex: none;
    line-height: 13px;
    color: #555;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .lan-cautions-title {
    line-height: 13px;
  }

  .lan-caution-line {
    line-height: 13px;
    /* A narrow inspector wraps a long hint; the list scrolls when it is full. */
    padding-left: 8px;
    text-indent: -8px;
  }
</style>
