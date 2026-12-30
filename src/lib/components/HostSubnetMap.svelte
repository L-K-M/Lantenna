<!--
  View > as Map: a 16 x 16 subnet map, one cell per address of the /24
  around the selected interface. Hosts show their 16 x 16 icon; the
  computer itself is marked; empty cells are addresses where no host was
  found, and hosts that a filter keeps out are marked as taken without
  their icon. Row labels mark every 16 addresses. Selection, order and
  contextual menus follow the list and icon views, and the arrow keys move
  between hosts spatially.
-->
<svelte:options runes={true} />

<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { get } from 'svelte/store';
  import { openHost } from '#lib/app/actions.ts';
  import { SUBNET_MAP_BALLOON } from '#lib/app/balloonTexts.ts';
  import { installControlClick, keyMenuWait, openHostMenu, openViewMenu } from '#lib/app/contextMenus.ts';
  import { hostModel, type HostRow } from '#lib/app/hostModel.ts';
  import { ui } from '#lib/app/ui.ts';
  import { activeView, type HostViewApi } from '#lib/app/views.ts';
  import { areaBalloon } from '#lib/osm/actions.ts';
  import { STAR } from '#lib/osm/sprites.ts';
  import { findInterfaceByKey, scanStore } from '#lib/util/scanStore.ts';
  import { addressAt, hostIndex, subnetBlockFor } from '#lib/util/subnetMap.ts';

  const NAV_KEYS = new Set(['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End']);
  const ROW_LABELS = Array.from({ length: 16 }, (_, row) => `.${row * 16}`);

  let host: HTMLDivElement;
  let grid: HTMLDivElement | undefined = $state();

  const store = $derived($scanStore);
  const model = $derived($hostModel);
  const iface = $derived(findInterfaceByKey(store.interfaces, store.selectedInterface));
  const block = $derived(subnetBlockFor(iface));
  const rows = $derived(model.rows);
  const byIp = $derived(new Map(rows.map((row) => [row.ip, row] as const)));
  const knownIps = $derived(new Set(store.hosts.map((h) => h.ip)));
  const outsideCount = $derived.by(() => {
    const b = block;
    if (!b) return 0;
    let count = 0;
    for (const host of store.hosts) {
      if (hostIndex(b, host.ip) === null) count++;
    }
    return count;
  });
  const hostRows = $derived.by(() => {
    const b = block;
    if (!b) return [];
    return rows.filter((row) => hostIndex(b, row.ip) !== null).sort((a, b) => a.ipNum - b.ipNum);
  });
  const hostIndices = $derived.by(() => {
    const b = block;
    return b ? hostRows.map((row) => hostIndex(b, row.ip)!) : [];
  });
  const cells = $derived.by(() => {
    const b = block;
    if (!b) return [];
    return Array.from({ length: 256 }, (_, index) => {
      const address = addressAt(b, index);
      const row = byIp.get(address) ?? null;
      return { index, address, row, hostHidden: row === null && knownIps.has(address) };
    });
  });
  const selectedRow = $derived(
    store.selectedHostIp !== null ? (byIp.get(store.selectedHostIp) ?? null) : null
  );
  /** The tile in the Tab order: the selected host while it is on the
   * map, else the first host. */
  const tabStop = $derived.by(() => {
    const selected = store.selectedHostIp;
    if (selected !== null && hostRows.some((row) => row.ip === selected)) return selected;
    return hostRows[0]?.ip ?? null;
  });

  let hoveredIp = $state<string | null>(null);
  let activeIp = $state<string | null>(null);
  const caption = $derived.by(() => {
    if (!block) return '';
    const ip = hoveredIp ?? activeIp;
    if (ip !== null) {
      const row = byIp.get(ip);
      if (row) return `${row.listName} — ${row.ip}${row.status ? ` (${row.status})` : ''}`;
      if (knownIps.has(ip)) return `${ip}: a host that is not shown`;
      return `${ip}: no host found`;
    }
    if (selectedRow) return `${selectedRow.listName} — ${selectedRow.ip}${selectedRow.status ? ` (${selectedRow.status})` : ''}`;
    if (hostRows.length === 0) return model.loading ? model.loadingText : model.emptyText;
    return `${hostRows.length} ${hostRows.length === 1 ? 'host' : 'hosts'} on this map.`;
  });

  function cellLabel(row: HostRow): string {
    const parts = [row.listName, row.ip, row.icon.label, row.status, row.favorite ? 'Favorite' : ''];
    return parts.filter(Boolean).join(', ');
  }

  function cellOf(target: EventTarget | null): HTMLElement | null {
    return target instanceof Element ? target.closest<HTMLElement>('.lan-map-cell') : null;
  }

  function hostCellOf(target: EventTarget | null): HTMLElement | null {
    const cell = cellOf(target);
    return cell?.hasAttribute('data-host') ? cell : null;
  }

  function cellElement(ip: string): HTMLElement | null {
    return grid?.querySelector<HTMLElement>(`.lan-map-cell[data-ip="${ip}"]`) ?? null;
  }

  function selectAndFocus(ip: string): void {
    activeIp = ip;
    if (get(scanStore).selectedHostIp !== ip) scanStore.setSelectedHost(ip);
    cellElement(ip)?.focus({ preventScroll: true });
  }

  $effect(() => {
    const selected = store.selectedHostIp;
    if (selected !== null && selected !== activeIp) activeIp = selected;
  });

  /** Nearest host cell in a direction, or Home/End's first/last host. */
  function nextIndex(from: number, key: string): number | null {
    if (hostIndices.length === 0) return null;
    if (key === 'Home') return hostIndices[0];
    if (key === 'End') return hostIndices[hostIndices.length - 1];

    const x = from % 16;
    const y = Math.floor(from / 16);
    let best: number | null = null;
    let bestScore = Infinity;

    for (const index of hostIndices) {
      if (index === from) continue;
      const dx = (index % 16) - x;
      const dy = Math.floor(index / 16) - y;
      let primary: number;
      let perpendicular: number;
      if (key === 'ArrowLeft') [primary, perpendicular] = [-dx, Math.abs(dy)];
      else if (key === 'ArrowRight') [primary, perpendicular] = [dx, Math.abs(dy)];
      else if (key === 'ArrowUp') [primary, perpendicular] = [-dy, Math.abs(dx)];
      else [primary, perpendicular] = [dy, Math.abs(dx)];

      if (primary <= 0) continue;
      const score = primary + perpendicular * 2;
      if (score < bestScore) {
        best = index;
        bestScore = score;
      }
    }

    return best;
  }

  function gridCorner(): { x: number; y: number } {
    const r = grid?.getBoundingClientRect();
    return { x: r?.left ?? 0, y: r?.top ?? 0 };
  }

  function underCell(el: HTMLElement): { x: number; y: number } {
    const r = el.getBoundingClientRect();
    return { x: r.left, y: r.bottom };
  }

  const keyMenu = keyMenuWait();

  function keyboardMenu(target: EventTarget | null): void {
    keyMenu.keyPressed();
    const el =
      hostCellOf(target) ??
      (target === grid && tabStop !== null ? cellElement(tabStop) : null);
    const ip = el?.dataset.ip ?? null;
    if (el && ip) {
      if (get(scanStore).selectedHostIp !== ip) scanStore.setSelectedHost(ip);
      openHostMenu(ip, underCell(el));
      return;
    }
    openViewMenu(gridCorner());
  }

  function onKeydown(e: KeyboardEvent): void {
    if (e.defaultPrevented || e.isComposing || e.metaKey || e.ctrlKey || e.altKey) return;

    if (e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey)) {
      e.preventDefault();
      keyboardMenu(e.target);
      return;
    }

    if (NAV_KEYS.has(e.key)) {
      if (!hostRows.length || !block) return;
      e.preventDefault();
      const fromIp = cellOf(e.target)?.dataset.ip ?? tabStop ?? null;
      const from = fromIp !== null ? (hostIndex(block, fromIp) ?? hostIndices[0]) : hostIndices[0];
      const next = nextIndex(from, e.key);
      if (next !== null) selectAndFocus(addressAt(block, next));
      return;
    }

    const hostCell = hostCellOf(e.target);
    const ip = hostCell?.dataset.ip ?? null;
    if (e.key === 'Enter') {
      if (!ip || e.repeat) return;
      e.preventDefault();
      void openHost(ip);
      return;
    }

    if (e.key === ' ') {
      if (!ip || e.repeat) return;
      e.preventDefault();
      scanStore.toggleFavorite(ip);
    }
  }

  function onPointerdown(e: PointerEvent): void {
    keyMenu.pressed();
    if (e.button !== 0 || e.ctrlKey) return;
    const el = cellOf(e.target);
    const ip = el?.dataset.ip;
    if (!el || !ip) return;
    activeIp = ip;
    if (el.hasAttribute('data-host')) {
      if (get(scanStore).selectedHostIp !== ip) scanStore.setSelectedHost(ip);
    } else if (get(scanStore).selectedHostIp !== null) {
      scanStore.setSelectedHost(null);
    }
    el.focus({ preventScroll: true });
  }

  function onDblclick(e: MouseEvent): void {
    const ip = hostCellOf(e.target)?.dataset.ip;
    if (ip && ip === get(scanStore).selectedHostIp) void openHost(ip);
  }

  function onFocusin(e: FocusEvent): void {
    const cell = cellOf(e.target);
    const ip = cell?.dataset.ip;
    if (!cell || !ip) return;
    activeIp = ip;
    if (cell.hasAttribute('data-host') && ip !== get(scanStore).selectedHostIp) scanStore.setSelectedHost(ip);
  }

  function onPointerOver(e: PointerEvent): void {
    hoveredIp = cellOf(e.target)?.dataset.ip ?? null;
  }

  function onContextmenu(e: MouseEvent): void {
    e.preventDefault();
    if (keyMenu.takeKeyEvent()) return;

    const el = hostCellOf(e.target);
    const ip = el?.dataset.ip;
    if (el && ip) {
      if (get(scanStore).selectedHostIp !== ip) scanStore.setSelectedHost(ip);
      openHostMenu(ip, { x: e.clientX, y: e.clientY });
      return;
    }
    openViewMenu({ x: e.clientX, y: e.clientY });
  }

  // The grid appears only once an interface is known (a saved map view
  // can open before interfaces load), so register the view and the
  // Control-click bridge whenever it mounts.
  $effect(() => {
    const root = grid;
    if (!root) return;

    const stopControlClick = installControlClick(root, root, '.lan-map-grid');
    const api: HostViewApi = {
      element: root,
      focus() {
        const el = tabStop !== null ? cellElement(tabStop) : null;
        (el ?? root).focus({ preventScroll: true });
      },
      reveal(ip) {
        cellElement(ip)?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });
      },
      extraHeight() {
        return Math.max(0, host.scrollHeight - host.clientHeight);
      },
      idealColumnsWidth() {
        return null;
      }
    };
    activeView.set(api);

    return () => {
      if (get(activeView) === api) activeView.set(null);
      stopControlClick();
    };
  });

  onMount(() => {
    // Switching views keeps the keyboard in the view: the page swaps the
    // views on Svelte's next update (activeView is still this view's
    // until then), so the next view takes it after tick().
    let mode = get(ui).viewMode;
    const stopMode = ui.subscribe((u) => {
      if (u.viewMode === mode) return;
      mode = u.viewMode;
      if (host.contains(document.activeElement)) void tick().then(() => get(activeView)?.focus());
    });

    return stopMode;
  });
</script>

<div
  class="lan-map osm-list"
  class:lan-map-corner={!$ui.infoPaneShown}
  style:--lan-star-badge={STAR.badge}
  bind:this={host}
>
  {#if block}
    <div class="lan-map-scroll">
      <div class="lan-map-head">
        <span class="lan-map-title">{block.label}</span>
        {#if block.note}<span class="lan-map-sub">showing this /24 of {block.note}</span>{/if}
        <span class="lan-map-sub">This computer: {block.localIp}</span>
        {#if outsideCount > 0}
          <span class="lan-map-outside">
            {outsideCount} {outsideCount === 1 ? 'host is' : 'hosts are'} outside this block.
          </span>
        {/if}
      </div>

      <div class="lan-map-frame">
        <div class="lan-map-rows" aria-hidden="true">
          {#each ROW_LABELS as label (label)}
            <span>{label}</span>
          {/each}
        </div>
        <div
          class="lan-map-grid"
          role="listbox"
          aria-label={`Subnet map of ${block.label}`}
          tabindex={hostRows.length ? -1 : 0}
          bind:this={grid}
          use:areaBalloon={SUBNET_MAP_BALLOON}
          onkeydown={onKeydown}
          onpointerdown={onPointerdown}
          ondblclick={onDblclick}
          onfocusin={onFocusin}
          onpointerover={onPointerOver}
          onpointerleave={() => (hoveredIp = null)}
          oncontextmenu={onContextmenu}
        >
          {#each cells as cell (cell.address)}
            <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
            <div
              class="lan-map-cell"
              class:lan-map-host={cell.row !== null}
              class:lan-map-taken={cell.hostHidden}
              class:lan-map-self={block.localIp === cell.address}
              class:lan-map-selected={cell.row !== null
                ? cell.address === store.selectedHostIp
                : cell.address === activeIp}
              class:lan-map-new={cell.row?.isNew === true}
              class:lan-map-dim={cell.row !== null && (cell.row.pending || cell.row.stale || cell.row.hidden)}
              role="option"
              aria-selected={cell.row !== null
                ? cell.address === store.selectedHostIp
                : cell.address === activeIp}
              aria-label={cell.row
                ? cellLabel(cell.row)
                : cell.hostHidden
                  ? `${cell.address}: a host that is not shown`
                  : `${cell.address}: no host found`}
              tabindex={cell.row && cell.address === tabStop ? 0 : -1}
              data-ip={cell.address}
              data-host={cell.row ? '1' : undefined}
              data-taken={cell.hostHidden ? '1' : undefined}
            >
              {#if cell.row}
                <span class="lan-map-icon" style:background-image={cell.row.icon.small}></span>
                {#if cell.row.favorite}<span class="lan-map-fav"></span>{/if}
              {:else if block.localIp === cell.address}
                <span class="lan-map-self-mark"></span>
              {/if}
            </div>
          {/each}
        </div>
      </div>

      <div class="lan-map-caption">{caption}</div>
    </div>
  {:else}
    <div class="lan-map-none" role="status">
      {model.loading ? model.loadingText : 'Choose a network interface to see its map.'}
    </div>
  {/if}
</div>

<style>
  .lan-map {
    background: #fff;
    color: #000;
    font: var(--osm-font-caption);
    overflow: hidden;
  }

  .lan-map-scroll {
    position: absolute;
    inset: 0;
    overflow: auto;
    padding: 10px 16px 12px;
    box-sizing: border-box;
  }

  .lan-map-corner .lan-map-scroll {
    padding-bottom: 26px;
  }

  .lan-map-head {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    align-items: baseline;
    gap: 2px 10px;
    margin-bottom: 6px;
    text-align: center;
  }

  .lan-map-title {
    font: var(--osm-font-system);
  }

  .lan-map-sub {
    color: #555;
  }

  .lan-map-outside {
    color: #555;
  }

  .lan-map-frame {
    display: flex;
    align-items: flex-start;
    width: max-content;
    margin: 0 auto;
    padding: 7px;
    border: 1px solid #000;
    background: #fff;
    box-shadow: inset 1px 1px #fff, 1px 1px 0 #888;
  }

  .lan-map-rows {
    display: grid;
    grid-template-rows: repeat(16, 20px);
    gap: 2px;
    padding-right: 4px;
    color: #555;
    font: var(--osm-font-caption);
    line-height: 20px;
    text-align: right;
  }

  .lan-map-grid {
    display: grid;
    grid-template-columns: repeat(16, 20px);
    grid-template-rows: repeat(16, 20px);
    gap: 2px;
    outline: none;
  }

  .lan-map-cell {
    position: relative;
    width: 20px;
    height: 20px;
    box-sizing: border-box;
    border: 1px solid #ddd;
    background: #fff;
  }

  .lan-map-cell.lan-map-host {
    border-color: #bbb;
  }

  .lan-map-cell.lan-map-host:hover {
    border-color: #000;
  }

  .lan-map-cell.lan-map-taken {
    border-color: #555;
    background: #f0f0f0;
  }

  .lan-map-cell.lan-map-taken:hover {
    border-color: #000;
  }

  .lan-map-cell.lan-map-self {
    border-color: #000;
    background: #eee;
  }

  .lan-map-self-mark {
    position: absolute;
    left: 7px;
    top: 7px;
    width: 4px;
    height: 4px;
    background: #000;
  }

  .lan-map-cell.lan-map-selected {
    border-color: #000;
    background: var(--osm-highlight);
    box-shadow: 0 0 0 1px var(--osm-highlight);
    z-index: 1;
  }

  .lan-map-cell.lan-map-new {
    border-color: #000;
  }

  .lan-map-cell.lan-map-dim .lan-map-icon {
    opacity: 0.4;
  }

  .lan-map-icon {
    position: absolute;
    left: 1px;
    top: 1px;
    width: 16px;
    height: 16px;
    background: 0 0 / 16px 16px no-repeat;
    image-rendering: pixelated;
  }

  .lan-map-fav {
    position: absolute;
    right: -2px;
    bottom: -2px;
    width: 9px;
    height: 9px;
    background: var(--lan-star-badge) 0 0 no-repeat;
  }

  .lan-map-cell:focus-visible {
    outline: 2px solid var(--osm-focus-ring);
    outline-offset: -2px;
    z-index: 2;
  }

  .lan-map-grid:focus-visible {
    outline: 2px solid var(--osm-focus-ring);
    outline-offset: 2px;
  }

  .lan-map-caption {
    margin-top: 7px;
    min-height: 13px;
    text-align: center;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .lan-map-none {
    position: absolute;
    left: 0;
    right: 0;
    top: 40%;
    padding: 0 24px;
    text-align: center;
    color: #666;
  }
</style>
