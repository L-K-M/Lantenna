<!--
  First-launch welcome panel (spec UX-1): shown in place of the list's
  empty placeholder when there is no scan yet. A calm System 7 note
  over the list: what Lantenna does, which interface it will search and
  the Scan button, so the first action is obvious.
-->
<svelte:options runes={true} />

<script lang="ts">
  import { scanBalloon } from '#lib/app/balloonTexts.ts';
  import { run } from '#lib/app/commands.ts';
  import { balloon, osmButton } from '#lib/osm/actions.ts';
  import { findInterfaceByKey, scanStore } from '#lib/util/scanStore.ts';

  const iface = $derived(findInterfaceByKey($scanStore.interfaces, $scanStore.selectedInterface));
</script>

<section class="lan-welcome" aria-label="Welcome to Lantenna">
  <div class="lan-welcome-panel">
    <div class="lan-welcome-head">
      <span class="lan-welcome-icon" aria-hidden="true"></span>
      <div class="lan-welcome-title">Welcome to Lantenna</div>
    </div>
    <p class="lan-welcome-copy">
      Lantenna finds the computers, printers and other devices on your network.
    </p>
    <p class="lan-welcome-copy lan-welcome-interface">
      {#if iface}This will search {iface.name} ({iface.subnet}).{:else}Choose an interface above, then click Scan.{/if}
    </p>
    <div class="lan-welcome-actions">
      <button
        type="button"
        class="osm-button osm-default lan-welcome-scan"
        data-width="96"
        use:osmButton={() => run({ id: 'scan.toggle' })}
        use:balloon={scanBalloon('idle')}>Scan Network</button
      >
    </div>
  </div>
</section>

<style>
  /* Over the list, not in its flow: the column headers stay visible and
     the panel sits centered in the white area. Presses outside the
     panel go through to the list. */
  .lan-welcome {
    position: absolute;
    inset: 0;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    box-sizing: border-box;
    pointer-events: none;
  }

  /* A Mac OS 8 note: black outline, white/gray bevel and a one-pixel
     hard shadow. */
  .lan-welcome-panel {
    width: 372px;
    max-width: 100%;
    padding: 12px 14px 13px;
    box-sizing: border-box;
    border: 1px solid #000;
    background: #eee;
    box-shadow:
      inset 1px 1px 0 #fff,
      inset -1px -1px 0 #999,
      2px 2px 0 #888;
    color: #000;
    pointer-events: auto;
  }

  .lan-welcome-head {
    display: flex;
    align-items: center;
    gap: 7px;
    margin-bottom: 6px;
  }

  .lan-welcome-icon {
    flex: none;
    width: 16px;
    height: 16px;
    background: var(--osm-sprite-lan-antenna) 0 0 / 16px 16px no-repeat;
  }

  .lan-welcome-title {
    font: var(--osm-font-system);
  }

  .lan-welcome-copy {
    margin: 0 0 4px;
    font: var(--osm-font-small);
  }

  .lan-welcome-interface {
    color: #333;
  }

  .lan-welcome-actions {
    display: flex;
    justify-content: center;
    margin-top: 11px;
  }
</style>
