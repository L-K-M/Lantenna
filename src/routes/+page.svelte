<!--
  Owner: scaffold (spec 8.3). Spec: 2.1 to 2.10, 8.3 (page skeleton).
  The one Lantenna window: Osmium's hostWindow draws the frame around
  .osm-content, and the regions stack inside it. This file owns the
  region boxes (the CSS below); each component owns what is inside its
  region.
-->
<svelte:options runes={true} />

<script lang="ts">
  import { onMount } from 'svelte';
  import { get } from 'svelte/store';
  import {
    attachBalloon,
    hostWindow,
    isModal,
    onBalloonHelpChange,
    onModalChange,
    setBalloonHelp,
    type OsmiumBalloon,
    type WindowOp
  } from 'osmium-ui';

  import ControlStrip from '#lib/components/ControlStrip.svelte';
  import CustomScanDialog from '#lib/components/CustomScanDialog.svelte';
  import HostIconView from '#lib/components/HostIconView.svelte';
  import HostInfoPane from '#lib/components/HostInfoPane.svelte';
  import HostList from '#lib/components/HostList.svelte';
  import HostSubnetMap from '#lib/components/HostSubnetMap.svelte';
  import MenuBar from '#lib/components/MenuBar.svelte';
  import WelcomePanel from '#lib/components/WelcomePanel.svelte';
  import WindowHeader from '#lib/components/WindowHeader.svelte';

  import { applySystemColors } from '#lib/app/colors.ts';
  import { WINDOW_BALLOONS } from '#lib/app/balloonTexts.ts';
  import { installContextMenuGuard } from '#lib/app/contextMenus.ts';
  import { bindWindow, installFeedback } from '#lib/app/feedback.ts';
  import { installKeyboardHome } from '#lib/app/focus.ts';
  import { installPageKeys } from '#lib/app/keys.ts';
  import { MIN_H, MIN_W } from '#lib/app/layout.ts';
  import { installNativeMenu } from '#lib/app/nativeMenu.ts';
  import { isMac } from '#lib/app/platform.ts';
  import { hostModel } from '#lib/app/hostModel.ts';
  import { installSoundEffects } from '#lib/app/sound.ts';
  import { ui } from '#lib/app/ui.ts';
  import { scheduleUpdateCheck } from '#lib/app/updates.ts';
  import { hostedWindow } from '#lib/app/views.ts';
  import { registerAppSprites } from '#lib/osm/sprites.ts';
  import { installHostHistory } from '#lib/util/hostHistory.ts';
  import { scanStore } from '#lib/util/scanStore.ts';
  import { windowManager } from '#lib/windowManager.ts';

  let frame: HTMLDivElement;

  /** hostWindow's window ops go to the Tauri window. The fold is mirrored
   * into ui first, the startup winShade { on: false } included. */
  function post(op: WindowOp) {
    if (op.op === 'winShade') ui.setShaded(op.on);
    windowManager.apply(op);
  }

  onMount(() => {
    const disposers: (() => void)[] = [];

    registerAppSprites();

    // Balloon Help: restore the remembered state, remember changes.
    setBalloonHelp(get(ui).balloons);
    disposers.push(onBalloonHelpChange((state) => ui.setBalloons(state)));

    // `post` makes the page native: the zoom and grow sizes are used only
    // by a browser tab without it, so zoom's standard size is a dummy.
    const hosted = hostWindow(frame, {
      title: 'Lantenna',
      post,
      zoom: { standard: { w: 0, h: 0 } },
      grow: { min: { w: MIN_W, h: MIN_H } },
      escape: 'ignore',
      activation: 'manual'
    });
    hostedWindow.set(hosted);
    bindWindow(hosted);
    // Restore the remembered window frame, then show the window (it
    // starts hidden so it does not jump from the default size).
    disposers.push(windowManager.startWindow());

    // Balloon Help (and the screen-reader description) for the window's
    // own boxes and title bar, which Osmium draws without balloons.
    const windowBalloons: OsmiumBalloon[] = [];
    for (const [selector, content] of WINDOW_BALLOONS) {
      const target = frame.querySelector<HTMLElement>(selector);
      if (target) windowBalloons.push(attachBalloon(target, { content, trigger: 'balloon-help' }));
    }
    disposers.push(() => {
      for (const balloon of windowBalloons) balloon.detach();
      windowBalloons.length = 0;
    });

    // hostWindow unfolds the page itself when the window grows tall
    // again while shaded (an OS resize), without posting an op.
    const syncShade = () => ui.setShaded(hosted.shaded);
    window.addEventListener('resize', syncShade);
    disposers.push(() => window.removeEventListener('resize', syncShade));

    // Active while the OS says so and no alert is up (spec 2.10). The
    // backend's activity event keeps the title bar active during a Linux
    // move grab, which takes the keyboard focus.
    let osActive = true;
    const sync = () => hosted.window.setActive(osActive && !isModal());
    disposers.push(onModalChange(sync));
    disposers.push(
      windowManager.subscribeActivity((active) => {
        osActive = active;
        ui.setActive(active);
        sync();
        if (active) void applySystemColors();
      })
    );

    // Feedback and host history subscribe before init, so no store event is missed.
    disposers.push(installFeedback());
    disposers.push(installSoundEffects());
    disposers.push(installHostHistory());
    void scanStore.init();
    void applySystemColors();
    if (isMac) disposers.push(installNativeMenu());
    disposers.push(installPageKeys());
    disposers.push(installContextMenuGuard());
    // The host view takes the keyboard now and whenever it has nowhere
    // else to be (spec 3.2).
    disposers.push(installKeyboardHome(frame));
    disposers.push(scheduleUpdateCheck());
    if (isMac) disposers.push(windowManager.trackGrow(frame));
    disposers.push(windowManager.watchResize());

    return () => {
      for (const dispose of disposers.reverse()) dispose();
      scanStore.destroy();
      hostedWindow.set(null);
      hosted.destroy();
    };
  });
</script>

<div class="osm-page-window" bind:this={frame}>
  <div class="osm-content lan-content">
    {#if !isMac}<MenuBar />{/if}
    <ControlStrip />
    <WindowHeader />
    <div class="lan-main" class:lan-no-pane={!$ui.infoPaneShown}>
      <div class="lan-view">
        {#if $ui.viewMode === 'list'}<HostList />{:else if $ui.viewMode === 'icons'}<HostIconView />{:else}<HostSubnetMap />{/if}
        {#if $hostModel.welcome && $ui.viewMode !== 'map'}<WelcomePanel />{/if}
      </div>
      <HostInfoPane />
    </div>
  </div>
</div>
<CustomScanDialog />

<style>
  .lan-content {
    display: flex;
    flex-direction: column;
  }

  /* Osmium hides a collapsed window's content with .osm-shaded
     .osm-content; the scoped rule above has the same specificity and
     may load later, so hide it here too. */
  :global(.osm-shaded) .lan-content {
    display: none;
  }

  /* Region boxes (spec 2.3). The regions are rendered by child
     components, hence :global. */
  .lan-content > :global(.lan-menubar) {
    flex: none;
  }

  .lan-content > :global(.lan-strip) {
    flex: none;
    height: 64px;
    position: relative;
  }

  .lan-content > :global(.lan-header) {
    flex: none;
    position: relative;
  }

  .lan-main {
    flex: 1;
    min-height: 0;
    display: flex;
  }

  .lan-view {
    flex: 1;
    min-width: 0;
    position: relative;
    border-right: 1px solid #000;
  }

  .lan-no-pane .lan-view {
    border-right: 0;
  }

  .lan-view > :global(.lan-list),
  .lan-view > :global(.lan-icons),
  .lan-view > :global(.lan-map) {
    position: absolute;
    inset: 0;
  }

  .lan-main > :global(.lan-pane) {
    flex: none;
    width: 300px;
    position: relative;
    box-shadow: inset 1px 0 #fff;
  }

  /* At narrow window widths the inspector narrows to 252px: the host
     list gets 48px more room, and the 228px tab control keeps its 12px
     side margins (2.3, VIS-1). */
  @media (max-width: 1000px) {
    .lan-main > :global(.lan-pane) {
      width: 252px;
    }
  }

  .lan-main > :global(.lan-pane[hidden]) {
    display: none;
  }
</style>
