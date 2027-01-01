<!--
  Scan > Custom Scan…: sets the raw addresses and extra ports passed to
  the Rust scanner. It is drawn as an Osmium window and uses pushButton
  and bindDialogKeys, with a clear native dialog layer instead of a veil.
  Empty fields mean the chosen interface's network and the chosen depth's
  ports. Scan validates, takes the values over and starts a scan; Use
  Defaults clears both and closes. Rust names the field at fault, whose
  error appears under it, focused with its text selected.
-->
<svelte:options runes={true} />

<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { get } from 'svelte/store';
  import { bindDialogKeys, mountWindow, pushButton, type OsmiumWindow } from 'osmium-ui';
  import { closeCustomScanDialog, customScanDialogOpen } from '#lib/app/customScanDialog.ts';
  import { TauriService } from '#lib/tauri.ts';
  import { errorMessage } from '#lib/util/errors.ts';
  import { scanStore } from '#lib/util/scanStore.ts';

  let dialog: HTMLDialogElement;
  let windowHost: HTMLDivElement;
  let addressesField: HTMLInputElement;
  let portsField: HTMLInputElement;
  let defaultsButton: HTMLButtonElement;
  let cancelButton: HTMLButtonElement;
  let scanButton: HTMLButtonElement;
  let osmWindow: OsmiumWindow | null = null;

  let addresses = $state('');
  let ports = $state('');
  let errorField = $state<'addresses' | 'ports' | null>(null);
  let errorText = $state('');
  let busy = $state(false);

  const open = $derived($customScanDialogOpen);

  function show(el: HTMLDialogElement): void {
    if (typeof el.showModal === 'function') {
      if (!el.open) el.showModal();
    } else {
      el.setAttribute('open', '');
    }
  }

  function hide(el: HTMLDialogElement): void {
    if (typeof el.close === 'function' && el.open) el.close();
    else el.removeAttribute('open');
  }

  $effect(() => {
    if (open) {
      const current = get(scanStore).customScan;
      addresses = current?.addresses ?? '';
      ports = current?.ports ?? '';
      errorField = null;
      errorText = '';
      busy = false;
      if (dialog) show(dialog);
      void tick().then(() => {
        if (get(customScanDialogOpen)) addressesField?.focus();
      });
    } else if (dialog) {
      hide(dialog);
    }
  });

  function fieldError(caught: unknown): { field: 'addresses' | 'ports'; message: string } {
    if (caught && typeof caught === 'object') {
      const record = caught as Record<string, unknown>;
      if (
        typeof record.message === 'string' &&
        (record.field === 'addresses' || record.field === 'ports')
      ) {
        return { field: record.field, message: record.message };
      }
    }
    return {
      field: 'addresses',
      message: errorMessage(caught, 'Lantenna couldn’t read these addresses and ports.')
    };
  }

  async function submitScan(): Promise<void> {
    if (busy) return;
    const nextAddresses = addresses.trim();
    const nextPorts = ports.trim();
    busy = true;
    errorField = null;
    errorText = '';

    try {
      if (!nextAddresses && !nextPorts) {
        scanStore.setCustomScan(null);
      } else {
        const summary = await TauriService.describeCustomScan({
          addresses: nextAddresses || null,
          ports: nextPorts || null
        });
        scanStore.setCustomScan({ addresses: nextAddresses, ports: nextPorts, summary });
      }
      closeCustomScanDialog();
      void scanStore.startScan();
    } catch (caught) {
      const problem = fieldError(caught);
      errorField = problem.field;
      errorText = problem.message;
      await tick();
      const field = problem.field === 'ports' ? portsField : addressesField;
      field?.focus();
      field?.select();
    } finally {
      busy = false;
    }
  }

  function useDefaults(): void {
    scanStore.setCustomScan(null);
    closeCustomScanDialog();
  }

  function cancel(): void {
    closeCustomScanDialog();
  }

  function onCancel(event: Event): void {
    event.preventDefault();
    closeCustomScanDialog();
  }

  onMount(() => {
    osmWindow = mountWindow(windowHost, { title: 'Custom Scan', activation: 'manual' });
    pushButton(defaultsButton, useDefaults);
    pushButton(cancelButton, cancel);
    pushButton(scanButton, () => void submitScan());
    const unbindKeys = bindDialogKeys(scanButton, cancelButton, {
      ok: () => void submitScan(),
      cancel,
      active: () => get(customScanDialogOpen)
    });

    return () => {
      unbindKeys();
      osmWindow?.destroy();
      osmWindow = null;
    };
  });
</script>

<dialog
  class="lan-custom-dialog"
  aria-label="Custom Scan"
  bind:this={dialog}
  oncancel={onCancel}
  onclose={() => {
    if (get(customScanDialogOpen)) closeCustomScanDialog();
  }}
>
  <div class="lan-custom-window" bind:this={windowHost}>
    <div class="lan-custom-form">
      <label class="lan-custom-label" for="lan-custom-addresses">Addresses</label>
      <input
        id="lan-custom-addresses"
        class="osm-edit lan-custom-input"
        type="text"
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
        aria-invalid={errorField === 'addresses' ? 'true' : undefined}
        aria-describedby={errorField === 'addresses'
          ? 'lan-custom-addresses-error lan-custom-addresses-help'
          : 'lan-custom-addresses-help'}
        bind:this={addressesField}
        bind:value={addresses}
      />
      {#if errorField === 'addresses'}
        <p id="lan-custom-addresses-error" class="osm-small lan-custom-error" role="alert">{errorText}</p>
      {/if}
      <p id="lan-custom-addresses-help" class="osm-small lan-custom-help">
        For example 192.168.1.10-50 or 10.0.5.0/24. Leave empty for the whole network.
      </p>

      <label class="lan-custom-label" for="lan-custom-ports">Extra ports</label>
      <input
        id="lan-custom-ports"
        class="osm-edit lan-custom-input"
        type="text"
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
        aria-invalid={errorField === 'ports' ? 'true' : undefined}
        aria-describedby={errorField === 'ports'
          ? 'lan-custom-ports-error lan-custom-ports-help'
          : 'lan-custom-ports-help'}
        bind:this={portsField}
        bind:value={ports}
      />
      {#if errorField === 'ports'}
        <p id="lan-custom-ports-error" class="osm-small lan-custom-error" role="alert">{errorText}</p>
      {/if}
      <p id="lan-custom-ports-help" class="osm-small lan-custom-help">
        For example 8123 or 8000-8100, in addition to the ports of the chosen depth.
      </p>

      <div class="lan-custom-actions">
        <button type="button" class="osm-button" bind:this={defaultsButton}>Use Defaults</button>
        <span class="lan-custom-spacer"></span>
        <button type="button" class="osm-button" bind:this={cancelButton}>Cancel</button>
        <button
          type="button"
          class="osm-button osm-default"
          disabled={busy}
          bind:this={scanButton}>Scan</button
        >
      </div>
    </div>
  </div>
</dialog>

<style>
  .lan-custom-dialog {
    width: min(480px, calc(100vw - 32px));
    height: 230px;
    margin: auto;
    padding: 0;
    border: 0;
    border-radius: 0;
    background: transparent;
    color: #000;
    overflow: visible;
  }

  .lan-custom-dialog::backdrop {
    background: transparent;
  }

  .lan-custom-window {
    position: relative;
    width: 100%;
    height: 100%;
  }

  .lan-custom-window :global(.osm-stripes-l) {
    left: 4px;
    width: calc(var(--osm-title-x, 0px) - 7px);
  }

  .lan-custom-window :global(.osm-stripes-r) {
    right: 4px;
  }

  .lan-custom-form {
    position: absolute;
    inset: 0;
    padding: 11px 14px 10px;
    display: flex;
    flex-direction: column;
    box-sizing: border-box;
  }

  .lan-custom-label {
    margin: 0 0 2px;
    font: var(--osm-font-system);
  }

  .lan-custom-input {
    display: block;
    width: 100%;
    box-sizing: border-box;
  }

  .lan-custom-error {
    margin: 2px 0 0;
    color: #000;
    font-weight: 700;
  }

  .lan-custom-help {
    margin: 2px 0 7px;
    color: #000;
  }

  .lan-custom-actions {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-top: auto;
  }

  .lan-custom-spacer {
    flex: 1;
  }
</style>
