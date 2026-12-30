<!--
  Scan > Custom Scan…: sets the raw addresses and ports passed to the Rust
  scanner. Empty fields mean the chosen interface's network or the chosen
  depth's ports. Use Defaults clears both. The backend validates the text
  and returns an error naming the wrong part; the dialog stays open so it
  can be corrected.
-->
<svelte:options runes={true} />

<script lang="ts">
  import { tick } from 'svelte';
  import { get } from 'svelte/store';
  import { closeCustomScanDialog, customScanDialogOpen } from '#lib/app/customScanDialog.ts';
  import { TauriService } from '#lib/tauri.ts';
  import { errorMessage } from '#lib/util/errors.ts';
  import { scanStore } from '#lib/util/scanStore.ts';

  let dialog: HTMLDialogElement;
  let addressesField: HTMLInputElement;
  let addresses = $state('');
  let ports = $state('');
  let error = $state('');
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
      error = '';
      busy = false;
      if (dialog) show(dialog);
      void tick().then(() => {
        if (get(customScanDialogOpen)) addressesField?.focus();
      });
    } else if (dialog) {
      hide(dialog);
    }
  });

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy) return;

    const nextAddresses = addresses.trim();
    const nextPorts = ports.trim();
    if (!nextAddresses && !nextPorts) {
      scanStore.setCustomScan(null);
      closeCustomScanDialog();
      return;
    }

    busy = true;
    error = '';
    try {
      const summary = await TauriService.describeCustomScan({
        addresses: nextAddresses || null,
        ports: nextPorts || null
      });
      scanStore.setCustomScan({ addresses: nextAddresses, ports: nextPorts, summary });
      closeCustomScanDialog();
    } catch (caught) {
      error = errorMessage(caught, 'Lantenna couldn’t read these addresses and ports.');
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
</script>

<dialog
  class="lan-custom-dialog"
  aria-labelledby="lan-custom-title"
  bind:this={dialog}
  oncancel={onCancel}
  onclose={() => {
    if (get(customScanDialogOpen)) closeCustomScanDialog();
  }}
>
  <form class="lan-custom-form" onsubmit={submit}>
    <h2 id="lan-custom-title">Custom Scan</h2>
    <p class="lan-custom-intro">
      Leave a field empty for the selected interface’s network or the selected depth’s ports. Only private network
      addresses are scanned.
    </p>

    <label for="lan-custom-addresses">Addresses</label>
    <input
      id="lan-custom-addresses"
      class="osm-edit lan-custom-input"
      type="text"
      autocomplete="off"
      autocapitalize="off"
      spellcheck="false"
      placeholder="e.g. 192.168.1.10-50"
      aria-describedby="lan-custom-addresses-help"
      bind:this={addressesField}
      bind:value={addresses}
    />
    <p id="lan-custom-addresses-help" class="lan-custom-help">
      Single addresses, ranges or a CIDR block, separated by commas.
    </p>

    <label for="lan-custom-ports">Ports</label>
    <input
      id="lan-custom-ports"
      class="osm-edit lan-custom-input"
      type="text"
      autocomplete="off"
      autocapitalize="off"
      spellcheck="false"
      placeholder="e.g. 22, 80, 8000-8100"
      aria-describedby="lan-custom-ports-help"
      bind:value={ports}
    />
    <p id="lan-custom-ports-help" class="lan-custom-help">Single ports or ranges, separated by commas.</p>

    {#if error}
      <p class="lan-custom-error" role="alert">{error}</p>
    {/if}

    <div class="lan-custom-actions">
      <button type="button" class="lan-dialog-button" onclick={useDefaults}>Use Defaults</button>
      <span class="lan-custom-spacer"></span>
      <button type="button" class="lan-dialog-button" onclick={cancel}>Cancel</button>
      <button type="submit" class="lan-dialog-button" disabled={busy}>OK</button>
    </div>
  </form>
</dialog>

<style>
  .lan-custom-dialog {
    width: min(460px, calc(100vw - 32px));
    margin: auto;
    padding: 0;
    border: 1px solid #000;
    border-radius: 0;
    background: #fff;
    color: #000;
    box-shadow: 2px 2px 0 #000;
    font: var(--osm-font-system);
  }

  .lan-custom-dialog::backdrop {
    background: rgba(0, 0, 0, 0.25);
  }

  .lan-custom-form {
    padding: 12px 16px 14px;
  }

  h2 {
    margin: 0 0 8px;
    font: inherit;
    font-weight: bold;
  }

  .lan-custom-intro {
    margin: 0 0 12px;
    color: #333;
  }

  label {
    display: block;
    margin-bottom: 3px;
  }

  .lan-custom-input {
    display: block;
    width: 100%;
    height: 22px;
    box-sizing: border-box;
  }

  .lan-custom-help {
    margin: 3px 0 10px;
    color: #555;
    font: var(--osm-font-caption);
  }

  .lan-custom-error {
    margin: 0 0 10px;
    padding: 6px 8px;
    border: 1px solid #000;
    background: #fff;
    color: #000;
    font-weight: bold;
  }

  .lan-custom-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 14px;
  }

  .lan-custom-spacer {
    flex: 1;
  }

  .lan-dialog-button {
    min-width: 72px;
    padding: 4px 12px;
    border: 1px solid #000;
    border-radius: 3px;
    background: #fff;
    color: #000;
    box-shadow: 1px 1px 0 #000;
    font: var(--osm-font-system);
    cursor: default;
  }

  .lan-dialog-button:active:not(:disabled) {
    box-shadow: none;
    transform: translate(1px, 1px);
  }

  .lan-dialog-button:focus-visible {
    outline: 2px solid var(--osm-focus-ring);
    outline-offset: 2px;
  }

  .lan-dialog-button:disabled {
    color: #888;
    border-color: #888;
    box-shadow: 1px 1px 0 #888;
  }
</style>
