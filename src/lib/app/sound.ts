// Owner: platform (sound). Optional sound effects for scans: a sonar
// ping when a new host appears during a scan and a two-note chirp when
// a scan completes. Off by default, chosen from Scan > Sound Effects
// (ui.sound, persisted). All sounds are synthesized with WebAudio; no
// samples are bundled and no network is used.
//
// WebAudio may start suspended until a user gesture. The menu toggle
// primes the context in its gesture, and a capture-phase listener on
// pointerdown/keydown resumes it before the first scan when the
// setting is already on. Failures are logged once and leave the app
// silent; they never affect scanning.

import { get } from 'svelte/store';
import { scanEvents } from '#lib/util/scanEvents.ts';
import { scanStore } from '#lib/util/scanStore.ts';
import { ui } from './ui';

/** At most one ping in this many ms: many hosts can appear in one frame. */
export const PING_INTERVAL_MS = 100;

type AudioContextCtor = new () => AudioContext;

function audioContextConstructor(): AudioContextCtor | null {
  if (typeof window === 'undefined') return null;
  const webkit = window as Window & { webkitAudioContext?: AudioContextCtor };
  return window.AudioContext ?? webkit.webkitAudioContext ?? null;
}

interface SoundPlayer {
  prime(): void;
  ping(): void;
  chirp(): void;
  close(): void;
}

function createPlayer(): SoundPlayer {
  let context: AudioContext | null = null;
  let failed = false;
  let warned = false;

  const warn = (error: unknown) => {
    if (warned) return;
    warned = true;
    console.warn('Lantenna couldn’t play sound effects:', error);
  };

  const create = (): AudioContext | null => {
    if (failed) return null;
    if (context !== null) return context;

    const Ctor = audioContextConstructor();
    if (Ctor === null) {
      failed = true;
      return null;
    }

    try {
      context = new Ctor();
    } catch (error) {
      failed = true;
      warn(error);
      return null;
    }
    return context;
  };

  const ready = (): AudioContext | null => {
    const ctx = create();
    if (ctx === null) return null;
    if (ctx.state === 'suspended') void ctx.resume().catch(warn);
    return ctx;
  };

  const tone = (
    ctx: AudioContext,
    from: number,
    to: number,
    offset: number,
    duration: number,
    peak: number
  ): void => {
    const start = ctx.currentTime + offset;
    const oscillator = ctx.createOscillator();
    const gain = ctx.createGain();

    oscillator.type = 'sine';
    oscillator.frequency.setValueAtTime(from, start);
    if (to !== from) oscillator.frequency.exponentialRampToValueAtTime(to, start + duration);

    gain.gain.setValueAtTime(0.0001, start);
    gain.gain.exponentialRampToValueAtTime(peak, start + 0.012);
    gain.gain.exponentialRampToValueAtTime(0.0001, start + duration);

    oscillator.connect(gain);
    gain.connect(ctx.destination);
    oscillator.start(start);
    oscillator.stop(start + duration + 0.02);
  };

  const play = (tones: (ctx: AudioContext) => void) => {
    const ctx = ready();
    if (ctx === null) return;
    try {
      tones(ctx);
    } catch (error) {
      warn(error);
    }
  };

  return {
    prime() {
      ready();
    },
    ping() {
      // A short falling sonar tone.
      play((ctx) => tone(ctx, 880, 587.33, 0, 0.22, 0.07));
    },
    chirp() {
      // Two rising notes, the second a little longer.
      play((ctx) => {
        tone(ctx, 659.25, 659.25, 0, 0.09, 0.05);
        tone(ctx, 987.77, 987.77, 0.09, 0.14, 0.05);
      });
    },
    close() {
      const old = context;
      context = null;
      if (old !== null) void old.close().catch(() => {});
    }
  };
}

/**
 * Subscribe to the scan store, scan events and the sound setting;
 * returns the disposer. A remount installs fresh listeners, and the
 * old audio context is closed on dispose.
 */
export function installSoundEffects(): () => void {
  const player = createPlayer();
  let soundOn = get(ui).sound;
  let wasScanning = false;
  let known = new Set<string>();
  let lastPing = -Infinity;

  const stopStore = scanStore.subscribe((state) => {
    if (state.scanning && !wasScanning) {
      // The scan starts over the previous rows: they are already known.
      known = new Set(state.hosts.map((host) => host.ip));
      lastPing = -Infinity;
    } else if (state.scanning) {
      for (const host of state.hosts) {
        if (known.has(host.ip)) continue;
        known.add(host.ip);
        if (!soundOn) continue;

        const now = Date.now();
        if (now - lastPing < PING_INTERVAL_MS) continue;
        lastPing = now;
        player.ping();
      }
    } else {
      known = new Set(state.hosts.map((host) => host.ip));
    }
    wasScanning = state.scanning;
  });

  const stopUi = ui.subscribe((state) => {
    if (state.sound === soundOn) return;
    soundOn = state.sound;
    if (soundOn) {
      player.prime();
      // A short ping confirms that sound effects are on.
      player.ping();
    }
  });

  const unlock = () => {
    if (soundOn) player.prime();
  };
  document.addEventListener('pointerdown', unlock, true);
  document.addEventListener('keydown', unlock, true);

  const stopEvents = scanEvents.subscribe((event) => {
    if (event.type === 'scan-complete' && !event.cancelled && soundOn) player.chirp();
  });

  return () => {
    stopStore();
    stopUi();
    stopEvents();
    document.removeEventListener('pointerdown', unlock, true);
    document.removeEventListener('keydown', unlock, true);
    player.close();
  };
}
