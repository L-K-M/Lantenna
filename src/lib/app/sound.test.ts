// Owner: platform (sound). The sound-effect cues and the opt-in setting.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { get, writable, type Writable } from 'svelte/store';
import type { ScanStoreState } from '#lib/util/scanStore.ts';

const fake = vi.hoisted(() => ({ store: null as unknown as Writable<ScanStoreState> }));
vi.mock('#lib/util/scanStore.ts', async () => {
  const { writable: make } = await import('svelte/store');
  fake.store = make({ scanning: false, hosts: [] } as unknown as ScanStoreState);
  return { scanStore: { subscribe: fake.store.subscribe } };
});

import { scanEvents } from '#lib/util/scanEvents.ts';
import { installSoundEffects, PING_INTERVAL_MS } from './sound';
import { ui } from './ui';

class FakeGain {
  readonly gain = {
    setValueAtTime: vi.fn(),
    exponentialRampToValueAtTime: vi.fn()
  };
  readonly connect = vi.fn();
}

class FakeOscillator {
  type = '';
  readonly frequency = {
    setValueAtTime: vi.fn(),
    exponentialRampToValueAtTime: vi.fn()
  };
  readonly connect = vi.fn();
  readonly start = vi.fn();
  readonly stop = vi.fn();
}

class FakeAudioContext {
  state: AudioContextState = 'running';
  currentTime = 0;
  readonly destination = {};
  readonly oscillators: FakeOscillator[] = [];
  readonly resumed = vi.fn(async () => {});
  readonly closed = vi.fn(async () => {});

  createOscillator(): OscillatorNode {
    const oscillator = new FakeOscillator();
    this.oscillators.push(oscillator);
    return oscillator as unknown as OscillatorNode;
  }

  createGain(): GainNode {
    return new FakeGain() as unknown as GainNode;
  }

  resume(): Promise<void> {
    return this.resumed();
  }

  close(): Promise<void> {
    return this.closed();
  }
}

const audio = vi.hoisted(() => ({ contexts: [] as FakeAudioContext[] }));

class TrackedAudioContext extends FakeAudioContext {
  constructor() {
    super();
    audio.contexts.push(this);
  }
}

const windowAudio = window as unknown as { AudioContext?: unknown };
let originalAudio: unknown;
let stop: (() => void) | null = null;

function setHosts(ips: string[]): void {
  fake.store.set({
    scanning: true,
    hosts: ips.map((ip) => ({ ip }))
  } as unknown as ScanStoreState);
}

beforeEach(() => {
  localStorage.clear();
  audio.contexts.length = 0;
  originalAudio = windowAudio.AudioContext;
  windowAudio.AudioContext = TrackedAudioContext;
  ui.setSound(false);
  fake.store.set({ scanning: false, hosts: [] } as unknown as ScanStoreState);
  vi.spyOn(Date, 'now').mockReturnValue(1000);
});

afterEach(() => {
  stop?.();
  stop = null;
  ui.setSound(false);
  localStorage.clear();
  windowAudio.AudioContext = originalAudio;
  vi.restoreAllMocks();
});

describe('installSoundEffects', () => {
  it('stays silent while sound effects are off', () => {
    stop = installSoundEffects();

    setHosts([]);
    setHosts(['10.0.0.1']);
    scanEvents.emit({ type: 'scan-complete', hostCount: 1, cancelled: false });

    expect(audio.contexts).toHaveLength(0);
  });

  it('plays a ping for a new host during a scan and a chirp at the end', () => {
    fake.store.set({ scanning: false, hosts: [{ ip: '10.0.0.1' }] } as unknown as ScanStoreState);
    stop = installSoundEffects();

    // Turning the sound on confirms it with one ping.
    ui.setSound(true);
    const ctx = audio.contexts[0]!;
    expect(ctx.oscillators).toHaveLength(1);
    ctx.oscillators.length = 0;

    // The hosts already listed when the scan starts are not new.
    setHosts(['10.0.0.1']);
    expect(ctx.oscillators).toHaveLength(0);

    vi.mocked(Date.now).mockReturnValue(1000 + PING_INTERVAL_MS);
    setHosts(['10.0.0.1', '10.0.0.2']);
    expect(ctx.oscillators).toHaveLength(1);

    // A second host in the same interval is quiet...
    setHosts(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
    expect(ctx.oscillators).toHaveLength(1);

    // ...and a later one pings again.
    vi.mocked(Date.now).mockReturnValue(1000 + 2 * PING_INTERVAL_MS);
    setHosts(['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4']);
    expect(ctx.oscillators).toHaveLength(2);

    ctx.oscillators.length = 0;
    scanEvents.emit({ type: 'scan-complete', hostCount: 4, cancelled: false });
    expect(ctx.oscillators).toHaveLength(2); // two-note chirp

    // A cancelled scan ends quietly.
    ctx.oscillators.length = 0;
    scanEvents.emit({ type: 'scan-complete', hostCount: 4, cancelled: true });
    expect(ctx.oscillators).toHaveLength(0);
  });

  it('goes quiet when sound effects are turned off', () => {
    stop = installSoundEffects();
    ui.setSound(true);
    const ctx = audio.contexts[0]!;
    ui.setSound(false);
    ctx.oscillators.length = 0;

    setHosts([]);
    setHosts(['10.0.0.1']);
    scanEvents.emit({ type: 'scan-complete', hostCount: 1, cancelled: false });

    expect(ctx.oscillators).toHaveLength(0);
  });

  it('closes the audio context and stops listening when disposed', () => {
    stop = installSoundEffects();
    ui.setSound(true);
    const ctx = audio.contexts[0]!;
    const count = ctx.oscillators.length;

    stop();
    stop = null;

    expect(ctx.closed).toHaveBeenCalledOnce();
    setHosts([]);
    setHosts(['10.0.0.1']);
    scanEvents.emit({ type: 'scan-complete', hostCount: 1, cancelled: false });
    expect(ctx.oscillators).toHaveLength(count);
  });

  it('warns once and stays silent when audio is unavailable', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    windowAudio.AudioContext = class {
      constructor() {
        throw new Error('no audio device');
      }
    };
    stop = installSoundEffects();

    expect(() => ui.setSound(true)).not.toThrow();
    setHosts([]);
    setHosts(['10.0.0.1']);
    scanEvents.emit({ type: 'scan-complete', hostCount: 1, cancelled: false });

    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith('Lantenna couldn’t play sound effects:', expect.any(Error));
  });
});

it('stores the sound setting as on or off', async () => {
  localStorage.clear();
  vi.resetModules();
  const fresh = await import('./ui').then((m) => m.ui);
  expect(get(fresh).sound).toBe(false);

  fresh.setSound(true);
  expect(localStorage.getItem('lantenna.sound')).toBe('on');

  vi.resetModules();
  const reloaded = await import('./ui').then((m) => m.ui);
  expect(get(reloaded).sound).toBe(true);

  reloaded.setSound(false);
  expect(localStorage.getItem('lantenna.sound')).toBe('off');
});
