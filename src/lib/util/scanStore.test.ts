// Owner: scaffold (spec 8.3); unit D extends it (8.4: the store emits the
// right events; 3.5: its storage goes through storage.ts).
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import type { Host, NetworkInterface, ScanResult } from '#lib/types.ts';
import type { ScanEvent } from './scanEvents';
import { refuseStorage } from './storage.fixture';

type Handler = (event: { payload: unknown }) => void;

const native = vi.hoisted(() => {
  const handlers = new Map<string, (event: { payload: unknown }) => void>();
  return {
    handlers,
    listen: vi.fn(async (event: string, handler: (event: { payload: unknown }) => void) => {
      handlers.set(event, handler);
      return () => {};
    }),
    invoke: vi.fn()
  };
});

vi.mock('@tauri-apps/api/event', () => ({ listen: native.listen }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: native.invoke }));

const EN0: NetworkInterface = {
  name: 'en0',
  ip: '192.168.1.23',
  cidr: 24,
  subnet: '192.168.1.0/24',
  host_count: 254,
  is_default_route: true
};

function host(ip: string, mac: string | null = null): Host {
  return {
    ip,
    name: null,
    reachable: true,
    open_ports: [],
    last_seen: '',
    fingerprint:
      mac === null
        ? null
        : {
            mac_address: mac,
            oui: null,
            vendor: null,
            manufacturer: null,
            model_guess: null,
            device_type: null,
            os_guess: null,
            confidence: 50,
            sources: [],
            notes: [],
            discovered_services: [],
            last_updated: ''
          }
  };
}

function result(over: Partial<ScanResult> = {}): ScanResult {
  return {
    started_at: '2026-09-27T13:00:00Z',
    completed_at: '2026-09-27T13:42:00Z',
    cancelled: false,
    hosts: [host('192.168.1.1'), host('192.168.1.31')],
    options: {
      interface_name: 'en0',
      subnet: '192.168.1.0/24',
      port_profile: 'standard',
      discovery_mode: 'hybrid',
      timeout_ms: 450,
      max_hosts: 254
    },
    ...over
  };
}

/** Backend answers by command; a function answer is called (and may throw). */
let answers: Record<string, unknown> = {};

/** A store as the page gets it at launch, with its own scanEvents. */
async function freshStore() {
  vi.resetModules();
  const { scanStore, scanProgress } = await import('./scanStore');
  const { scanEvents } = await import('./scanEvents');
  const events: ScanEvent[] = [];
  scanEvents.subscribe((e) => events.push(e));
  return { scanStore, scanProgress, events };
}

function emit(event: string, payload: unknown) {
  (native.handlers.get(event) as Handler)({ payload });
}

let restoreStorage: (() => void) | null = null;

beforeEach(() => {
  localStorage.clear();
  native.listen.mockClear();
  native.handlers.clear();
  answers = { get_network_interfaces: [], get_scan_results: null };
  native.invoke.mockReset();
  native.invoke.mockImplementation(async (command: string) => {
    const answer = answers[command];
    return typeof answer === 'function' ? (answer as () => unknown)() : (answer ?? null);
  });
});

afterEach(() => {
  restoreStorage?.();
  restoreStorage = null;
  vi.restoreAllMocks();
});

it('reads as loading from launch until init settles', async () => {
  const { scanStore } = await freshStore();
  expect(get(scanStore)).toMatchObject({ loading: true, interfaces: [], error: null });

  const init = scanStore.init();
  expect(get(scanStore).loading).toBe(true);
  await init;

  expect(get(scanStore)).toMatchObject({ loading: false, error: null });
  expect(native.listen).toHaveBeenCalledTimes(5);
  scanStore.destroy();
});

it('drops the last scan when destroyed while init is still loading', async () => {
  let release: (value: ScanResult) => void = () => {};
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: () =>
      new Promise<ScanResult>((resolve) => {
        release = resolve;
      })
  };
  const { scanStore, events } = await freshStore();
  const init = scanStore.init();
  await new Promise((resolve) => setTimeout(resolve, 0));

  scanStore.destroy();
  release(result());
  await init;

  expect(get(scanStore).loading).toBe(true);
  expect(localStorage.getItem('lantenna.selectedInterface')).toBeNull();
  expect(events).toEqual([]);
});

it('reports a listener that fails to attach as an init failure', async () => {
  native.listen.mockRejectedValueOnce(new Error('event plugin unavailable'));
  const { scanStore, events } = await freshStore();

  await expect(scanStore.init()).resolves.toBeUndefined();

  expect(get(scanStore)).toMatchObject({ loading: false, error: 'event plugin unavailable' });
  expect(events).toEqual([{ type: 'init-failed', message: 'event plugin unavailable' }]);
  scanStore.destroy();
});

it('reports an init failure with the fallback message', async () => {
  // Tauri rejects with the command's error value; here, not a string.
  answers.get_network_interfaces = () => {
    throw {};
  };
  const { scanStore, events } = await freshStore();

  await scanStore.init();

  expect(events).toEqual([{ type: 'init-failed', message: 'Failed to initialize scanner' }]);
  expect(get(scanStore).error).toBe('Failed to initialize scanner');
  scanStore.destroy();
});

it('reads the last scan, stopped or not, at init', async () => {
  answers = { get_network_interfaces: [EN0], get_scan_results: result({ cancelled: true }) };
  const { scanStore, events } = await freshStore();

  await scanStore.init();

  expect(get(scanStore)).toMatchObject({
    lastScanAt: '2026-09-27T13:42:00Z',
    lastScanCancelled: true,
    selectedInterface: 'en0|192.168.1.23'
  });
  expect(events).toEqual([]);
  expect(localStorage.getItem('lantenna.selectedInterface')).toBe('en0|192.168.1.23');
  scanStore.destroy();
});

it('emits scan-complete with the host count and whether it was stopped', async () => {
  answers = { get_network_interfaces: [EN0], get_scan_results: null, start_scan: null };
  const { scanStore, events } = await freshStore();
  await scanStore.init();
  await scanStore.startScan();

  emit('scan-complete', result({ cancelled: true, hosts: [host('192.168.1.1')] }));

  expect(events).toEqual([{ type: 'scan-complete', hostCount: 1, cancelled: true }]);
  expect(get(scanStore)).toMatchObject({ scanning: false, lastScanCancelled: true, error: null });

  emit('scan-complete', result());
  expect(events.at(-1)).toEqual({ type: 'scan-complete', hostCount: 2, cancelled: false });
  expect(get(scanStore).lastScanCancelled).toBe(false);
  scanStore.destroy();
});

it('emits scan-error with the backend message', async () => {
  answers = { get_network_interfaces: [EN0], get_scan_results: null, start_scan: null };
  const { scanStore, events } = await freshStore();
  await scanStore.init();
  await scanStore.startScan();

  emit('scan-error', { message: "Interface 'en0' not found" });

  expect(events).toEqual([{ type: 'scan-error', message: "Interface 'en0' not found" }]);
  expect(get(scanStore)).toMatchObject({ scanning: false, error: "Interface 'en0' not found" });
  scanStore.destroy();
});

it('emits no-interface when there is nothing to scan', async () => {
  const { scanStore, events } = await freshStore();
  await scanStore.init();

  await scanStore.startScan();

  expect(events).toEqual([{ type: 'no-interface' }]);
  expect(native.invoke).not.toHaveBeenCalledWith('start_scan', expect.anything());
  scanStore.destroy();
});

it('emits start-failed and rolls back when the scan can’t start', async () => {
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: null,
    start_scan: () => {
      throw 'A scan is already running';
    }
  };
  const { scanStore, events } = await freshStore();
  await scanStore.init();

  await scanStore.startScan();

  expect(events).toEqual([{ type: 'start-failed', message: 'A scan is already running' }]);
  expect(get(scanStore)).toMatchObject({ scanning: false, error: 'A scan is already running', pendingIps: [] });
  scanStore.destroy();
});

it('emits cancel-failed and keeps scanning when the stop is refused', async () => {
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: null,
    start_scan: null,
    cancel_scan: () => {
      throw {};
    }
  };
  const { scanStore, events } = await freshStore();
  await scanStore.init();
  await scanStore.startScan();

  await scanStore.cancelScan();

  expect(events).toEqual([{ type: 'cancel-failed', message: 'Failed to cancel scan' }]);
  expect(get(scanStore)).toMatchObject({ scanning: true, stopping: false });
  scanStore.destroy();
});

it('keeps scan discovery evidence when a deep scan brings none', async () => {
  const listed: Host = { ...host('192.168.1.31'), discovered_via: { method: 'arp' } };
  const refreshed: Host = { ...host('192.168.1.31'), reachable: false };
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [listed] }),
    scan_host_ports: refreshed
  };
  const { scanStore } = await freshStore();
  await scanStore.init();

  await scanStore.refreshHostPorts('192.168.1.31');

  expect(get(scanStore).hosts.find((item) => item.ip === '192.168.1.31')?.discovered_via).toEqual({ method: 'arp' });
  scanStore.destroy();
});

it('emits the deep scan’s outcome', async () => {
  const scanned: Host = { ...host('192.168.1.31'), open_ports: [{ port: 22, state: 'open', service: 'ssh', banner: null }] };
  answers = { get_network_interfaces: [EN0], get_scan_results: null, scan_host_ports: scanned };
  const { scanStore, scanProgress, events } = await freshStore();
  await scanStore.init();

  await scanStore.refreshHostPorts('192.168.1.31');
  expect(events).toEqual([{ type: 'deep-scan-done', ip: '192.168.1.31', openPorts: 1, reachable: true }]);
  expect(get(scanProgress).hostScanProgress).toMatchObject({ running: false, found: 1 });

  answers.scan_host_ports = () => {
    throw "Invalid IPv4 address '192.168.1.300'";
  };
  await scanStore.refreshHostPorts('192.168.1.300');
  expect(events.at(-1)).toEqual({
    type: 'deep-scan-failed',
    ip: '192.168.1.300',
    message: "Invalid IPv4 address '192.168.1.300'"
  });

  // One at a time: a second request while one runs is refused.
  let finish!: (h: Host) => void;
  answers.scan_host_ports = () => new Promise<Host>((r) => (finish = r));
  const running = scanStore.refreshHostPorts('192.168.1.31');
  await scanStore.refreshHostPorts('192.168.1.1');
  expect(events.at(-1)).toEqual({ type: 'deep-scan-busy', ip: '192.168.1.1' });
  finish(scanned);
  await running;
  scanStore.destroy();
});

it('keeps what it knows about a host that does not answer its deep scan', async () => {
  const pc = {
    ...host('192.168.1.45', 'AA:BB:CC:00:11:22'),
    name: 'Office PC', name_source: 'mDNS', dns_name: 'office-pc.local',
    last_seen: '2026-09-20T08:00:00Z'
  };
  const silent = { ...host(pc.ip), reachable: false, last_seen: '2026-09-27T13:42:00Z' };
  answers = { get_network_interfaces: [EN0], get_scan_results: result({ hosts: [pc] }), scan_host_ports: silent };
  const { scanStore } = await freshStore();
  await scanStore.init();
  await scanStore.refreshHostPorts(pc.ip);
  expect(get(scanStore).hosts[0]).toMatchObject({ ...pc, reachable: false });
  const other = { ...host(pc.ip, 'DE:EE:FF:00:11:22'), reachable: false };
  answers.scan_host_ports = other;
  await scanStore.refreshHostPorts(pc.ip);
  expect(get(scanStore).hosts[0]).toMatchObject({ name: null, fingerprint: other.fingerprint });
  scanStore.destroy();
});

it('leaves an unanswered stale favorite marked Not seen', async () => {
  const pc = { ...host('192.168.1.45', 'AA:BB:CC:00:11:22'), name: 'PC', last_seen: '2026-09-20T08:00:00Z' };
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify([pc.ip]));
  localStorage.setItem('lantenna.favoriteHosts', JSON.stringify({ [pc.ip]: pc }));
  answers = {
    get_network_interfaces: [EN0], get_scan_results: result(),
    scan_host_ports: { ...host(pc.ip), reachable: false }
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  const before = get(scanStore).hosts.find(h => h.ip === pc.ip);
  expect(get(scanStore).staleFavoriteIps).toContain(pc.ip);
  await scanStore.refreshHostPorts(pc.ip);
  expect(get(scanStore).staleFavoriteIps).toContain(pc.ip);
  expect(get(scanStore).hosts.find(h => h.ip === pc.ip)).toEqual(before);
  scanStore.destroy();
});

it('stops a deep scan without overwriting the host with partial results', async () => {
  const original = host('192.168.1.31');
  let finish!: (h: Host) => void;
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [original] }),
    scan_host_ports: () => new Promise<Host>((r) => (finish = r)),
    cancel_host_scan: null
  };
  const { scanStore, scanProgress, events } = await freshStore();
  await scanStore.init();
  const before = get(scanStore).hosts;

  const running = scanStore.refreshHostPorts('192.168.1.31');
  await scanStore.cancelDeepScan();
  expect(events).toEqual([]);
  expect(native.invoke).toHaveBeenCalledWith('cancel_host_scan');

  finish({ ...original, open_ports: [] });
  await running;

  expect(events).toEqual([{ type: 'deep-scan-cancelled', ip: '192.168.1.31' }]);
  expect(get(scanStore).hosts).toEqual(before);
  expect(get(scanProgress).hostScanProgress).toMatchObject({ running: false });
  scanStore.destroy();
});

it('keeps the deep scan port totals when the result arrives', async () => {
  let finish!: (h: Host) => void;
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: null,
    scan_host_ports: () => new Promise<Host>((r) => (finish = r))
  };
  const { scanStore, scanProgress } = await freshStore();
  await scanStore.init();

  const running = scanStore.refreshHostPorts('192.168.1.31');
  emit('host-scan-progress', {
    phase: 'ports',
    scanned: 2087,
    total: 2087,
    found: 4,
    running: true,
    current_ip: '192.168.1.31'
  });
  expect(get(scanProgress).hostScanProgress).toMatchObject({ scanned: 2087, total: 2087 });

  const finished = host('192.168.1.31');
  finished.open_ports = [22, 80, 443, 445, 5900].map((port) => ({
    port,
    state: 'open' as const,
    service: null,
    banner: null
  }));
  finish(finished);
  await running;

  expect(get(scanProgress).hostScanProgress).toMatchObject({
    scanned: 2087,
    total: 2087,
    found: 5,
    running: false
  });
  scanStore.destroy();
});

it('reads its saved state through storage.ts, garbage as defaults', async () => {
  localStorage.setItem('lantenna.favoriteIps', '["192.168.1.9", 7, "192.168.1.2"]');
  localStorage.setItem('lantenna.hiddenIps', '{not json');
  localStorage.setItem('lantenna.customNames', '{"192.168.1.2": "NAS", "192.168.1.3": 5}');
  localStorage.setItem('lantenna.favoriteHosts', '"a string"');
  localStorage.setItem('lantenna.selectedInterface', 'en0');
  const { scanStore } = await freshStore();

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.2', '192.168.1.9'],
    hiddenIps: [],
    customNames: { '192.168.1.2': 'NAS' },
    selectedInterface: 'en0',
    staleFavoriteIps: ['192.168.1.2', '192.168.1.9']
  });
  // Favorites without snapshots start as blank stale rows.
  expect(get(scanStore).hosts.map((h) => h.ip)).toEqual(['192.168.1.2', '192.168.1.9']);
});

it('keeps working when storage is refused (spec 3.5)', async () => {
  const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  restoreStorage = refuseStorage({
    getItem: new DOMException('denied', 'SecurityError'),
    setItem: new DOMException('full', 'QuotaExceededError'),
    removeItem: new DOMException('full', 'QuotaExceededError')
  });
  answers = { get_network_interfaces: [EN0], get_scan_results: result() };
  const { scanStore } = await freshStore();
  expect(get(scanStore).favoriteIps).toEqual([]);
  await scanStore.init();

  expect(() => scanStore.toggleFavorite('192.168.1.31')).not.toThrow();
  expect(() => scanStore.toggleHidden('192.168.1.1')).not.toThrow();
  expect(() => scanStore.setCustomName('192.168.1.31', 'Printer')).not.toThrow();
  expect(() => scanStore.setInterface('en0|192.168.1.23')).not.toThrow();

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.31'],
    hiddenIps: ['192.168.1.1'],
    customNames: { '192.168.1.31': 'Printer' }
  });
  expect(warn).toHaveBeenCalledWith('Lantenna couldn’t save lantenna.favoriteIps:', expect.any(DOMException));
  scanStore.destroy();
});

it('saves its state under the unchanged keys and formats', async () => {
  answers = { get_network_interfaces: [EN0], get_scan_results: result() };
  const { scanStore } = await freshStore();
  await scanStore.init();

  scanStore.toggleFavorite('192.168.1.31');
  scanStore.toggleHidden('192.168.1.1');
  scanStore.setCustomName('192.168.1.31', ' Printer ');

  expect(JSON.parse(localStorage.getItem('lantenna.favoriteIps')!)).toEqual(['192.168.1.31']);
  expect(Object.keys(JSON.parse(localStorage.getItem('lantenna.favoriteHosts')!))).toEqual(['192.168.1.31']);
  expect(JSON.parse(localStorage.getItem('lantenna.hiddenIps')!)).toEqual(['192.168.1.1']);
  expect(JSON.parse(localStorage.getItem('lantenna.customNames')!)).toEqual({ '192.168.1.31': 'Printer' });

  scanStore.setInterface('');
  expect(localStorage.getItem('lantenna.selectedInterface')).toBeNull();
  scanStore.destroy();
});


function restoreListenMock() {
  native.listen.mockImplementation(async (event: string, handler: (event: { payload: unknown }) => void) => {
    native.handlers.set(event, handler);
    return () => {};
  });
}

it('unlistens a late listener and ignores init after destroy', async () => {
  const unlisten = vi.fn();
  let settle: ((fn: () => void) => void) | null = null;
  native.listen.mockImplementation(
    (event: string, handler: (event: { payload: unknown }) => void) =>
      new Promise((resolve) => {
        settle = (fn) => {
          native.handlers.set(event, handler);
          resolve(fn);
        };
      })
  );
  try {
    const { scanStore } = await freshStore();
    const init = scanStore.init();
    await Promise.resolve();
    expect(native.listen).toHaveBeenCalledTimes(1);

    scanStore.destroy();
    settle!(unlisten);
    await init;

    expect(unlisten).toHaveBeenCalledOnce();
    expect(native.listen).toHaveBeenCalledTimes(1);
    expect(native.invoke).not.toHaveBeenCalled();
    expect(get(scanStore).loading).toBe(true);
  } finally {
    restoreListenMock();
  }
});

it('ignores events delivered by a previous session after remount', async () => {
  const { scanStore, events } = await freshStore();
  await scanStore.init();
  const oldError = native.handlers.get('scan-error')!;
  scanStore.destroy();
  await scanStore.init();

  oldError({ payload: { message: 'stale' } });
  expect(get(scanStore).error).toBeNull();
  expect(events).toEqual([]);
  emit('scan-error', { message: 'current' });
  expect(get(scanStore).error).toBe('current');
  scanStore.destroy();
});

it('keeps the new listeners when an old registration fails after remount', async () => {
  let rejectOld!: (error: Error) => void;
  native.listen.mockImplementationOnce(() => new Promise((_, reject) => {
    rejectOld = reject;
  }));
  const { scanStore, events } = await freshStore();
  const oldInit = scanStore.init();
  scanStore.destroy();
  await scanStore.init();

  rejectOld(new Error('late failure'));
  await oldInit;
  await scanStore.init();

  expect(events).toEqual([]);
  expect(native.listen).toHaveBeenCalledTimes(6); // one stale registration, five current
  scanStore.destroy();
});

it('attaches only one copy of the listeners when init runs twice', async () => {
  const unlisten = vi.fn();
  const resolvers: (() => void)[] = [];
  native.listen.mockImplementation(
    (event: string, handler: (event: { payload: unknown }) => void) =>
      new Promise((resolve) => {
        resolvers.push(() => {
          native.handlers.set(event, handler);
          resolve(unlisten);
        });
      })
  );
  const flush = async () => {
    for (let turn = 0; turn < 10; turn += 1) {
      while (resolvers.length > 0) resolvers.shift()!();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  };
  try {
    answers = { get_network_interfaces: [EN0], get_scan_results: null };
    const { scanStore } = await freshStore();
    const first = scanStore.init();
    const second = scanStore.init();
    await flush();
    await Promise.all([first, second]);

    expect(native.listen).toHaveBeenCalledTimes(5);
    expect(get(scanStore).loading).toBe(false);
    scanStore.destroy();
    expect(unlisten).toHaveBeenCalledTimes(5);
  } finally {
    restoreListenMock();
  }
});

it('takes back partly attached listeners when one listen call fails', async () => {
  const unlistens: ReturnType<typeof vi.fn>[] = [];
  let call = 0;
  native.listen.mockImplementation(async (event: string, handler: (event: { payload: unknown }) => void) => {
    call += 1;
    if (call === 3) throw new Error('event plugin unavailable');
    native.handlers.set(event, handler);
    const unlisten = vi.fn();
    unlistens.push(unlisten);
    return unlisten;
  });
  try {
    const { scanStore } = await freshStore();
    await scanStore.init();
    expect(native.listen).toHaveBeenCalledTimes(3);
    expect(unlistens).toHaveLength(2);
    expect(unlistens[0]).toHaveBeenCalledOnce();
    expect(unlistens[1]).toHaveBeenCalledOnce();
    expect(get(scanStore)).toMatchObject({ loading: false, error: 'event plugin unavailable' });
    const oldFound = native.handlers.get('host-found')!;

    // The next init starts over and ends with one copy of all five listeners.
    await scanStore.init();
    expect(native.listen).toHaveBeenCalledTimes(8);
    expect(unlistens).toHaveLength(7);
    const active = unlistens.filter((fn) => fn.mock.calls.length === 0);
    expect(active).toHaveLength(5);
    expect(get(scanStore)).toMatchObject({ loading: false, error: null });
    oldFound({ payload: host('192.168.1.44') });
    expect(get(scanStore).hosts).toEqual([]);
    scanStore.destroy();
    expect(unlistens.every((fn) => fn.mock.calls.length === 1)).toBe(true);
  } finally {
    restoreListenMock();
  }
});

function macHost(ip: string, mac: string, name: string | null = null): Host {
  return {
    ...host(ip),
    name,
    fingerprint: {
      mac_address: mac,
      oui: mac.slice(0, 8),
      vendor: null,
      manufacturer: null,
      model_guess: null,
      device_type: null,
      os_guess: null,
      confidence: 40,
      sources: ['arp-table'],
      notes: [],
      discovered_services: [],
      last_updated: '2026-09-27T13:00:00Z'
    }
  };
}

it('migrates version 1.1.0 IP-keyed data to MAC identities and follows them across scans', async () => {
  const nas = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const tv = macHost('192.168.1.61', 'AA:BB:CC:DD:EE:61', 'tv');
  // Values as version 1.1.0 writes them.
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.10', '192.168.1.61']));
  localStorage.setItem(
    'lantenna.favoriteHosts',
    JSON.stringify({ '192.168.1.10': nas, '192.168.1.61': tv })
  );
  localStorage.setItem('lantenna.hiddenIps', JSON.stringify(['192.168.1.10']));
  localStorage.setItem(
    'lantenna.customNames',
    JSON.stringify({ '192.168.1.10': 'NAS', '192.168.1.61': 'Living Room TV' })
  );
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [nas] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.10', '192.168.1.61'],
    hiddenIps: ['192.168.1.10'],
    staleFavoriteIps: ['192.168.1.61'],
    customNames: { '192.168.1.10': 'NAS', '192.168.1.61': 'Living Room TV' }
  });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.favoriteIds).toEqual(['mac:AA:BB:CC:DD:EE:10', 'mac:AA:BB:CC:DD:EE:61']);
  expect(devices.hiddenIds).toEqual(['mac:AA:BB:CC:DD:EE:10']);

  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [macHost('192.168.1.50', 'AA:BB:CC:DD:EE:10', 'nas'), macHost('192.168.1.70', 'AA:BB:CC:DD:EE:61', 'tv')]
    })
  );

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.50', '192.168.1.70'],
    hiddenIps: ['192.168.1.50'],
    staleFavoriteIps: [],
    customNames: { '192.168.1.50': 'NAS', '192.168.1.70': 'Living Room TV' }
  });

  // Legacy keys stay readable by an older Lantenna, now at the new addresses.
  expect(JSON.parse(localStorage.getItem('lantenna.favoriteIps')!)).toEqual(['192.168.1.50', '192.168.1.70']);
  expect(JSON.parse(localStorage.getItem('lantenna.hiddenIps')!)).toEqual(['192.168.1.50']);
  expect(JSON.parse(localStorage.getItem('lantenna.customNames')!)).toEqual({
    '192.168.1.50': 'NAS',
    '192.168.1.70': 'Living Room TV'
  });
  expect(Object.keys(JSON.parse(localStorage.getItem('lantenna.favoriteHosts')!)).sort()).toEqual([
    '192.168.1.50',
    '192.168.1.70'
  ]);
  scanStore.destroy();
});

it('keeps labels with the device when two hosts swap addresses', async () => {
  const nas = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const phone = macHost('192.168.1.20', '5A:12:34:56:78:9A', 'phone');
  answers = { get_network_interfaces: [EN0], get_scan_results: result({ hosts: [nas, phone] }), start_scan: null };
  const { scanStore } = await freshStore();
  await scanStore.init();

  scanStore.toggleFavorite('192.168.1.10');
  scanStore.toggleHidden('192.168.1.10');
  scanStore.setCustomName('192.168.1.10', 'NAS');

  await scanStore.startScan();
  emit(
    'scan-complete',
    result({ hosts: [{ ...phone, ip: '192.168.1.10' }, { ...nas, ip: '192.168.1.20' }] })
  );

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.20'],
    hiddenIps: ['192.168.1.20'],
    customNames: { '192.168.1.20': 'NAS' }
  });
  expect(JSON.parse(localStorage.getItem('lantenna.favoriteIps')!)).toEqual(['192.168.1.20']);
  expect(JSON.parse(localStorage.getItem('lantenna.devices')!).favoriteIds).toEqual([
    'mac:AA:BB:CC:DD:EE:10'
  ]);
  scanStore.destroy();
});

it('ignores a malformed favorite snapshot instead of breaking the list', async () => {
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.9']));
  localStorage.setItem(
    'lantenna.favoriteHosts',
    JSON.stringify({ '192.168.1.9': { ip: '192.168.1.9', name: null, reachable: true, open_ports: 'bad' } })
  );
  const { scanStore } = await freshStore();

  const stale = get(scanStore).hosts.find((item) => item.ip === '192.168.1.9');
  expect(stale).toMatchObject({ ip: '192.168.1.9', open_ports: [], fingerprint: null, reachable: false });
  expect(get(scanStore).staleFavoriteIps).toEqual(['192.168.1.9']);
});

it('keeps three hosts that share one MAC apart through migration and a scan', async () => {
  const shared = '02:11:22:33:44:55';
  const h31 = macHost('192.168.1.31', shared, 'printer');
  const h32 = macHost('192.168.1.32', shared, 'tv');
  const h33 = macHost('192.168.1.33', shared, 'plug');
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.31']));
  localStorage.setItem('lantenna.favoriteHosts', JSON.stringify({ '192.168.1.31': h31 }));
  localStorage.setItem('lantenna.hiddenIps', JSON.stringify(['192.168.1.33']));
  localStorage.setItem(
    'lantenna.customNames',
    JSON.stringify({ '192.168.1.31': 'Printer', '192.168.1.32': 'Living Room TV' })
  );
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [h31, h32, h33] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.31'],
    hiddenIps: ['192.168.1.33'],
    staleFavoriteIps: [],
    customNames: { '192.168.1.31': 'Printer', '192.168.1.32': 'Living Room TV' }
  });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.favoriteIds).toEqual(['ip:192.168.1.31']);
  expect(devices.hiddenIds).toEqual(['ip:192.168.1.33']);
  expect(devices.customNames).toEqual({
    'ip:192.168.1.31': 'Printer',
    'ip:192.168.1.32': 'Living Room TV'
  });
  expect(devices.sharedMacs).toEqual(['mac:02:11:22:33:44:55']);

  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [
        macHost('192.168.1.31', shared, 'printer'),
        macHost('192.168.1.32', shared, 'tv'),
        macHost('192.168.1.33', shared, 'plug')
      ]
    })
  );
  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.31'],
    hiddenIps: ['192.168.1.33'],
    customNames: { '192.168.1.31': 'Printer', '192.168.1.32': 'Living Room TV' }
  });

  // Starring, hiding and naming one of them changes only that host.
  scanStore.toggleFavorite('192.168.1.32');
  expect(get(scanStore).favoriteIps).toEqual(['192.168.1.31', '192.168.1.32']);
  scanStore.toggleHidden('192.168.1.32');
  expect(get(scanStore).hiddenIps).toEqual(['192.168.1.32', '192.168.1.33']);
  scanStore.setCustomName('192.168.1.31', 'New Printer');
  expect(get(scanStore).customNames).toEqual({
    '192.168.1.31': 'New Printer',
    '192.168.1.32': 'Living Room TV'
  });
  scanStore.setCustomName('192.168.1.32', 'TV 2');
  expect(get(scanStore).customNames).toEqual({
    '192.168.1.31': 'New Printer',
    '192.168.1.32': 'TV 2'
  });
  scanStore.toggleHidden('192.168.1.33');
  expect(get(scanStore).hiddenIps).toEqual(['192.168.1.32']);

  const after = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(after.favoriteIds).toEqual(['ip:192.168.1.31', 'ip:192.168.1.32']);
  expect(after.hiddenIds).toEqual(['ip:192.168.1.32']);
  expect(after.customNames['ip:192.168.1.32']).toBe('TV 2');
  expect(after.customNames['ip:192.168.1.31']).toBe('New Printer');
  scanStore.destroy();
});

it('keeps a later repeater and the devices behind it separate', async () => {
  const shared = '02:11:22:33:44:55';
  const repeater = macHost('192.168.1.2', shared, 'ap');
  const h31 = macHost('192.168.1.31', shared, 'plug');
  const h32 = macHost('192.168.1.32', shared, 'tv');
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [repeater] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();

  scanStore.toggleFavorite('192.168.1.2');
  scanStore.setCustomName('192.168.1.2', 'Repeater');

  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [repeater, { ...h31, ip: '192.168.1.31' }, { ...h32, ip: '192.168.1.32' }]
    })
  );
  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.2'],
    customNames: { '192.168.1.2': 'Repeater' }
  });

  scanStore.toggleFavorite('192.168.1.31');
  scanStore.setCustomName('192.168.1.31', 'Plug');
  scanStore.toggleHidden('192.168.1.32');
  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.2', '192.168.1.31'],
    hiddenIps: ['192.168.1.32'],
    customNames: { '192.168.1.2': 'Repeater', '192.168.1.31': 'Plug' }
  });

  // The plug stops sharing the repeater's MAC and shows its own.
  const own = macHost('192.168.1.31', 'AA:BB:CC:DD:EE:31', 'plug');
  await scanStore.startScan();
  emit('scan-complete', result({ hosts: [repeater, h32, own] }));
  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.2', '192.168.1.31'],
    hiddenIps: ['192.168.1.32'],
    customNames: { '192.168.1.2': 'Repeater', '192.168.1.31': 'Plug' }
  });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.favoriteIds).toEqual(['ip:192.168.1.2', 'mac:AA:BB:CC:DD:EE:31']);
  expect(devices.favoriteIds).toContain('mac:AA:BB:CC:DD:EE:31');
  expect(devices.favoriteIds).not.toContain('ip:192.168.1.31');
  scanStore.destroy();
});

it('keeps the printer, TV and plug labels through the four presence cases', async () => {
  const shared = '02:11:22:33:44:55';
  const makeHosts = () => [
    macHost('192.168.1.31', shared, 'printer'),
    macHost('192.168.1.32', shared, 'tv'),
    macHost('192.168.1.33', shared, 'plug')
  ];
  const [h31, h32, h33] = makeHosts();
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.31']));
  localStorage.setItem('lantenna.favoriteHosts', JSON.stringify({ '192.168.1.31': h31 }));
  localStorage.setItem('lantenna.hiddenIps', JSON.stringify(['192.168.1.33']));
  localStorage.setItem(
    'lantenna.customNames',
    JSON.stringify({ '192.168.1.31': 'Printer', '192.168.1.32': 'Living Room TV' })
  );
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: makeHosts() }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();

  const correct = () =>
    expect(get(scanStore)).toMatchObject({
      favoriteIps: ['192.168.1.31'],
      hiddenIps: ['192.168.1.33'],
      customNames: { '192.168.1.31': 'Printer', '192.168.1.32': 'Living Room TV' }
    });
  correct();

  // Only .33 answers during a scan.
  await scanStore.startScan();
  emit('host-found', h33);
  correct();
  emit('scan-complete', result({ completed_at: '2026-09-27T14:00:00Z', hosts: [h33] }));
  correct();

  // All three again.
  await scanStore.startScan();
  emit('host-found', h31);
  emit('host-found', h32);
  emit('host-found', h33);
  emit('scan-complete', result({ completed_at: '2026-09-27T14:10:00Z', hosts: makeHosts() }));
  correct();

  // Only .32 answers.
  await scanStore.startScan();
  emit('host-found', h32);
  emit('scan-complete', result({ completed_at: '2026-09-27T14:20:00Z', hosts: [h32] }));
  correct();

  // Arriving .33, .32, .31 during one scan.
  await scanStore.startScan();
  emit('host-found', h33);
  emit('host-found', h32);
  emit('host-found', h31);
  emit('scan-complete', result({ completed_at: '2026-09-27T14:30:00Z', hosts: makeHosts() }));
  correct();
  scanStore.destroy();
});

it('gives the same result for every order of host-found events', async () => {
  const shared = '02:11:22:33:44:55';
  const h31 = macHost('192.168.1.31', shared, 'printer');
  const h32 = macHost('192.168.1.32', shared, 'tv');
  const h33 = macHost('192.168.1.33', shared, 'plug');
  const orders = [
    [h31, h32, h33],
    [h31, h33, h32],
    [h32, h31, h33],
    [h32, h33, h31],
    [h33, h31, h32],
    [h33, h32, h31]
  ];

  for (const order of orders) {
    localStorage.clear();
    localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.31']));
    localStorage.setItem('lantenna.favoriteHosts', JSON.stringify({ '192.168.1.31': h31 }));
    localStorage.setItem('lantenna.hiddenIps', JSON.stringify(['192.168.1.33']));
    localStorage.setItem(
      'lantenna.customNames',
      JSON.stringify({ '192.168.1.31': 'Printer', '192.168.1.32': 'Living Room TV' })
    );
    answers = { get_network_interfaces: [EN0], get_scan_results: null, start_scan: null };
    const { scanStore } = await freshStore();
    await scanStore.init();
    await scanStore.startScan();
    for (const found of order) emit('host-found', found);
    emit('scan-complete', result({ completed_at: '2026-09-27T15:00:00Z', hosts: [h31, h32, h33] }));

    expect(get(scanStore)).toMatchObject({
      favoriteIps: ['192.168.1.31'],
      hiddenIps: ['192.168.1.33'],
      customNames: { '192.168.1.31': 'Printer', '192.168.1.32': 'Living Room TV' }
    });
    const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
    expect(devices.sharedMacs).toEqual(['mac:02:11:22:33:44:55']);
    expect(devices.favoriteIds).toEqual(['ip:192.168.1.31']);
    scanStore.destroy();
  }
});

it('moves a single device to a new address when somebody else takes the old one', async () => {
  const nas = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [nas] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.toggleFavorite('192.168.1.10');
  scanStore.setCustomName('192.168.1.10', 'NAS');

  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [
        macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas'),
        macHost('192.168.1.10', 'AA:BB:CC:DD:EE:99', 'phone')
      ]
    })
  );

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.20'],
    customNames: { '192.168.1.20': 'NAS' }
  });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.favoriteIds).toEqual(['mac:AA:BB:CC:DD:EE:10']);
  expect(devices.customNames).toEqual({ 'mac:AA:BB:CC:DD:EE:10': 'NAS' });
  scanStore.destroy();
});

it('changes no stored record when a scan is stopped', async () => {
  const nas = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [nas] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.toggleFavorite('192.168.1.10');
  scanStore.setCustomName('192.168.1.10', 'NAS');
  const before = localStorage.getItem('lantenna.devices');

  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      cancelled: true,
      hosts: [macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas')]
    })
  );

  expect(localStorage.getItem('lantenna.devices')).toBe(before);
  scanStore.destroy();
});

it('loads a device document written before sharedMacs existed', async () => {
  localStorage.setItem(
    'lantenna.devices',
    JSON.stringify({
      favoriteIds: ['ip:192.168.1.5'],
      hiddenIds: [],
      customNames: {},
      favoriteSnapshots: {},
      lastKnownIps: { 'ip:192.168.1.5': '192.168.1.5' }
    })
  );
  const { scanStore } = await freshStore();
  expect(get(scanStore)).toMatchObject({ favoriteIps: ['192.168.1.5'], staleFavoriteIps: ['192.168.1.5'] });
  scanStore.toggleFavorite('192.168.1.5');
  scanStore.toggleFavorite('192.168.1.5');
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.sharedMacs).toEqual([]);
  scanStore.destroy();
});

async function freshStoreWithHistory() {
  const base = await freshStore();
  const history = await import('./hostHistory');
  const dispose = history.installHostHistory();
  return { ...base, history, dispose };
}

it('records a completed scan once and ignores a stopped one', async () => {
  answers = { get_network_interfaces: [EN0], get_scan_results: null, start_scan: null };
  const { scanStore, history, dispose } = await freshStoreWithHistory();
  await scanStore.init();
  await scanStore.startScan();

  emit(
    'scan-complete',
    result({
      completed_at: '2026-09-27T13:00:00Z',
      hosts: [host('192.168.1.31')],
      options: { ...result().options, port_profile: 'standard' }
    })
  );
  expect(get(history.hostHistory).hosts['ip:192.168.1.31']).toMatchObject({ seenCount: 1 });

  // Same timestamp again does not count twice.
  emit(
    'scan-complete',
    result({
      completed_at: '2026-09-27T13:00:00Z',
      hosts: [host('192.168.1.31')]
    })
  );
  expect(get(history.hostHistory).hosts['ip:192.168.1.31']).toMatchObject({ seenCount: 1 });

  // A stopped scan changes nothing.
  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      cancelled: true,
      completed_at: '2026-09-27T14:00:00Z',
      hosts: [host('192.168.1.31'), host('192.168.1.32')]
    })
  );
  expect(get(history.hostHistory).hosts['ip:192.168.1.31']).toMatchObject({ seenCount: 1 });
  expect(get(history.hostHistory).hosts['ip:192.168.1.32']).toBeUndefined();
  dispose();
  scanStore.destroy();
});

it('does not count the same stored scan again at the next start', async () => {
  const stored = result({
    completed_at: '2026-09-27T13:00:00Z',
    hosts: [host('192.168.1.31')]
  });
  answers = { get_network_interfaces: [EN0], get_scan_results: stored, start_scan: null };
  const first = await freshStoreWithHistory();
  await first.scanStore.init();
  expect(get(first.history.hostHistory).hosts['ip:192.168.1.31']).toMatchObject({ seenCount: 1 });
  first.dispose();
  first.scanStore.destroy();

  const second = await freshStoreWithHistory();
  await second.scanStore.init();
  expect(get(second.history.hostHistory).hosts['ip:192.168.1.31']).toMatchObject({ seenCount: 1 });
  second.dispose();
  second.scanStore.destroy();
});

it('does not count a remembered favorite that did not answer', async () => {
  const printer = host('192.168.1.31');
  const tv = host('192.168.1.61');
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ completed_at: '2026-09-27T13:00:00Z', hosts: [printer, tv] }),
    start_scan: null
  };
  const { scanStore, history, dispose } = await freshStoreWithHistory();
  await scanStore.init();
  scanStore.toggleFavorite('192.168.1.61');

  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      completed_at: '2026-09-27T14:00:00Z',
      hosts: [printer]
    })
  );
  expect(get(scanStore).staleFavoriteIps).toEqual(['192.168.1.61']);
  expect(get(history.hostHistory).hosts['ip:192.168.1.61']).toMatchObject({ seenCount: 1 });
  expect(get(history.hostHistory).hosts['ip:192.168.1.31']).toMatchObject({ seenCount: 2 });
  dispose();
  scanStore.destroy();
});

it('takes the port profile from scan-complete, not the window setting', async () => {
  const printer = {
    ...host('192.168.1.31'),
    open_ports: [8081, 9090].map((port) => ({ port, state: 'open' as const, service: null, banner: null }))
  };
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [printer], options: { ...result().options, port_profile: 'standard' } }),
    start_scan: null
  };
  const { scanStore, history, dispose } = await freshStoreWithHistory();
  await scanStore.init();
  scanStore.setScanApproach('thorough');

  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      completed_at: '2026-09-27T14:00:00Z',
      hosts: [{ ...printer, open_ports: [{ port: 80, state: 'open', service: 'http', banner: null }] }],
      options: { ...result().options, port_profile: 'quick' }
    })
  );
  expect(get(history.hostHistory).hosts['ip:192.168.1.31']).toMatchObject({
    seenCount: 2,
    lastPortsByProfile: { standard: [8081, 9090], quick: [80] },
    openedPorts: [],
    noLongerFoundPorts: []
  });
  dispose();
  scanStore.destroy();
});

it('passes the online maker lookup choice to scans and deep scans', async () => {
  const scanned: Host = { ...host('192.168.1.31'), open_ports: [] };
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: null,
    start_scan: null,
    scan_host_ports: scanned
  };
  const { scanStore } = await freshStore();
  const privacy = await import('./privacySettings');
  await scanStore.init();

  await scanStore.startScan();
  expect(native.invoke).toHaveBeenCalledWith('start_scan', {
    options: expect.objectContaining({ online_lookups: false })
  });
  emit('scan-complete', result());

  privacy.setLookUpMakersOnline(false);
  await scanStore.startScan();
  const startCalls = native.invoke.mock.calls.filter(([command]) => command === 'start_scan');
  expect(startCalls.at(-1)?.[1]).toEqual({
    options: expect.objectContaining({ online_lookups: false })
  });
  emit('scan-complete', result());

  await scanStore.refreshHostPorts('192.168.1.31');
  const deepCalls = native.invoke.mock.calls.filter(([command]) => command === 'scan_host_ports');
  expect(deepCalls.at(-1)?.[1]).toEqual({
    ip: '192.168.1.31',
    profile: 'deep',
    onlineLookups: false
  });

  privacy.setLookUpMakersOnline(true);
  await scanStore.refreshHostPorts('192.168.1.31');
  const nextDeep = native.invoke.mock.calls.filter(([command]) => command === 'scan_host_ports');
  expect(nextDeep.at(-1)?.[1]).toEqual({
    ip: '192.168.1.31',
    profile: 'deep',
    onlineLookups: true
  });
  scanStore.destroy();
});

it('does not replace deep progress or launch a second scan in either direction', async () => {
  answers = { get_network_interfaces: [EN0], get_scan_results: result() };
  const { scanStore, scanProgress } = await freshStore();
  await scanStore.init();
  const deep = { phase: 'ports', scanned: 2, total: 8, found: 0, running: true, current_ip: '192.168.1.1' };
  emit('host-scan-progress', deep);
  await scanStore.startScan();
  expect(get(scanProgress).hostScanProgress).toEqual(deep);
  expect(get(scanStore).scanning).toBe(false);
  emit('host-scan-progress', { ...deep, running: false });
  await scanStore.startScan();
  await scanStore.refreshHostPorts('192.168.1.1');
  expect(native.invoke.mock.calls.filter(([cmd]) => cmd === 'start_scan')).toHaveLength(1);
  expect(native.invoke.mock.calls.some(([cmd]) => cmd === 'scan_host_ports')).toBe(false);
  scanStore.destroy();
});

it.each([{ interface_name: 'en7' }, { subnet: '10.0.0.0/24' }])(
  'keeps no rows from a different network during a custom scan of %o', async (change) => {
    answers = { get_network_interfaces: [EN0], get_scan_results: result() };
    const { scanStore } = await freshStore();
    await scanStore.init();
    emit('scan-complete', result({
      options: { ...result().options, ...change, custom_addresses: '10.0.0.2' },
      hosts: [host('10.0.0.2')],
      target_ips: ['10.0.0.2']
    }));
    expect(get(scanStore).hosts.map(h => h.ip)).toEqual(['10.0.0.2']);
    scanStore.destroy();
  }
);

it('sends custom scan text, remembers it, and restores it at launch', async () => {
  answers = { get_network_interfaces: [EN0], get_scan_results: null, start_scan: null };
  const { scanStore } = await freshStore();
  await scanStore.init();

  scanStore.setCustomScan({
    addresses: ' 192.168.1.10-50 ',
    ports: ' 22, 80, 443 ',
    summary: { addresses: 41, ports: 3, ranges: null }
  });
  expect(get(scanStore).customScan).toEqual({
    addresses: '192.168.1.10-50',
    ports: '22, 80, 443',
    summary: { addresses: 41, ports: 3, ranges: null }
  });
  await scanStore.startScan();
  expect(native.invoke).toHaveBeenCalledWith('start_scan', {
    options: expect.objectContaining({
      custom_addresses: '192.168.1.10-50',
      custom_ports: '22, 80, 443'
    })
  });

  const stored = localStorage.getItem('lantenna.customScan');
  expect(stored).not.toBeNull();
  expect(JSON.parse(stored!)).toMatchObject({
    addresses: '192.168.1.10-50',
    ports: '22, 80, 443'
  });

  scanStore.destroy();
  answers = { get_network_interfaces: [EN0], get_scan_results: null };
  const second = await freshStore();
  await second.scanStore.init();
  expect(get(second.scanStore).customScan).toEqual({
    addresses: '192.168.1.10-50',
    ports: '22, 80, 443',
    summary: { addresses: 41, ports: 3, ranges: null }
  });
  second.scanStore.destroy();
});

it('keeps hosts and favorites outside a custom range and marks only unvisited favorites stale', async () => {
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.11', '192.168.1.57']));
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({
      hosts: [host('192.168.1.10'), host('192.168.1.11'), host('192.168.1.57')],
      options: {
        ...result().options,
        subnet: '192.168.1.0/24'
      }
    }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  expect(get(scanStore).staleFavoriteIps).toEqual([]);

  scanStore.setCustomScan({
    addresses: '192.168.1.10-11',
    ports: '',
    summary: { addresses: 2, ports: null, ranges: null }
  });
  await scanStore.startScan();

  emit(
    'scan-complete',
    result({
      hosts: [host('192.168.1.10')],
      options: {
        ...result().options,
        custom_addresses: '192.168.1.10-11',
        custom_ports: null
      },
      target_ips: ['192.168.1.10', '192.168.1.11']
    })
  );

  const state = get(scanStore);
  expect(state.hosts.map((h) => h.ip)).toEqual(['192.168.1.10', '192.168.1.11', '192.168.1.57']);
  expect(state.staleFavoriteIps).toEqual(['192.168.1.11']);
  expect(state.lastScanHostIps).toEqual(['192.168.1.10']);
  expect(state.lastScanTarget).toContain('192.168.1.10-11');
  scanStore.destroy();
});

it('does not compare a custom scan with a different target', async () => {
  answers = { get_network_interfaces: [EN0], get_scan_results: null, start_scan: null };
  const { scanStore } = await freshStore();
  await scanStore.init();

  // First custom range: two scans over it compare with each other.
  scanStore.setCustomScan({
    addresses: '192.168.1.10-12',
    ports: '',
    summary: { addresses: 3, ports: null, ranges: null }
  });
  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [host('192.168.1.10')],
      options: { ...result().options, custom_addresses: '192.168.1.10-12', custom_ports: null },
      target_ips: ['192.168.1.10', '192.168.1.11', '192.168.1.12']
    })
  );
  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [host('192.168.1.10'), host('192.168.1.11')],
      options: { ...result().options, custom_addresses: '192.168.1.10-12', custom_ports: null },
      target_ips: ['192.168.1.10', '192.168.1.11', '192.168.1.12']
    })
  );
  expect(get(scanStore).newHostIps).toEqual(['192.168.1.11']);

  // Switching back to the whole network must not call hosts outside the
  // custom range new.
  scanStore.setCustomScan(null);
  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [host('192.168.1.1'), host('192.168.1.10'), host('192.168.1.11'), host('192.168.1.31')],
      target_ips: ['192.168.1.1', '192.168.1.10', '192.168.1.11', '192.168.1.31']
    })
  );
  expect(get(scanStore).newHostIps).toEqual([]);
  scanStore.destroy();
});

it('does not restore custom dialog text from stored scan options', async () => {
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({
      hosts: [host('192.168.1.10'), host('192.168.1.57')],
      options: {
        ...result().options,
        custom_addresses: '192.168.1.10-11',
        custom_ports: null
      },
      target_ips: ['192.168.1.10', '192.168.1.11']
    }),
    describe_custom_scan: { addresses: 2, ports: null }
  };
  const store = await freshStore();
  await store.scanStore.init();

  expect(get(store.scanStore).customScan).toBeNull();
  expect(get(store.scanStore).lastScanHostIps).toEqual(['192.168.1.10']);
  expect(get(store.scanStore).lastScanTarget).toContain('192.168.1.10-11');
  expect(native.invoke).not.toHaveBeenCalledWith('describe_custom_scan', expect.anything());
  store.scanStore.destroy();
});

it('keeps Use Defaults after a restart with the same stored scan', async () => {
  localStorage.setItem(
    'lantenna.customScan',
    JSON.stringify({
      addresses: '192.168.1.10-50',
      ports: '22, 80, 443',
      summary: { addresses: 41, ports: 3, ranges: null }
    })
  );
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({
      options: {
        ...result().options,
        custom_addresses: '192.168.1.10-50',
        custom_ports: '22, 80, 443'
      },
      target_ips: ['192.168.1.10', '192.168.1.11']
    })
  };
  let store = await freshStore();
  await store.scanStore.init();
  expect(get(store.scanStore).customScan?.addresses).toBe('192.168.1.10-50');
  store.scanStore.setCustomScan(null);
  store.scanStore.destroy();

  store = await freshStore();
  await store.scanStore.init();
  expect(get(store.scanStore).customScan).toBeNull();
  store.scanStore.destroy();
});

it('keeps a new range chosen before quitting during a scan, with the old scan as last target', async () => {
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({
      options: {
        ...result().options,
        custom_addresses: '192.168.1.10-50',
        custom_ports: null
      },
      target_ips: ['192.168.1.10']
    }),
    start_scan: null
  };
  let store = await freshStore();
  await store.scanStore.init();
  store.scanStore.setCustomScan({
    addresses: '192.168.1.20-25',
    ports: '',
    summary: { addresses: 6, ports: null, ranges: null }
  });
  await store.scanStore.startScan();
  expect(get(store.scanStore).scanning).toBe(true);
  store.scanStore.destroy();

  store = await freshStore();
  await store.scanStore.init();
  expect(get(store.scanStore).customScan?.addresses).toBe('192.168.1.20-25');
  expect(get(store.scanStore).lastScanTarget).toContain('192.168.1.10-50');
  store.scanStore.destroy();
});

it('keeps a stale favorite outside a custom range stale', async () => {
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.57']));
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [host('192.168.1.10')] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  expect(get(scanStore).staleFavoriteIps).toEqual(['192.168.1.57']);

  scanStore.setCustomScan({
    addresses: '192.168.1.10-11',
    ports: '',
    summary: { addresses: 2, ports: null, ranges: null }
  });
  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [host('192.168.1.10')],
      options: { ...result().options, custom_addresses: '192.168.1.10-11', custom_ports: null },
      target_ips: ['192.168.1.10', '192.168.1.11']
    })
  );

  const state = get(scanStore);
  expect(state.staleFavoriteIps).toEqual(['192.168.1.57']);
  expect(state.hosts.filter((host) => host.ip === '192.168.1.57')).toHaveLength(1);
  scanStore.destroy();
});

it('drops a moved device from the kept hosts but keeps a multi-address MAC', async () => {
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({
      hosts: [host('192.168.1.57', 'aa-bb-cc-dd-ee-ff')],
      options: { ...result().options, custom_addresses: '192.168.1.10-20', custom_ports: null },
      target_ips: ['192.168.1.10', '192.168.1.11', '192.168.1.12']
    }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomScan({
    addresses: '192.168.1.10-20',
    ports: '',
    summary: { addresses: 11, ports: null, ranges: null }
  });
  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [host('192.168.1.12', 'AA:BB:CC:DD:EE:FF')],
      options: { ...result().options, custom_addresses: '192.168.1.10-20', custom_ports: null },
      target_ips: ['192.168.1.10', '192.168.1.12']
    })
  );
  expect(get(scanStore).hosts.map((h) => h.ip)).toEqual(['192.168.1.12']);
  scanStore.destroy();
});

it('keeps a favorite outside the range stale after restarting from a custom scan', async () => {
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.57']));
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({
      hosts: [host('192.168.1.10')],
      options: {
        ...result().options,
        custom_addresses: '192.168.1.10-11',
        custom_ports: null
      },
      target_ips: ['192.168.1.10', '192.168.1.11']
    })
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  expect(get(scanStore).staleFavoriteIps).toEqual(['192.168.1.57']);
  expect(get(scanStore).lastScanHostIps).toEqual(['192.168.1.10']);
  scanStore.destroy();
});

it('moves a favorite with its device into a scanned range', async () => {
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.57']));
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [host('192.168.1.57', 'aa-bb-cc-dd-ee-ff')] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  expect(get(scanStore).staleFavoriteIps).toEqual([]);

  scanStore.setCustomScan({
    addresses: '192.168.1.10-12',
    ports: '',
    summary: { addresses: 3, ports: null, ranges: null }
  });
  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [host('192.168.1.12', 'AA:BB:CC:DD:EE:FF')],
      options: { ...result().options, custom_addresses: '192.168.1.10-12', custom_ports: null },
      target_ips: ['192.168.1.10', '192.168.1.11', '192.168.1.12']
    })
  );

  const state = get(scanStore);
  expect(state.favoriteIps).toEqual(['192.168.1.12']);
  expect(state.staleFavoriteIps).toEqual([]);
  expect(state.hosts.map((host) => host.ip)).toEqual(['192.168.1.12']);
  scanStore.destroy();
});

it('marks only known rows inside custom ranges as pending', async () => {
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({
      hosts: [
        host('192.168.1.1'),
        host('192.168.1.10'),
        host('192.168.1.12'),
        host('192.168.1.57')
      ]
    }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomScan({
    addresses: '192.168.1.10-12',
    ports: '',
    summary: { addresses: 3, ports: null, ranges: [['192.168.1.10', '192.168.1.12']] }
  });
  await scanStore.startScan();
  expect(get(scanStore).pendingIps).toEqual(['192.168.1.10', '192.168.1.12']);
  scanStore.destroy();
});

it('marks all known rows pending when a stored custom summary has no ranges', async () => {
  localStorage.setItem(
    'lantenna.customScan',
    JSON.stringify({
      addresses: '192.168.1.10-12',
      ports: '',
      summary: { addresses: 3, ports: null }
    })
  );
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({
      hosts: [host('192.168.1.1'), host('192.168.1.10'), host('192.168.1.57')]
    }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  await scanStore.startScan();
  expect(get(scanStore).pendingIps).toEqual([
    '192.168.1.1',
    '192.168.1.10',
    '192.168.1.57'
  ]);
  scanStore.destroy();
});

it('drops the old row of a device that moved into a custom range, with its name', async () => {
  const phone = (ip: string): Host => ({
    ...host(ip),
    fingerprint: { mac_address: 'AA:BB:CC:DD:EE:57' } as Host['fingerprint']
  });
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [host('192.168.1.1'), phone('192.168.1.57')] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomName('192.168.1.57', 'Hall phone');
  scanStore.setCustomScan({ addresses: '192.168.1.10-12', ports: '', summary: { addresses: 3, ports: null, ranges: null } });
  await scanStore.startScan();
  emit(
    'scan-complete',
    result({
      hosts: [phone('192.168.1.12')],
      options: { ...result().options, custom_addresses: '192.168.1.10-12', custom_ports: null },
      target_ips: ['192.168.1.10', '192.168.1.11', '192.168.1.12']
    })
  );
  const state = get(scanStore);
  expect(state.hosts.map((h) => h.ip)).toEqual(['192.168.1.1', '192.168.1.12']);
  expect(state.customNames).toEqual({ '192.168.1.12': 'Hall phone' });
  expect(state.lastScanHostIps).toEqual(['192.168.1.12']);
  scanStore.destroy();
});

it('keeps a star added during a scan when the device already has a MAC record', async () => {
  const old = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const moved = macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas');
  answers = { get_network_interfaces: [EN0], get_scan_results: result({ hosts: [old] }), start_scan: null };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomName('192.168.1.10', 'NAS');

  await scanStore.startScan();
  emit('host-found', host('192.168.1.20'));
  scanStore.toggleFavorite('192.168.1.20');
  expect(get(scanStore).favoriteIps).toEqual(['192.168.1.20']);
  emit('scan-complete', result({ hosts: [moved] }));

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.20'],
    customNames: { '192.168.1.20': 'NAS' }
  });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.favoriteIds).toEqual(['mac:AA:BB:CC:DD:EE:10']);
  expect(devices.customNames).toEqual({ 'mac:AA:BB:CC:DD:EE:10': 'NAS' });
  expect(devices.favoriteSnapshots['mac:AA:BB:CC:DD:EE:10'].ip).toBe('192.168.1.20');
  expect(devices.lastKnownIps['mac:AA:BB:CC:DD:EE:10']).toBe('192.168.1.20');
  expect(devices.favoriteIds).not.toContain('ip:192.168.1.20');
  expect(devices.customNames).not.toHaveProperty('ip:192.168.1.20');
  scanStore.destroy();
});

it('leaves nothing behind when a host is starred and unstarred during a scan', async () => {
  const old = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const moved = macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas');
  answers = { get_network_interfaces: [EN0], get_scan_results: result({ hosts: [old] }), start_scan: null };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomName('192.168.1.10', 'NAS');

  await scanStore.startScan();
  emit('host-found', host('192.168.1.20'));
  scanStore.toggleFavorite('192.168.1.20');
  scanStore.toggleFavorite('192.168.1.20');
  emit('scan-complete', result({ hosts: [moved] }));

  expect(get(scanStore)).toMatchObject({ favoriteIps: [], hiddenIps: [], customNames: { '192.168.1.20': 'NAS' } });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.favoriteIds).toEqual([]);
  expect(devices.favoriteSnapshots).toEqual({});
  expect(devices.customNames).toEqual({ 'mac:AA:BB:CC:DD:EE:10': 'NAS' });
  expect(devices.lastKnownIps).toEqual({ 'mac:AA:BB:CC:DD:EE:10': '192.168.1.20' });
  expect(devices.lastKnownIps).not.toHaveProperty('ip:192.168.1.20');
  scanStore.destroy();
});

it('keeps a hidden flag added during a scan when the device already has a MAC record', async () => {
  const old = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const moved = macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas');
  answers = { get_network_interfaces: [EN0], get_scan_results: result({ hosts: [old] }), start_scan: null };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomName('192.168.1.10', 'NAS');

  await scanStore.startScan();
  emit('host-found', host('192.168.1.20'));
  scanStore.toggleHidden('192.168.1.20');
  emit('scan-complete', result({ hosts: [moved] }));

  expect(get(scanStore)).toMatchObject({
    hiddenIps: ['192.168.1.20'],
    customNames: { '192.168.1.20': 'NAS' }
  });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.hiddenIds).toEqual(['mac:AA:BB:CC:DD:EE:10']);
  expect(devices.customNames).toEqual({ 'mac:AA:BB:CC:DD:EE:10': 'NAS' });
  expect(devices.lastKnownIps['mac:AA:BB:CC:DD:EE:10']).toBe('192.168.1.20');
  expect(devices.lastKnownIps).not.toHaveProperty('ip:192.168.1.20');
  scanStore.destroy();
});

it('lets a name given during a scan replace the older name on the MAC record', async () => {
  const old = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const moved = macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas');
  answers = { get_network_interfaces: [EN0], get_scan_results: result({ hosts: [old] }), start_scan: null };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomName('192.168.1.10', 'Old name');

  await scanStore.startScan();
  emit('host-found', host('192.168.1.20'));
  scanStore.setCustomName('192.168.1.20', 'New name');
  emit('scan-complete', result({ hosts: [moved] }));

  expect(get(scanStore).customNames).toEqual({ '192.168.1.20': 'New name' });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.customNames).toEqual({ 'mac:AA:BB:CC:DD:EE:10': 'New name' });
  expect(devices.lastKnownIps).toEqual({ 'mac:AA:BB:CC:DD:EE:10': '192.168.1.20' });
  scanStore.destroy();
});

it('keeps scan-time marks through a stopped scan until the next complete one', async () => {
  const old = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const moved = macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas');
  answers = { get_network_interfaces: [EN0], get_scan_results: result({ hosts: [old] }), start_scan: null };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomName('192.168.1.10', 'Old name');

  await scanStore.startScan();
  emit('host-found', host('192.168.1.20'));
  scanStore.toggleFavorite('192.168.1.20');
  scanStore.toggleHidden('192.168.1.20');
  scanStore.setCustomName('192.168.1.20', 'New name');
  emit('scan-complete', result({ cancelled: true, hosts: [host('192.168.1.20')] }));

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.20'],
    hiddenIps: ['192.168.1.20'],
    customNames: { '192.168.1.20': 'New name' }
  });

  await scanStore.startScan();
  emit('scan-complete', result({ hosts: [moved] }));

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.20'],
    hiddenIps: ['192.168.1.20'],
    customNames: { '192.168.1.20': 'New name' }
  });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.favoriteIds).toEqual(['mac:AA:BB:CC:DD:EE:10']);
  expect(devices.hiddenIds).toEqual(['mac:AA:BB:CC:DD:EE:10']);
  expect(devices.customNames).toEqual({ 'mac:AA:BB:CC:DD:EE:10': 'New name' });
  expect(devices.lastKnownIps).toEqual({ 'mac:AA:BB:CC:DD:EE:10': '192.168.1.20' });
  scanStore.destroy();
});

it('leaves an untouched old ip record alone when a MAC device moves to its address', async () => {
  const nas = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const phone = host('192.168.1.20');
  localStorage.setItem('lantenna.favoriteIps', JSON.stringify(['192.168.1.20']));
  localStorage.setItem('lantenna.favoriteHosts', JSON.stringify({ '192.168.1.20': phone }));
  localStorage.setItem(
    'lantenna.customNames',
    JSON.stringify({ '192.168.1.10': 'NAS', '192.168.1.20': 'Phone' })
  );
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [nas, phone] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  const before = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(before.favoriteIds).toContain('ip:192.168.1.20');
  expect(before.customNames['ip:192.168.1.20']).toBe('Phone');

  await scanStore.startScan();
  emit('scan-complete', result({ hosts: [macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas')] }));

  expect(get(scanStore).customNames).toEqual({ '192.168.1.20': 'NAS' });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.favoriteIds).toContain('ip:192.168.1.20');
  expect(devices.customNames['ip:192.168.1.20']).toBe('Phone');
  expect(devices.customNames['mac:AA:BB:CC:DD:EE:10']).toBe('NAS');
  expect(devices.lastKnownIps['ip:192.168.1.20']).toBe('192.168.1.20');
  scanStore.destroy();
});

it.each(['start failure', 'scan error'])('ends provisional device edits after a %s', async (failure) => {
  const nas = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const printer = host('192.168.1.20');
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [nas, printer] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomName(nas.ip, 'NAS');
  if (failure === 'start failure') {
    answers.start_scan = () => { throw new Error('Unavailable'); };
  }
  await scanStore.startScan();
  if (failure === 'scan error') {
    scanStore.toggleFavorite(printer.ip);
    emit('scan-error', { message: 'Interrupted' });
  }

  scanStore.setCustomName(printer.ip, 'Printer');
  answers.start_scan = null;
  await scanStore.startScan();
  emit('scan-complete', result({ hosts: [macHost(printer.ip, 'AA:BB:CC:DD:EE:10', 'nas')] }));

  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.customNames).toEqual({
    'ip:192.168.1.20': 'Printer',
    'mac:AA:BB:CC:DD:EE:10': 'NAS'
  });
  expect(devices.favoriteIds).not.toContain('mac:AA:BB:CC:DD:EE:10');
  scanStore.destroy();
});

it('does not merge a name given while no scan runs into a MAC record found later', async () => {
  const nas = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const loose = host('192.168.1.20');
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [nas, loose] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  await scanStore.startScan();
  emit('scan-complete', result({ hosts: [nas, loose] }));
  scanStore.setCustomName('192.168.1.10', 'NAS');
  scanStore.setCustomName('192.168.1.20', 'Printer');

  await scanStore.startScan();
  emit(
    'scan-complete',
    result({ hosts: [macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas')] })
  );

  expect(get(scanStore).customNames).toEqual({ '192.168.1.20': 'NAS' });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.customNames).toEqual({
    'ip:192.168.1.20': 'Printer',
    'mac:AA:BB:CC:DD:EE:10': 'NAS'
  });
  scanStore.destroy();
});

it('merges only a star set during a scan and leaves the ip record name where it is', async () => {
  const nas = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const loose = host('192.168.1.20');
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [nas, loose] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomName('192.168.1.10', 'NAS');
  scanStore.setCustomName('192.168.1.20', 'Phone');

  await scanStore.startScan();
  emit('host-found', host('192.168.1.20'));
  scanStore.toggleFavorite('192.168.1.20');
  emit(
    'scan-complete',
    result({ hosts: [macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas')] })
  );

  expect(get(scanStore)).toMatchObject({
    favoriteIps: ['192.168.1.20'],
    customNames: { '192.168.1.20': 'NAS' }
  });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.favoriteIds).toEqual(['mac:AA:BB:CC:DD:EE:10']);
  expect(devices.customNames).toEqual({
    'ip:192.168.1.20': 'Phone',
    'mac:AA:BB:CC:DD:EE:10': 'NAS'
  });
  expect(devices.favoriteSnapshots['mac:AA:BB:CC:DD:EE:10'].ip).toBe('192.168.1.20');
  expect(devices.lastKnownIps).toEqual({
    'ip:192.168.1.20': '192.168.1.20',
    'mac:AA:BB:CC:DD:EE:10': '192.168.1.20'
  });
  scanStore.destroy();
});

it('keeps the MAC record name when a name is cleared during a scan', async () => {
  const nas = macHost('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
  const loose = host('192.168.1.20');
  answers = {
    get_network_interfaces: [EN0],
    get_scan_results: result({ hosts: [nas, loose] }),
    start_scan: null
  };
  const { scanStore } = await freshStore();
  await scanStore.init();
  scanStore.setCustomName('192.168.1.10', 'NAS');
  scanStore.setCustomName('192.168.1.20', 'Phone');
  scanStore.toggleHidden('192.168.1.20');

  await scanStore.startScan();
  emit('host-found', host('192.168.1.20'));
  scanStore.setCustomName('192.168.1.20', '');
  emit(
    'scan-complete',
    result({ hosts: [macHost('192.168.1.20', 'AA:BB:CC:DD:EE:10', 'nas')] })
  );

  expect(get(scanStore)).toMatchObject({
    hiddenIps: [],
    customNames: { '192.168.1.20': 'NAS' }
  });
  const devices = JSON.parse(localStorage.getItem('lantenna.devices')!);
  expect(devices.hiddenIds).toEqual(['ip:192.168.1.20']);
  expect(devices.customNames).toEqual({ 'mac:AA:BB:CC:DD:EE:10': 'NAS' });
  scanStore.destroy();
});
