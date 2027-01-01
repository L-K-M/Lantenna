import type { HostIconKind } from '#lib/osm/sprites.ts';
import type { Host } from '#lib/types.ts';
import cameraIcon from '#lib/assets/host-icons/camera.svg';
import iotIcon from '#lib/assets/host-icons/iot.svg';
import kvmIcon from '#lib/assets/host-icons/kvm.svg';
import mediaIcon from '#lib/assets/host-icons/media.svg';
import mobileIcon from '#lib/assets/host-icons/mobile.svg';
import pcGenericIcon from '#lib/assets/host-icons/pc-generic.svg';
import pcLinuxIcon from '#lib/assets/host-icons/pc-linux.svg';
import pcMacIcon from '#lib/assets/host-icons/pc-mac.svg';
import pcWindowsIcon from '#lib/assets/host-icons/pc-windows.svg';
import printerIcon from '#lib/assets/host-icons/printer.svg';
import routerIcon from '#lib/assets/host-icons/router.svg';
import serverIcon from '#lib/assets/host-icons/server-storage.svg';

export interface IconInfo {
  src: string;
  label: string;
  kind: HostIconKind;
}

function normalizeHintText(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

/** Whether normalized `hint` occurs in normalized `haystack` as a whole
 * word or phrase. A digit directly after the hint is a model suffix and
 * still matches ("rt ax" in "rt ax88u", "rtx" in "rtx1200"), but another
 * letter does not ("ilo" in "silo", "axis" in "praxis"). */
function matchesNormalizedHint(haystack: string, hint: string): boolean {
  const padded = ` ${haystack}`;
  let from = 0;
  for (;;) {
    const at = padded.indexOf(` ${hint}`, from);
    if (at < 0) return false;
    const next = padded[at + hint.length + 1];
    if (next === undefined || next === ' ' || (next >= '0' && next <= '9')) return true;
    from = at + 1;
  }
}

/** Whether `hint` occurs in `text` as a whole word or phrase; exported
 * for the hint-matching tests. */
export function matchesHint(text: string, hint: string): boolean {
  const haystack = normalizeHintText(text);
  const needle = normalizeHintText(hint);
  return needle.length > 0 && matchesNormalizedHint(haystack, needle);
}

function includesAnyHint(haystack: string, hints: readonly string[]): boolean {
  return hints.some((hint) => matchesNormalizedHint(haystack, hint));
}

/** The 29 ports the Fast profile probes (scanner.rs ports_for_profile). */
export const FAST_SCAN_PORTS: readonly number[] = [
  21, 22, 23, 53, 80, 110, 135, 139, 143, 443, 445, 515, 548, 554, 631, 1883, 3389, 5000, 5001, 5900,
  7000, 8000, 8009, 8080, 8123, 8443, 9100, 32400, 62078
];

/** A host answering this many of FAST_SCAN_PORTS accepts every port the
 * probe tries; its open ports say nothing about what it is. Mirrors the
 * scanner's rule. */
export const ACCEPT_EVERY_PORT_MIN = 26;

/** Whether `host` answered on at least ACCEPT_EVERY_PORT_MIN of the Fast
 * scan's ports. */
export function acceptsEveryPort(host: Host): boolean {
  const open = new Set(host.open_ports.map((port) => port.port));
  let answered = 0;
  for (const port of FAST_SCAN_PORTS) {
    if (open.has(port)) answered += 1;
  }
  return answered >= ACCEPT_EVERY_PORT_MIN;
}

function isWindowsLike(os: string): boolean {
  return includesAnyHint(os, ['windows', 'microsoft', 'win32', 'win64']);
}

function isMacLike(os: string): boolean {
  return includesAnyHint(os, ['mac', 'macos', 'darwin', 'os x', 'apple os']);
}

function isLinuxLike(os: string): boolean {
  return includesAnyHint(os, [
    'linux',
    'ubuntu',
    'debian',
    'fedora',
    'centos',
    'arch',
    'red hat',
    'unix',
    'bsd',
    'freebsd',
    'openbsd',
    'netbsd'
  ]);
}

/**
 * Picks the pixel-art icon for a host from its name, fingerprint and open
 * ports. Shared by the list and icon views so both show the same device kind.
 */
export function getHostIcon(host: Host, customName: string): IconInfo {
  const fp = host.fingerprint;
  const nameHints = normalizeHintText(`${customName} ${host.name || ''}`);
  const deviceType = normalizeHintText(fp?.device_type || '');
  const modelHints = normalizeHintText(`${fp?.model_guess || ''} ${fp?.vendor || ''} ${fp?.manufacturer || ''}`);
  const os = normalizeHintText(fp?.os_guess || '');
  const allHints = `${nameHints} ${deviceType} ${modelHints} ${os}`;
  const ignorePorts = acceptsEveryPort(host);

  const hasRtspLikePort =
    !ignorePorts &&
    host.open_ports.some(
      (port) =>
        port.port === 554 ||
        port.port === 8554 ||
        (port.service || '').toLowerCase().includes('rtsp') ||
        (port.service || '').toLowerCase().includes('onvif')
    );

  // VNC alone is screen sharing, not a KVM device: Macs and Linux
  // desktops serve it too. Keep IPMI (623) and the KVM name hints.
  const hasIpmiPort =
    !ignorePorts &&
    host.open_ports.some(
      (port) => port.port === 623 || (port.service || '').toLowerCase().includes('ipmi')
    );

  if (
    includesAnyHint(nameHints, ['cam']) ||
    includesAnyHint(allHints, [
      'camera',
      'webcam',
      'ipcam',
      'ipcamera',
      'cctv',
      'hikvision',
      'reolink',
      'dahua',
      'axis',
      'onvif'
    ]) ||
    hasRtspLikePort
  ) {
    return { src: cameraIcon, label: 'Camera', kind: 'camera' };
  }

  if (
    includesAnyHint(allHints, ['kvm', 'pikvm', 'ipkvm', 'ipmi', 'idrac', 'ilo', 'bmc']) ||
    hasIpmiPort
  ) {
    return { src: kvmIcon, label: 'KVM device', kind: 'kvm' };
  }

  if (
    includesAnyHint(allHints, [
      'rt ax',
      'rt ac',
      'rt be',
      'router',
      'routeros',
      'gateway',
      'network device',
      'network appliance',
      'access point',
      'wifi',
      'wi fi',
      'wlan',
      'mesh',
      'deco',
      'fritzbox',
      'fritz box',
      'unifi',
      'openwrt',
      'dd wrt',
      'modem',
      'firewall',
      'switch'
    ])
  ) {
    return { src: routerIcon, label: 'Network device', kind: 'router' };
  }

  // iOS/iPadOS and Android devices are mobile even when their name and
  // device type give no hint, unless the device is clearly a TV box.
  const mobileOs = includesAnyHint(os, ['ios', 'ipados', 'android']);
  const tvLike =
    includesAnyHint(nameHints, [
      'apple tv',
      'android tv',
      'google tv',
      'chromecast',
      'roku',
      'fire tv'
    ]) || includesAnyHint(deviceType, ['tv', 'media']);
  if (
    (mobileOs && !tvLike) ||
    includesAnyHint(allHints, [
      'phone',
      'mobile',
      'tablet',
      'iphone',
      'ipad',
      'ipadpro',
      'pixel',
      'galaxy',
      'android'
    ])
  ) {
    return { src: mobileIcon, label: 'Mobile device', kind: 'mobile' };
  }

  if (
    includesAnyHint(allHints, [
      'printer',
      'laserjet',
      'deskjet',
      'officejet',
      'epson',
      'brother'
    ])
  ) {
    return { src: printerIcon, label: 'Printer', kind: 'printer' };
  }

  if (
    includesAnyHint(allHints, [
      'tv',
      'smarttv',
      'appletv',
      'apple tv',
      'chromecast',
      'roku',
      'fire tv',
      'media'
    ])
  ) {
    return { src: mediaIcon, label: 'TV / media device', kind: 'media' };
  }

  const appleHints = `${nameHints} ${modelHints}`;
  if (
    includesAnyHint(appleHints, [
      'mac',
      'macbook',
      'macbookpro',
      'macbookair',
      'imac',
      'imacpro',
      'mac mini',
      'mac studio',
      'macpro'
    ]) ||
    includesAnyHint(allHints, ['apple device', 'apple os'])
  ) {
    return { src: pcMacIcon, label: 'Apple host', kind: 'pc-mac' };
  }

  if (
    (includesAnyHint(deviceType, ['workstation', 'server']) ||
      includesAnyHint(allHints, ['workstation', 'server'])) &&
    isWindowsLike(os)
  ) {
    return { src: pcWindowsIcon, label: 'Windows workstation/server', kind: 'pc-windows' };
  }

  if (
    includesAnyHint(allHints, [
      'nas',
      'synology',
      'diskstation',
      'qnap',
      'truenas',
      'freenas',
      'storage'
    ])
  ) {
    return { src: serverIcon, label: 'Server / storage', kind: 'server' };
  }

  if (
    includesAnyHint(allHints, [
      'iot',
      'smart',
      'esphome',
      'tasmota',
      'shelly',
      'shellyplus',
      'zigbee',
      'zwave',
      'z wave'
    ])
  ) {
    return { src: iotIcon, label: 'IoT device', kind: 'iot' };
  }

  if (isWindowsLike(os)) {
    return { src: pcWindowsIcon, label: 'Windows host', kind: 'pc-windows' };
  }

  if (isMacLike(os)) {
    return { src: pcMacIcon, label: 'Apple host', kind: 'pc-mac' };
  }

  if (isLinuxLike(os)) {
    return { src: pcLinuxIcon, label: 'Linux host', kind: 'pc-linux' };
  }

  return { src: pcGenericIcon, label: 'Unknown host', kind: 'pc-generic' };
}
