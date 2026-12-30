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

function includesAny(haystack: string, needles: string[]): boolean {
  return needles.some((needle) => haystack.includes(needle));
}

/** Whole-word or whole-phrase match on text already normalized to lowercase
 * words separated by single spaces. */
function includesAnyPhrase(haystack: string, needles: string[]): boolean {
  const padded = ` ${haystack} `;
  return needles.some((needle) => padded.includes(` ${needle} `));
}

function normalizeHintText(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function isWindowsLike(os: string): boolean {
  return includesAny(os, ['windows', 'microsoft', 'win32', 'win64']);
}

function isMacLike(os: string): boolean {
  return includesAny(os, ['mac', 'darwin', 'os x', 'apple os']);
}

function isMobileOs(os: string): boolean {
  return includesAnyPhrase(os, ['ios', 'ipados', 'android']);
}

function isLinuxLike(os: string): boolean {
  return includesAny(os, ['linux', 'ubuntu', 'debian', 'fedora', 'centos', 'arch', 'red hat', 'unix', 'bsd']);
}

/** True when a host accepted nearly every port probe (the trap device), so
 * one open port says nothing about what the device is. Mirrors
 * `accepts_almost_every_port` in scanner.rs. */
function acceptsAlmostEveryPort(host: Host): boolean {
  const ports = new Set(host.open_ports.map((port) => port.port));
  const hasAny = (group: number[]) => group.some((port) => ports.has(port));
  const families = [
    hasAny([9100, 515, 631]),
    hasAny([37777, 37778]),
    hasAny([554, 8554]),
    hasAny([8291, 8728, 8729]),
    ports.has(32400),
    ports.has(62078),
    hasAny([5000, 5001]) && hasAny([139, 445]),
    hasAny([2375, 6443]),
    hasAny([3306, 5432, 27017, 6379, 9200]),
    ports.has(7000) || ports.has(8009),
    hasAny([1883, 8883]),
    hasAny([548, 3689]),
    hasAny([5900, 5901]),
    ports.has(3389) && ports.has(135)
  ].filter(Boolean).length;
  return families >= 5 || (host.open_ports.length >= 24 && families >= 3);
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
  const ignorePorts = acceptsAlmostEveryPort(host);

  const hasRtspLikePort =
    !ignorePorts &&
    host.open_ports.some(
      (port) =>
        port.port === 554 ||
        port.port === 8554 ||
        (port.service || '').toLowerCase().includes('rtsp') ||
        (port.service || '').toLowerCase().includes('onvif')
    );

  // VNC alone is remote screen sharing, not a KVM appliance. Only IPMI and
  // the device names below are evidence of a KVM.
  const hasKvmLikePort =
    !ignorePorts &&
    host.open_ports.some(
      (port) =>
        port.port === 623 ||
        (port.service || '').toLowerCase().includes('ipmi')
    );

  if (
    /\bcam\b/.test(nameHints) ||
    includesAnyPhrase(allHints, [
      'camera',
      'webcam',
      'ipcam',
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
    includesAnyPhrase(allHints, ['kvm', 'pikvm', 'ipkvm', 'ipmi', 'idrac', 'ilo', 'bmc']) ||
    hasKvmLikePort
  ) {
    return { src: kvmIcon, label: 'KVM device', kind: 'kvm' };
  }

  if (
    includesAnyPhrase(allHints, [
      'rt ax',
      'rt ac',
      'rt be',
      'router',
      'routeros',
      'gateway',
      'access point',
      'wifi',
      'wi fi',
      'wlan',
      'mesh',
      'fritzbox',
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

  if (
    includesAnyPhrase(allHints, [
      'phone',
      'mobile',
      'tablet',
      'iphone',
      'ipad',
      'pixel',
      'galaxy',
      'android'
    ]) ||
    isMobileOs(os)
  ) {
    return { src: mobileIcon, label: 'Mobile device', kind: 'mobile' };
  }

  if (
    includesAnyPhrase(allHints, [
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
    includesAnyPhrase(allHints, [
      'tv',
      'appletv',
      'apple tv',
      'chromecast',
      'roku',
      'fire tv',
      'media',
      'speaker',
      'airplay'
    ])
  ) {
    return { src: mediaIcon, label: 'TV / media device', kind: 'media' };
  }

  if (
    includesAnyPhrase(allHints, ['nas', 'synology', 'qnap', 'truenas', 'freenas', 'storage']) ||
    includesAny(allHints, ['diskstation'])
  ) {
    return { src: serverIcon, label: 'Server / storage', kind: 'server' };
  }

  if (
    includesAnyPhrase(allHints, [
      'iot',
      'smart',
      'esphome',
      'tasmota',
      'shelly',
      'zigbee',
      'zwave',
      'homekit'
    ])
  ) {
    return { src: iotIcon, label: 'IoT device', kind: 'iot' };
  }

  const appleHints = `${nameHints} ${modelHints}`;
  if (
    includesAny(appleHints, ['macbook', 'imac', 'mac mini', 'mac studio', 'mac pro']) ||
    includesAnyPhrase(appleHints, ['mac', 'macbookpro', 'macbookair', 'macmini', 'macstudio']) ||
    includesAnyPhrase(deviceType, ['apple']) ||
    includesAnyPhrase(modelHints, ['apple'])
  ) {
    return { src: pcMacIcon, label: 'Apple host', kind: 'pc-mac' };
  }

  if (
    (includesAny(deviceType, ['workstation', 'server']) || includesAny(allHints, ['workstation', 'server'])) &&
    isWindowsLike(os)
  ) {
    return { src: pcWindowsIcon, label: 'Windows workstation/server', kind: 'pc-windows' };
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
