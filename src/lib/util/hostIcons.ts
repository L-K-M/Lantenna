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
  return includesAny(os, ['mac', 'darwin', 'os x']);
}

function isLinuxLike(os: string): boolean {
  return includesAny(os, ['linux', 'ubuntu', 'debian', 'fedora', 'centos', 'arch', 'red hat', 'unix', 'bsd']);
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

  const hasRtspLikePort = host.open_ports.some(
    (port) =>
      port.port === 554 ||
      port.port === 8554 ||
      (port.service || '').toLowerCase().includes('rtsp') ||
      (port.service || '').toLowerCase().includes('onvif')
  );

  // VNC alone is screen sharing, not a KVM device: Macs and Linux
  // desktops serve it too. Keep IPMI (623) and the KVM name hints.
  const hasIpmiPort = host.open_ports.some(
    (port) => port.port === 623 || (port.service || '').toLowerCase().includes('ipmi')
  );

  if (
    /\bcam\b/.test(nameHints) ||
    includesAny(allHints, ['camera', 'webcam', 'ipcam', 'cctv', 'hikvision', 'reolink', 'dahua', 'axis', 'onvif']) ||
    hasRtspLikePort
  ) {
    return { src: cameraIcon, label: 'Camera', kind: 'camera' };
  }

  if (includesAny(allHints, ['kvm', 'pikvm', 'ipkvm', 'ipmi', 'idrac', 'ilo', 'bmc']) || hasIpmiPort) {
    return { src: kvmIcon, label: 'KVM device', kind: 'kvm' };
  }

  if (
    includesAny(allHints, [
      'rt ax',
      'rt ac',
      'rt be',
      'router',
      'gateway',
      'network device',
      'network appliance',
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

  // iOS/iPadOS and Android devices are mobile even when their name and
  // device type give no hint, unless the device is clearly a TV box.
  const mobileOs = includesAny(os, ['ios', 'ipados', 'android']);
  const tvLike =
    includesAny(nameHints, ['apple tv', 'android tv', 'google tv', 'chromecast', 'roku', 'fire tv']) ||
    includesAny(deviceType, ['tv', 'media']);
  if (
    (mobileOs && !tvLike) ||
    includesAny(allHints, ['phone', 'mobile', 'tablet', 'iphone', 'ipad', 'pixel', 'galaxy'])
  ) {
    return { src: mobileIcon, label: 'Mobile device', kind: 'mobile' };
  }

  if (includesAny(allHints, ['printer', 'laserjet', 'deskjet', 'officejet', 'epson', 'brother'])) {
    return { src: printerIcon, label: 'Printer', kind: 'printer' };
  }

  if (includesAny(allHints, ['tv', 'appletv', 'apple tv', 'chromecast', 'roku', 'fire tv', 'media'])) {
    return { src: mediaIcon, label: 'TV / media device', kind: 'media' };
  }

  if (
    includesAny(nameHints, ['macbook', 'imac', 'mac mini', 'mac studio']) ||
    /\bmac\b/.test(nameHints) ||
    includesAny(allHints, ['apple device', 'apple os'])
  ) {
    return { src: pcMacIcon, label: 'Apple host', kind: 'pc-mac' };
  }

  if (
    (includesAny(deviceType, ['workstation', 'server']) || includesAny(allHints, ['workstation', 'server'])) &&
    isWindowsLike(os)
  ) {
    return { src: pcWindowsIcon, label: 'Windows workstation/server', kind: 'pc-windows' };
  }

  if (includesAny(allHints, ['nas', 'synology', 'qnap', 'truenas', 'freenas', 'storage'])) {
    return { src: serverIcon, label: 'Server / storage', kind: 'server' };
  }

  if (includesAny(allHints, ['iot', 'smart', 'esphome', 'tasmota', 'shelly', 'zigbee', 'zwave'])) {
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

  if (includesAny(os, ['android'])) {
    return { src: mobileIcon, label: 'Android host', kind: 'mobile' };
  }

  return { src: pcGenericIcon, label: 'Unknown host', kind: 'pc-generic' };
}
