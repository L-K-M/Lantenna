import { invoke } from '@tauri-apps/api/core';
import type {
  CustomScanInput,
  CustomScanSummary,
  Host,
  NetworkInterface,
  PortProfile,
  ScanOptions,
  ScanResult,
  SystemColors
} from './types';

export class TauriService {
  static async getNetworkInterfaces(): Promise<NetworkInterface[]> {
    return await invoke('get_network_interfaces');
  }

  static async startScan(options: ScanOptions): Promise<void> {
    await invoke('start_scan', { options });
  }

  static async describeCustomScan(input: CustomScanInput): Promise<CustomScanSummary> {
    return await invoke('describe_custom_scan', { input });
  }

  static async cancelScan(): Promise<void> {
    await invoke('cancel_scan');
  }

  static async cancelHostScan(): Promise<void> {
    await invoke('cancel_host_scan');
  }

  static async getScanResults(): Promise<ScanResult | null> {
    return await invoke('get_scan_results');
  }

  static async scanHostPorts(
    ip: string,
    profile: PortProfile,
    onlineLookups: boolean
  ): Promise<Host> {
    return await invoke('scan_host_ports', { ip, profile, onlineLookups });
  }

  static async openExternalUrl(url: string): Promise<void> {
    await invoke('open_external_url', { url });
  }

  static async getSystemColors(): Promise<SystemColors> {
    return await invoke('get_system_colors');
  }

  static async wakeHost(mac: string, ip: string): Promise<void> {
    await invoke('wake_host', { mac, ip });
  }

  static async saveNetworkReport(html: string): Promise<string | null> {
    return await invoke('save_network_report', { html });
  }
}
