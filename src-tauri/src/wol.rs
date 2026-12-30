use crate::models::NetworkInterface;
use crate::scanner::list_network_interfaces;
use anyhow::{bail, Context, Result};
use ipnet::Ipv4Net;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use tokio::net::UdpSocket;

const WOL_PORT: u16 = 9;

/// Sends a Wake-on-LAN magic packet for the given MAC address onto every
/// private network this computer is on: for a caller that does not know the
/// device's address, as the window of an older version of the app does.
pub async fn send_magic_packet(mac: &str) -> Result<()> {
    send_magic_packet_to(mac, None).await
}

/// Sends a Wake-on-LAN magic packet for the given MAC address onto the
/// network that holds `ip`, from this computer's address on that network.
/// A broadcast reaches only the devices on a directly connected network.
/// Sent to `255.255.255.255` from an unbound socket, it leaves by the default
/// route, which with a VPN or a second network is another network than the
/// device's. Without an address the packet goes onto every private network
/// that has a broadcast. The device must have WoL enabled in its firmware/OS
/// for this to have any effect.
pub async fn send_magic_packet_to(mac: &str, ip: Option<Ipv4Addr>) -> Result<()> {
    // The address is checked first, so a wrong one is reported whatever the
    // networks are.
    let octets = parse_mac_octets(mac).with_context(|| format!("Invalid MAC address '{}'", mac))?;
    let interfaces = list_network_interfaces().context("Failed to list network interfaces")?;
    let networks = wake_networks(&interfaces, ip)?;

    let packet = build_magic_packet(octets);
    for interface in networks {
        send_on(interface, &packet).await?;
    }

    Ok(())
}

/// The interfaces a wake-up packet for `ip` leaves by: those whose network
/// holds the address. Without an address, every private network. An error
/// names an address that is on none of them, so nobody is told a packet was
/// sent that cannot reach the device.
fn wake_networks(
    interfaces: &[NetworkInterface],
    ip: Option<Ipv4Addr>,
) -> Result<Vec<&NetworkInterface>> {
    let networks = interfaces
        .iter()
        .filter(|interface| {
            network_of(interface).is_some_and(|network| match ip {
                Some(ip) => network.contains(&ip),
                None => network.network().is_private(),
            })
        })
        .collect::<Vec<_>>();

    if networks.is_empty() {
        match ip {
            Some(ip) => bail!("{ip} is not on a network this computer is connected to"),
            None => bail!("This computer is on no network a wake-up packet can be sent on"),
        }
    }

    Ok(networks)
}

/// The interface's IPv4 network, when a broadcast can reach the other hosts
/// on it. A /31 or /32 has no broadcast address: a point-to-point link, or
/// the address of a VPN.
fn network_of(interface: &NetworkInterface) -> Option<Ipv4Net> {
    let network = Ipv4Net::from_str(&interface.subnet).ok()?;
    (network.prefix_len() < 31).then_some(network)
}

/// Sends the packet from this computer's address on `interface` to the
/// network's broadcast address, then to the limited broadcast address.
/// The socket is bound to that address, so both leave by `interface`. The
/// network's own address cannot leave the network; the limited one follows
/// for a device whose netmask is set wrong, which drops a packet to the
/// network's last address but takes the limited broadcast.
async fn send_on(interface: &NetworkInterface, packet: &[u8]) -> Result<()> {
    let address = Ipv4Addr::from_str(&interface.ip)
        .with_context(|| format!("Invalid IPv4 address '{}'", interface.ip))?;
    let network = network_of(interface)
        .with_context(|| format!("{} has no broadcast address", interface.name))?;

    let socket = UdpSocket::bind(SocketAddr::from((address, 0)))
        .await
        .with_context(|| {
            format!(
                "Failed to bind UDP socket for Wake-on-LAN on {}",
                interface.name
            )
        })?;
    socket
        .set_broadcast(true)
        .context("Failed to enable UDP broadcast")?;

    for destination in [network.broadcast(), Ipv4Addr::BROADCAST] {
        socket
            .send_to(packet, SocketAddr::from((destination, WOL_PORT)))
            .await
            .context("Failed to send Wake-on-LAN magic packet")?;
    }

    Ok(())
}

fn parse_mac_octets(mac: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = mac.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }

    let mut octets = [0u8; 6];
    for (slot, part) in octets.iter_mut().zip(parts) {
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }

    Some(octets)
}

fn build_magic_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(6 + 16 * 6);
    packet.extend_from_slice(&[0xFF; 6]);
    for _ in 0..16 {
        packet.extend_from_slice(&mac);
    }
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mac_octets_accepts_colon_and_dash_separators() {
        assert_eq!(
            parse_mac_octets("AA:BB:CC:00:11:22"),
            Some([0xAA, 0xBB, 0xCC, 0x00, 0x11, 0x22])
        );
        assert_eq!(
            parse_mac_octets("aa-bb-cc-00-11-22"),
            Some([0xAA, 0xBB, 0xCC, 0x00, 0x11, 0x22])
        );
        assert_eq!(
            parse_mac_octets("a:b:c:0:1:2"),
            Some([0x0A, 0x0B, 0x0C, 0x00, 0x01, 0x02])
        );
    }

    #[test]
    fn parse_mac_octets_rejects_malformed_input() {
        assert_eq!(parse_mac_octets(""), None);
        assert_eq!(parse_mac_octets("AA:BB:CC:00:11"), None);
        assert_eq!(parse_mac_octets("AA:BB:CC:00:11:22:33"), None);
        assert_eq!(parse_mac_octets("GG:BB:CC:00:11:22"), None);
        assert_eq!(parse_mac_octets("AAA:BB:CC:00:11:22"), None);
    }

    #[test]
    fn build_magic_packet_has_correct_layout() {
        let mac = [0xAA, 0xBB, 0xCC, 0x00, 0x11, 0x22];
        let packet = build_magic_packet(mac);

        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], &[0xFF; 6]);
        for repetition in 0..16 {
            let start = 6 + repetition * 6;
            assert_eq!(&packet[start..start + 6], &mac);
        }
    }

    // The networks were invented for these tests.

    fn lan(name: &str, ip: [u8; 4], prefix: u8, is_default_route: bool) -> NetworkInterface {
        let ip = Ipv4Addr::from(ip);
        NetworkInterface {
            name: name.to_string(),
            ip: ip.to_string(),
            cidr: prefix,
            subnet: Ipv4Net::new(ip, prefix)
                .expect("a valid network")
                .to_string(),
            host_count: 0,
            is_default_route,
        }
    }

    fn address(octets: [u8; 4]) -> Ipv4Addr {
        Ipv4Addr::from(octets)
    }

    /** (name, broadcast address) of the networks a packet for `ip` leaves by. */
    fn routes(interfaces: &[NetworkInterface], ip: [u8; 4]) -> Vec<(String, Ipv4Addr)> {
        wake_networks(interfaces, Some(address(ip)))
            .expect("a connected network")
            .iter()
            .map(|interface| {
                (
                    interface.name.clone(),
                    network_of(interface).expect("a broadcast").broadcast(),
                )
            })
            .collect()
    }

    fn refusal(interfaces: &[NetworkInterface], ip: Option<Ipv4Addr>) -> String {
        wake_networks(interfaces, ip)
            .expect_err("no network")
            .to_string()
    }

    #[test]
    fn a_slash_24_host_is_woken_through_its_own_network() {
        let interfaces = [lan("en0", [192, 168, 1, 23], 24, true)];

        assert_eq!(
            routes(&interfaces, [192, 168, 1, 31]),
            vec![("en0".to_string(), address([192, 168, 1, 255]))]
        );
        assert_eq!(
            refusal(&interfaces, Some(address([192, 168, 2, 31]))),
            "192.168.2.31 is not on a network this computer is connected to"
        );
    }

    #[test]
    fn a_slash_20_host_is_woken_through_its_own_network() {
        // The computer's address has host bits; the broadcast is the network's last address.
        let interfaces = [lan("en0", [10, 1, 2, 3], 20, true)];

        assert_eq!(
            routes(&interfaces, [10, 1, 15, 254]),
            vec![("en0".to_string(), address([10, 1, 15, 255]))]
        );
        assert_eq!(
            refusal(&interfaces, Some(address([10, 1, 16, 1]))),
            "10.1.16.1 is not on a network this computer is connected to"
        );
    }

    #[test]
    fn point_to_point_networks_have_no_broadcast() {
        let interfaces = [
            lan("ptp0", [10, 9, 9, 2], 31, false),
            lan("wg0", [10, 99, 0, 2], 32, true),
        ];

        assert_eq!(
            refusal(&interfaces, Some(address([10, 9, 9, 3]))),
            "10.9.9.3 is not on a network this computer is connected to"
        );
        assert_eq!(
            refusal(&interfaces, None),
            "This computer is on no network a wake-up packet can be sent on"
        );
    }

    #[test]
    fn the_network_holding_the_address_wins_over_the_default_route() {
        // A VPN has the default route; the device is on the local network.
        let interfaces = [
            lan("eth0", [10, 77, 0, 100], 24, false),
            lan("wg0", [10, 99, 0, 2], 24, true),
        ];

        assert_eq!(
            routes(&interfaces, [10, 77, 0, 10]),
            vec![("eth0".to_string(), address([10, 77, 0, 255]))]
        );
        // A device on the VPN's own network is woken there.
        assert_eq!(
            routes(&interfaces, [10, 99, 0, 5]),
            vec![("wg0".to_string(), address([10, 99, 0, 255]))]
        );
    }

    #[test]
    fn two_networks_each_take_their_own_hosts() {
        let interfaces = [
            lan("en0", [192, 168, 1, 23], 24, true),
            lan("en1", [10, 0, 0, 5], 8, false),
        ];

        assert_eq!(
            routes(&interfaces, [10, 0, 5, 7]),
            vec![("en1".to_string(), address([10, 255, 255, 255]))]
        );
        assert_eq!(
            routes(&interfaces, [192, 168, 1, 200]),
            vec![("en0".to_string(), address([192, 168, 1, 255]))]
        );
    }

    #[test]
    fn without_an_address_every_private_network_with_a_broadcast_is_used() {
        let interfaces = [
            lan("docker0", [172, 17, 0, 1], 16, false),
            lan("en0", [192, 168, 1, 23], 24, true),
            lan("ppp0", [203, 0, 113, 7], 24, false),
            lan("wg0", [10, 99, 0, 2], 32, true),
        ];

        let names = wake_networks(&interfaces, None)
            .expect("private networks")
            .iter()
            .map(|interface| interface.name.as_str())
            .collect::<Vec<_>>();

        // Not the public network, not the VPN's /32.
        assert_eq!(names, vec!["docker0", "en0"]);
    }
}
