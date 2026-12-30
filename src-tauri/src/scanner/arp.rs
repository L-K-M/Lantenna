//! Active ARP probes on Linux.
//!
//! The kernel's neighbour table cannot tell a silent phone that is still on
//! the network from a printer that was switched off minutes ago: both keep a
//! completed cache entry until it ages out. Asking with our own ARP request
//! and waiting for the reply is the only unprivileged userspace proof of
//! layer-2 life. Linux allows a packet socket when the process has
//! `CAP_NET_RAW`, which the development and test containers grant; everywhere
//! else `probe` returns `None` and callers use the neighbour table.

#![cfg_attr(all(not(target_os = "linux"), not(test)), allow(dead_code))]

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::Duration;

/// Round-trip time of each ARP reply, by address.
pub(super) type ArpReplies = HashMap<Ipv4Addr, Duration>;

const ARP_PACKET_LEN: usize = 28;
const ARP_HTYPE_ETHERNET: u16 = 1;
const ARP_PTYPE_IPV4: u16 = 0x0800;
const ARP_HLEN_ETHERNET: u8 = 6;
const ARP_PLEN_IPV4: u8 = 4;
const ARP_OP_REQUEST: u16 = 1;
const ARP_OP_REPLY: u16 = 2;

/// Builds a 28-byte Ethernet/IPv4 ARP request.
fn build_arp_request(sender_mac: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> [u8; 28] {
    let mut frame = [0u8; ARP_PACKET_LEN];
    frame[0..2].copy_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
    frame[2..4].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
    frame[4] = ARP_HLEN_ETHERNET;
    frame[5] = ARP_PLEN_IPV4;
    frame[6..8].copy_from_slice(&ARP_OP_REQUEST.to_be_bytes());
    frame[8..14].copy_from_slice(&sender_mac);
    frame[14..18].copy_from_slice(&sender_ip.octets());
    frame[18..24].copy_from_slice(&[0u8; 6]);
    frame[24..28].copy_from_slice(&target_ip.octets());
    frame
}

/// Reads an ARP reply's sender address and MAC, rejecting anything that is
/// not an Ethernet/IPv4 reply.
fn parse_arp_reply(data: &[u8]) -> Option<(Ipv4Addr, [u8; 6])> {
    if data.len() < ARP_PACKET_LEN {
        return None;
    }

    let htype = u16::from_be_bytes([data[0], data[1]]);
    let ptype = u16::from_be_bytes([data[2], data[3]]);
    let hlen = data[4];
    let plen = data[5];
    let oper = u16::from_be_bytes([data[6], data[7]]);
    if htype != ARP_HTYPE_ETHERNET
        || ptype != ARP_PTYPE_IPV4
        || hlen != ARP_HLEN_ETHERNET
        || plen != ARP_PLEN_IPV4
        || oper != ARP_OP_REPLY
    {
        return None;
    }

    let mut mac = [0u8; 6];
    mac.copy_from_slice(&data[8..14]);
    let ip = Ipv4Addr::new(data[14], data[15], data[16], data[17]);
    Some((ip, mac))
}

/// Linux implementation using an `AF_PACKET` datagram socket.
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use socket2::{Domain, Protocol, SockAddr, SockAddrStorage, Socket, Type};
    use std::collections::HashSet;
    use std::mem::size_of;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    const ETH_P_ARP: u16 = 0x0806;
    const AF_PACKET_FAMILY: u16 = 17;
    const ARPHRD_ETHER: u16 = 1;
    const BROADCAST_MAC: [u8; 6] = [0xff; 6];

    /// Matches Linux `struct sockaddr_ll`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockAddrLinkLayer {
        sll_family: u16,
        sll_protocol: u16,
        sll_ifindex: i32,
        sll_hatype: u16,
        sll_pkttype: u8,
        sll_halen: u8,
        sll_addr: [u8; 8],
    }

    fn link_layer_address(
        ifindex: i32,
        protocol: u16,
        halen: u8,
        address: [u8; 8],
    ) -> Option<SockAddr> {
        let mut storage = SockAddrStorage::zeroed();
        let raw = unsafe { storage.view_as::<SockAddrLinkLayer>() };
        *raw = SockAddrLinkLayer {
            sll_family: AF_PACKET_FAMILY,
            sll_protocol: protocol,
            sll_ifindex: ifindex,
            sll_hatype: ARPHRD_ETHER,
            sll_pkttype: 0,
            sll_halen: halen,
            sll_addr: address,
        };
        Some(unsafe { SockAddr::new(storage, size_of::<SockAddrLinkLayer>() as u32) })
    }

    fn read_interface(interface: &str) -> Option<(i32, [u8; 6])> {
        let index = std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))
            .ok()?
            .trim()
            .parse::<i32>()
            .ok()?;
        let mac_text =
            std::fs::read_to_string(format!("/sys/class/net/{interface}/address")).ok()?;
        let parts = mac_text.trim().split(':').collect::<Vec<&str>>();
        if parts.len() != 6 {
            return None;
        }
        let mut mac = [0u8; 6];
        for (slot, part) in mac.iter_mut().zip(parts) {
            *slot = u8::from_str_radix(part, 16).ok()?;
        }
        Some((index, mac))
    }

    pub(super) fn probe_blocking(
        interface: &str,
        local_ip: Ipv4Addr,
        targets: &[Ipv4Addr],
        wait: Duration,
        cancel_flag: &AtomicBool,
    ) -> Option<ArpReplies> {
        let Some((ifindex, local_mac)) = read_interface(interface) else {
            log::debug!("active ARP unavailable: cannot read interface {interface}");
            return None;
        };
        let protocol = ETH_P_ARP.to_be();

        let socket = Socket::new(
            Domain::PACKET,
            Type::DGRAM,
            Some(Protocol::from(i32::from(protocol))),
        )
        .map_err(|error| log::debug!("active ARP unavailable: {error}"))
        .ok()?;
        let bind_address = link_layer_address(ifindex, protocol, 0, [0u8; 8])?;
        socket
            .bind(&bind_address)
            .map_err(|error| log::debug!("active ARP bind failed: {error}"))
            .ok()?;
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .ok()?;

        let destination = link_layer_address(
            ifindex,
            protocol,
            ARP_HLEN_ETHERNET,
            [
                BROADCAST_MAC[0],
                BROADCAST_MAC[1],
                BROADCAST_MAC[2],
                BROADCAST_MAC[3],
                BROADCAST_MAC[4],
                BROADCAST_MAC[5],
                0,
                0,
            ],
        )?;

        let target_set = targets.iter().copied().collect::<HashSet<Ipv4Addr>>();
        let mut sent_at = HashMap::<Ipv4Addr, Instant>::with_capacity(targets.len());
        let mut replied = HashSet::<Ipv4Addr>::new();
        let mut replies = ArpReplies::with_capacity(targets.len());
        let started = Instant::now();

        let send_to = |socket: &Socket,
                       target: Ipv4Addr,
                       now: Instant,
                       sent_at: &mut HashMap<Ipv4Addr, Instant>| {
            let frame = build_arp_request(local_mac, local_ip, target);
            sent_at.insert(target, now);
            let _ = socket.send_to(&frame, &destination);
        };

        for target in targets {
            send_to(&socket, *target, started, &mut sent_at);
        }

        let deadline = started + wait;
        let resend_at = started + wait / 3;
        let mut resent = false;
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 2048];

        loop {
            if cancel_flag.load(Ordering::Relaxed) {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }

            if !resent && now >= resend_at {
                for target in targets {
                    if !replied.contains(target) {
                        send_to(&socket, *target, now, &mut sent_at);
                    }
                }
                resent = true;
            }

            match socket.recv_from(&mut buf) {
                Ok((read, _)) => {
                    let data =
                        unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, read) };
                    let Some((ip, _mac)) = parse_arp_reply(data) else {
                        continue;
                    };
                    if !target_set.contains(&ip) || replied.contains(&ip) {
                        continue;
                    }
                    let rtt = sent_at
                        .get(&ip)
                        .map(|sent| now.saturating_duration_since(*sent))
                        .unwrap_or_else(|| started.elapsed());
                    replied.insert(ip);
                    replies.insert(ip, rtt);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }

        Some(replies)
    }
}

/// Probes `targets` with ARP requests on `interface`.
///
/// `None` means active ARP is not available here (wrong OS, no permission,
/// or no packet socket); `Some(empty)` means the probe ran and nothing
/// answered. Blocks a worker thread for up to `wait`; call it off the async
/// executor.
#[cfg(target_os = "linux")]
pub(super) async fn probe(
    interface: String,
    local_ip: Ipv4Addr,
    targets: Vec<Ipv4Addr>,
    wait: Duration,
    cancel_flag: Arc<AtomicBool>,
) -> Option<ArpReplies> {
    if targets.is_empty() {
        return Some(ArpReplies::new());
    }

    tokio::task::spawn_blocking(move || {
        linux::probe_blocking(&interface, local_ip, &targets, wait, &cancel_flag)
    })
    .await
    .ok()
    .flatten()
}

#[cfg(not(target_os = "linux"))]
pub(super) async fn probe(
    _interface: String,
    _local_ip: Ipv4Addr,
    _targets: Vec<Ipv4Addr>,
    _wait: Duration,
    _cancel_flag: Arc<AtomicBool>,
) -> Option<ArpReplies> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_frame_has_the_expected_fields() {
        let sender_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sender_ip = Ipv4Addr::new(192, 168, 1, 5);
        let target_ip = Ipv4Addr::new(192, 168, 1, 20);

        let frame = build_arp_request(sender_mac, sender_ip, target_ip);

        assert_eq!(&frame[0..2], &[0, 1]);
        assert_eq!(&frame[2..4], &[0x08, 0x00]);
        assert_eq!(frame[4], 6);
        assert_eq!(frame[5], 4);
        assert_eq!(&frame[6..8], &[0, 1]);
        assert_eq!(&frame[8..14], &sender_mac);
        assert_eq!(&frame[14..18], &sender_ip.octets());
        assert_eq!(&frame[18..24], &[0; 6]);
        assert_eq!(&frame[24..28], &target_ip.octets());
    }

    #[test]
    fn parses_only_complete_ethernet_ipv4_replies() {
        let mut frame = build_arp_request(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(192, 168, 1, 5),
        );
        frame[6..8].copy_from_slice(&ARP_OP_REPLY.to_be_bytes());

        let (ip, mac) = parse_arp_reply(&frame).expect("reply parses");
        assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

        let mut request = frame;
        request[6..8].copy_from_slice(&ARP_OP_REQUEST.to_be_bytes());
        assert!(parse_arp_reply(&request).is_none());
        assert!(parse_arp_reply(&frame[..27]).is_none());
    }
}
