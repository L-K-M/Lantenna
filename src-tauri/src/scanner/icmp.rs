//! Unprivileged ICMP echo probes, shared by Linux and macOS.
//!
//! Linux (with `net.ipv4.ping_group_range`) and macOS allow opening a
//! datagram ICMP socket without root. One socket serves one probe, so probes
//! run in parallel and replies are matched to their socket. Linux rewrites
//! the identifier and checksum; macOS expects ours, and returns the IPv4
//! header in front of the ICMP reply. Where the system refuses the socket (a
//! restricted Flatpak sandbox, an old kernel), callers fall back to the
//! `ping` program.

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const ECHO_REQUEST: u8 = 8;
const ECHO_REPLY: u8 = 0;
static NEXT_ECHO_ID: AtomicU16 = AtomicU16::new(1);

/// Whether an error means this system will not let us use an ICMP datagram
/// socket at all (so the caller should use the `ping` program instead).
pub(super) fn is_unavailable(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        ErrorKind::PermissionDenied | ErrorKind::Unsupported
    ) {
        return true;
    }

    let raw = error.raw_os_error();
    #[cfg(target_os = "linux")]
    {
        // EPERM, EACCES, ENOPROTOOPT, EPROTONOSUPPORT, EOPNOTSUPP, EAFNOSUPPORT
        matches!(raw, Some(1 | 13 | 92 | 93 | 95 | 97))
    }
    #[cfg(not(target_os = "linux"))]
    {
        // macOS/BSD equivalents of the same errors.
        matches!(raw, Some(1 | 13 | 42 | 43 | 47 | 102))
    }
}

/// Whether an unprivileged ICMP datagram socket can be opened here. This is
/// the cheap pre-check for choosing between our own probes and the `ping`
/// program; a failure finding a socket is not an error.
pub(super) fn socket_available() -> bool {
    Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).is_ok()
}

/// Internet checksum for an ICMP packet. Linux computes it in the kernel for
/// ping sockets; macOS expects the caller's checksum to be right.
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in data.chunks(2) {
        let word = if pair.len() == 2 {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], 0])
        };
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn echo_packet() -> ([u8; 8], u16) {
    let mut id = NEXT_ECHO_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        id = NEXT_ECHO_ID.fetch_add(1, Ordering::Relaxed);
    }
    let mut packet = [ECHO_REQUEST, 0, 0, 0, 0, 0, 0, 1];
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    let sum = checksum(&packet);
    packet[2..4].copy_from_slice(&sum.to_be_bytes());
    (packet, id)
}

/// Offset of the ICMP header in a received packet. macOS returns the IPv4
/// header in front of the ICMP reply on a datagram ICMP socket; Linux does
/// not.
fn icmp_offset(data: &[u8]) -> Option<usize> {
    let first = *data.first()?;
    if first >> 4 == 4 {
        let header_len = usize::from(first & 0x0F) * 4;
        return (header_len >= 20 && data.len() >= header_len && data.get(9) == Some(&1))
            .then_some(header_len);
    }
    (data.len() >= 8 && matches!(first, ECHO_REPLY | ECHO_REQUEST)).then_some(0)
}

fn is_echo_reply(data: &[u8], expected_id: Option<u16>) -> bool {
    let Some(offset) = icmp_offset(data) else {
        return false;
    };
    if data.len() < offset + 8 || data[offset] != ECHO_REPLY {
        return false;
    }
    expected_id.is_none_or(|id| u16::from_be_bytes([data[offset + 4], data[offset + 5]]) == id)
}

/// Sends one ICMP echo request and waits for its reply.
///
/// Returns `Ok(Some(rtt))` for a reply, `Ok(None)` when the address did not
/// answer within `wait`, and `Err` only when the socket could not be used
/// (which callers treat as "this system needs the ping program").
pub(super) async fn echo(ip: Ipv4Addr, wait: Duration) -> std::io::Result<Option<Duration>> {
    let started = Instant::now();
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket.into())?;

    match timeout(wait, socket.connect((ip, 0))).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error),
        Err(_) => return Ok(None),
    }

    let (packet, id) = echo_packet();
    match timeout(wait.saturating_sub(started.elapsed()), socket.send(&packet)).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => return Err(error),
        Err(_) => return Ok(None),
    }

    // Linux replaces the identifier and sequence number with the socket's
    // own, and only delivers that socket's replies. macOS keeps ours.
    #[cfg(target_os = "linux")]
    let expected_id = None;
    #[cfg(not(target_os = "linux"))]
    let expected_id = Some(id);

    let deadline = started + wait;
    let mut reply = [0u8; 128];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }

        match timeout(remaining, socket.recv(&mut reply)).await {
            Ok(Ok(read)) if read > 0 && is_echo_reply(&reply[..read], expected_id) => {
                return Ok(Some(started.elapsed()));
            }
            Ok(Ok(_)) => continue,
            Ok(Err(error)) if error.kind() == ErrorKind::WouldBlock => continue,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_error_classification() {
        let denied = std::io::Error::from(ErrorKind::PermissionDenied);
        let unsupported = std::io::Error::from(ErrorKind::Unsupported);
        let refused = std::io::Error::from_raw_os_error(111);

        assert!(is_unavailable(&denied));
        assert!(is_unavailable(&unsupported));
        assert!(!is_unavailable(&refused));
    }

    #[test]
    fn checksum_matches_a_reference_echo_request() {
        let mut packet = [8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(sum, 0xE5CA);
        assert_eq!(checksum(&packet), 0);
    }

    #[test]
    fn finds_icmp_reply_with_and_without_the_ip_header() {
        let bare = [0u8, 0, 0, 0, 0x12, 0x34, 0, 1];
        assert!(is_echo_reply(&bare, Some(0x1234)));
        assert!(!is_echo_reply(&bare, Some(0x1235)));
        assert!(is_echo_reply(&bare, None));

        let mut with_header = vec![
            0x45, 0, 0, 28, 0, 0, 0, 0, 0x40, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1,
        ];
        with_header.extend_from_slice(&bare);
        assert!(is_echo_reply(&with_header, Some(0x1234)));
        assert!(!is_echo_reply(&with_header[..27], Some(0x1234)));
    }

    #[tokio::test]
    async fn loopback_echo_replies_when_an_icmp_socket_is_available() {
        if socket_available() {
            match echo(Ipv4Addr::LOCALHOST, Duration::from_millis(500)).await {
                Ok(Some(rtt)) => assert!(rtt <= Duration::from_millis(500)),
                Ok(None) => panic!("loopback did not answer an ICMP echo"),
                Err(error) => panic!("loopback echo failed: {error}"),
            }
        } else {
            assert!(is_unavailable(
                &Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
                    .expect_err("socket availability matches creation")
            ));
        }
    }
}
