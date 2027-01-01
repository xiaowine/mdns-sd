//! RFC 6762 §6.7 replies share the daemon's listening port. IP_MULTICAST_IF
//! does not constrain unicast routing, even on a socket joined to one link.

use super::*;

fn source(intf: &MyIntf, out: &DnsOutgoing, peer: IpAddr, dst: IpAddr) -> Option<IpAddr> {
    // A directed query must be answered from the address it targeted. Never
    // borrow an address from another interface (weak host receive model).
    if !dst.is_multicast() {
        return intf.addrs.iter().any(|a| a.ip() == dst).then_some(dst);
    }

    // A multicast query can arrive from another prefix on the same link.
    // Prefer on-link addresses, then those actually advertised in this reply.
    intf.addrs
        .iter()
        .filter(|a| a.ip().is_ipv4() == peer.is_ipv4())
        .max_by_key(|a| {
            let advertised = out._answers().iter().chain(out.additionals()).any(|rr| {
                rr.any()
                    .downcast_ref::<DnsAddress>()
                    .is_some_and(|r| r.ip() == a.ip())
            });
            let prefix = match a {
                IfAddr::V4(addr) => addr.prefixlen,
                IfAddr::V6(addr) => addr.prefixlen,
            };
            (
                valid_ip_on_intf(&peer, a),
                advertised,
                prefix,
                Reverse(a.ip()),
            )
        })
        .map(IfAddr::ip)
}

pub(super) fn respond(
    out: &DnsOutgoing,
    intf: &MyIntf,
    socket: &MyUdpSocket,
    peer: SocketAddr,
    dst: IpAddr,
) -> io::Result<()> {
    let local = source(intf, out, peer.ip(), dst).ok_or(io::ErrorKind::AddrNotAvailable)?;
    let ipv4 = peer.is_ipv4();
    let packets = out.to_packets(intf.max_packet_size(ipv4), ipv4);
    for packet in packets {
        if packet.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        send(socket, packet.as_bytes(), peer, intf.index, local)?;
    }
    Ok(())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
))]
fn send(
    socket: &MyUdpSocket,
    packet: &[u8],
    peer: SocketAddr,
    index: u32,
    local: IpAddr,
) -> io::Result<()> {
    #[cfg(unix)]
    use libc::{
        cmsghdr, in6_pktinfo, in_pktinfo, IPPROTO_IP, IPPROTO_IPV6, IPV6_PKTINFO, IP_PKTINFO,
    };
    use socket2::{MsgHdr, SockRef};
    use std::{io::IoSlice, mem::size_of};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{
        CMSGHDR as cmsghdr, IN6_PKTINFO as in6_pktinfo, IN_PKTINFO as in_pktinfo, IPPROTO_IP,
        IPPROTO_IPV6, IPV6_PKTINFO, IP_PKTINFO,
    };

    // Index zero would silently re-enable the default route.
    if index == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // One native control message. Darwin aligns cmsghdr to 32 bits, Linux
    // and Winsock to a machine word. Only the IP octets use network order.
    #[cfg(target_vendor = "apple")]
    type Length = u32;
    #[cfg(not(target_vendor = "apple"))]
    type Length = usize;
    const HEADER: usize = size_of::<cmsghdr>();
    const ALIGN: usize = size_of::<Length>();
    const _: () = assert!(HEADER == ALIGN + 8);
    #[repr(align(8))]
    struct Control([u8; 40]);
    let mut control = Control([0; 40]);
    let (header, data) = control.0.split_at_mut(HEADER);
    let (level, kind, size) = match local {
        IpAddr::V4(ip) => {
            #[cfg(unix)]
            {
                // ipi_ifindex, ipi_spec_dst, unused ipi_addr. Darwin gives
                // the interface precedence and selects a source on that link.
                data[..4].copy_from_slice(&index.to_ne_bytes());
                data[4..8].copy_from_slice(&ip.octets());
            }
            #[cfg(windows)]
            {
                data[..4].copy_from_slice(&ip.octets());
                data[4..8].copy_from_slice(&index.to_ne_bytes());
            }
            (IPPROTO_IP, IP_PKTINFO, size_of::<in_pktinfo>())
        }
        IpAddr::V6(ip) => {
            data[..16].copy_from_slice(&ip.octets());
            data[16..20].copy_from_slice(&index.to_ne_bytes());
            (IPPROTO_IPV6, IPV6_PKTINFO, size_of::<in6_pktinfo>())
        }
    };
    let len = HEADER + size;
    header[..ALIGN].copy_from_slice(&(len as Length).to_ne_bytes());
    header[ALIGN..ALIGN + 4].copy_from_slice(&level.to_ne_bytes());
    header[ALIGN + 4..].copy_from_slice(&kind.to_ne_bytes());
    let space = (len + ALIGN - 1) / ALIGN * ALIGN;
    let addr = peer.into();
    let buffers = [IoSlice::new(packet)];
    let msg = MsgHdr::new()
        .with_addr(&addr)
        .with_buffers(&buffers)
        .with_control(&control.0[..space]);
    // mio already owns a duplicate of the listening socket. Borrow it without
    // cloning descriptors or changing the route of any subsequent datagram.
    SockRef::from(&socket.mio).sendmsg(&msg, 0)?;
    Ok(())
}

// Retain the original routing behavior on targets with other ancillary ABIs.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
fn send(
    socket: &MyUdpSocket,
    packet: &[u8],
    peer: SocketAddr,
    _: u32,
    _: IpAddr,
) -> io::Result<()> {
    socket.pktinfo.send_to(packet, &peer.into())?;
    Ok(())
}

#[cfg(test)]
mod tests;
