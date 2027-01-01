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
    socket: &PktInfoUdpSocket,
    peer: SocketAddr,
    dst: IpAddr,
) -> io::Result<()> {
    let local = source(intf, out, peer.ip(), dst).ok_or(io::ErrorKind::AddrNotAvailable)?;
    let ipv4 = local.is_ipv4();
    let dest = peer.into();
    let packets = out.to_packets(intf.max_packet_size(ipv4), ipv4);
    for packet in packets {
        if packet.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            windows
        ))]
        socket.send_to_with_pktinfo(packet.as_bytes(), &dest, intf.index, Some(local))?;
        // Preserve system routing only where outbound packet info is unavailable.
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            windows
        )))]
        socket.send_to(packet.as_bytes(), &dest)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
