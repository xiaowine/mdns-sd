use super::*;
use crate::service_daemon::tests::new_test_zeroconf;
use std::net::UdpSocket;

#[cfg(target_os = "linux")]
#[test]
fn legacy_reply_uses_advertised_address_or_direct_query_destination() {
    let mut daemon = new_test_zeroconf();
    let primary = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let alias = Ipv4Addr::new(127, 0, 0, 2);
    let index = daemon.intfs_with_ip(&primary).next().unwrap();
    let intf = daemon.my_intfs.get_mut(&index).unwrap();
    intf.addrs.insert(IfAddr::V4(if_addrs::Ifv4Addr {
        ip: alias,
        prefixlen: 8,
        netmask: Ipv4Addr::new(255, 0, 0, 0),
        broadcast: None,
    }));
    let id = InterfaceId::from(&*intf);
    let peer = UdpSocket::bind((primary, 0)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut query = DnsOutgoing::new(FLAGS_QR_QUERY);
    query.set_multicast(false);
    query.set_id(123);
    query.add_question("host.local.", RRType::A);
    let query = DnsIncoming::new(
        query.to_data_on_wire(MAX_PKT_DEFAULT, true).remove(0),
        id.clone(),
    )
    .unwrap();
    let (tx, rx) = bounded(4);
    daemon.monitors.push(tx);
    let mut reply = |dst| {
        let mut out = DnsOutgoing::new(FLAGS_QR_RESPONSE | FLAGS_AA);
        out.add_answer_record(DnsAddress::new(
            "host.local.",
            RRType::A,
            CLASS_IN,
            120,
            alias.into(),
            id.clone(),
        ));
        daemon.send_response(&mut out, &query, index, peer.local_addr().unwrap(), dst);
    };
    for (dst, expected) in [(GROUP_ADDR_V4.into(), alias.into()), (primary, primary)] {
        reply(dst);
        let mut buf = [0; 512];
        let (n, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(from.ip(), expected);
        let msg = DnsIncoming::new(buf[..n].to_vec(), id.clone()).unwrap();
        assert_eq!(msg.id(), 123);
        assert_eq!(msg.questions().len(), 1);
        assert!(matches!(rx.try_recv(), Ok(DaemonEvent::Respond(_))));
    }
    // A weak-host delivery to another interface's address must not leak a reply.
    reply(Ipv4Addr::new(127, 0, 0, 3).into());
    assert!(rx.is_empty());
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[cfg(target_os = "linux")]
#[test]
fn missing_interface_never_retries_via_default_route() {
    let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let socket = new_multicast_socket((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
    let peer = UdpSocket::bind((local, 0)).unwrap();
    peer.set_nonblocking(true).unwrap();
    for index in [0, i32::MAX as u32] {
        assert!(send(&socket, b"reply", peer.local_addr().unwrap(), index, local).is_err());
        assert_eq!(
            peer.recv(&mut [0; 32]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn ipv6_reply_keeps_listening_port() {
    let daemon = new_test_zeroconf();
    let local = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let Some(index) = daemon.intfs_with_ip(&local).next() else {
        return;
    };
    let peer = UdpSocket::bind((local, 0)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    send(
        daemon.ipv6_sock.as_ref().unwrap(),
        b"v6",
        peer.local_addr().unwrap(),
        index,
        local,
    )
    .unwrap();
    let mut buf = [0; 8];
    let (n, from) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(from, SocketAddr::new(local, daemon.port));
    assert_eq!(&buf[..n], b"v6");
}
