use super::*;
use crate::service_daemon::tests::new_test_zeroconf;
use std::net::UdpSocket;

const SERVICE: &str = "_direct._udp.local.";
const INSTANCE: &str = "unit._direct._udp.local.";
const HOST: &str = "unit.local.";
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

struct Fixture {
    daemon: Zeroconf,
    peer: UdpSocket,
    interface: InterfaceId,
    events: Receiver<ServiceEvent>,
}

impl Fixture {
    fn new() -> Self {
        let mut daemon = new_test_zeroconf();
        let peer = UdpSocket::bind((LOCAL, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        daemon.port = peer.local_addr().unwrap().port();
        let index = daemon.intfs_with_ip(&LOCAL).next().unwrap();
        let interface = InterfaceId::from(&daemon.my_intfs[&index]);
        let (sender, events) = bounded(16);
        daemon.exec_command_browse(
            false,
            SERVICE.into(),
            1,
            false,
            sender,
            BrowseOptions::new().with_direct_address_match(true),
        );
        assert!(matches!(
            events.try_recv(),
            Ok(ServiceEvent::SearchStarted(_))
        ));
        Self {
            daemon,
            peer,
            interface,
            events,
        }
    }

    fn query(&mut self) -> (u16, SocketAddr) {
        self.daemon
            .send_directed(SERVICE.into(), LOCAL, self.interface.index)
            .unwrap();
        let mut buf = [0; 512];
        let (size, src) = self.peer.recv_from(&mut buf).unwrap();
        assert_eq!(src.ip(), LOCAL);
        assert_ne!(src.port(), self.daemon.port);
        let query = DnsIncoming::new(buf[..size].to_vec(), self.interface.clone()).unwrap();
        assert!(query.is_query());
        assert_ne!(query.id(), 0);
        assert_eq!(query.questions().len(), 1);
        let question = &query.questions()[0];
        assert_eq!(question.entry_name(), SERVICE);
        assert_eq!(question.entry_type(), RRType::PTR);
        assert!(question.unicast_response_requested());
        assert!(query.answers().is_empty());
        (query.id(), src)
    }

    fn reply(&self, id: u16, ttl: u32, address: IpAddr, flush: bool) -> DnsOutgoing {
        let mut out = DnsOutgoing::new(FLAGS_QR_RESPONSE | FLAGS_AA);
        out.set_multicast(false);
        out.set_id(id);
        let class = if flush {
            CLASS_IN | CLASS_CACHE_FLUSH
        } else {
            CLASS_IN
        };
        out.add_answer_record(DnsPointer::new(
            SERVICE,
            RRType::PTR,
            CLASS_IN,
            ttl,
            INSTANCE.into(),
        ));
        out.add_additional_answer(DnsSrv::new(INSTANCE, class, ttl, 0, 0, 8042, HOST.into()));
        out.add_additional_answer(DnsTxt::new(INSTANCE, class, ttl, b"\x03x=1".to_vec()));
        out.add_additional_answer(DnsAddress::new(
            HOST,
            RRType::A,
            class,
            ttl,
            address,
            self.interface.clone(),
        ));
        out
    }

    fn info(&self) -> PktInfo {
        PktInfo {
            addr_src: self.peer.local_addr().unwrap(),
            addr_dst: LOCAL,
            if_index: self.interface.index.into(),
        }
    }

    fn receive_multicast(&mut self, ttl: u32) {
        let msg = DnsIncoming::new(
            wire(self.reply(0, ttl, LOCAL, true)),
            self.interface.clone(),
        )
        .unwrap();
        self.daemon.handle_response(msg, self.interface.index);
    }
}

fn wire(out: DnsOutgoing) -> Vec<u8> {
    out.to_data_on_wire(MAX_PKT_DEFAULT, true).remove(0)
}

#[test]
fn directed_loopback_resolves_refreshes_and_withdraws() {
    let mut f = Fixture::new();
    let (id, src) = f.query();
    f.daemon
        .send_directed(SERVICE.into(), LOCAL, f.interface.index)
        .unwrap();
    assert_eq!(f.daemon.directed.pending.len(), 1);
    let mut reply = f.reply(id, 120, LOCAL, false);
    reply.add_unicast_question(SERVICE, RRType::PTR);
    reply.add_additional_answer(DnsAddress::new(
        HOST,
        RRType::A,
        CLASS_IN,
        120,
        Ipv4Addr::new(127, 0, 0, 2).into(),
        f.interface.clone(),
    ));
    reply.add_additional_answer(DnsTxt::new("unrelated.local.", CLASS_IN, 120, vec![0]));
    reply.add_authority(
        DnsPointer::new(
            SERVICE,
            RRType::PTR,
            CLASS_IN,
            120,
            "other._direct._udp.local.".into(),
        )
        .boxed(),
    );
    f.peer.send_to(&wire(reply), src).unwrap();
    let mut events = mio::Events::with_capacity(8);
    f.daemon
        .poller
        .poll(&mut events, Some(Duration::from_secs(2)))
        .unwrap();
    f.daemon.handle_poller_events(&events);
    assert!(
        matches!(f.events.try_recv(), Ok(ServiceEvent::ServiceFound(_, name)) if name == INSTANCE)
    );
    let ServiceEvent::ServiceResolved(service) = f.events.try_recv().unwrap() else {
        panic!()
    };
    assert_eq!(service.port, 8042);
    assert_eq!(service.txt_properties.get_property_val_str("x"), Some("1"));
    assert!(service.addresses.iter().any(|ip| ip.to_ip_addr() == LOCAL));
    assert_eq!(service.addresses.len(), 1);
    assert!(f.daemon.cache.get_txt("unrelated.local.").is_none());
    assert_eq!(f.daemon.cache.ptr_count(), 1);
    f.daemon
        .send_directed(SERVICE.into(), LOCAL, f.interface.index)
        .unwrap();
    assert!(f.daemon.directed.pending.is_empty());
    f.daemon.cache.age_records(Duration::from_secs(75));
    let (new_id, reused) = f.query();
    assert_eq!(src, reused);
    let data = wire(f.reply(new_id, 120, LOCAL, false));
    let token = f.daemon.directed.pending[0].token;
    f.daemon
        .accept_directed(token, f.info(), data, Instant::now());
    assert!(fresh(
        &f.daemon.cache,
        SERVICE,
        LOCAL,
        f.interface.index,
        Instant::now()
    ));
    assert!(f.events.is_empty());
    f.receive_multicast(120);
    assert_eq!(f.daemon.cache.srv_count(), 1);
    assert_eq!(f.daemon.cache.txt_count(), 1);
    assert_eq!(f.daemon.cache.addr_count(), 1);
    assert!(f.events.is_empty());
    f.receive_multicast(0);
    f.daemon.cache.age_records(Duration::from_secs(2));
    f.daemon.evict_expired_services(Instant::now());
    assert!(f
        .events
        .drain()
        .any(|e| matches!(e, ServiceEvent::ServiceRemoved(_, n) if n == INSTANCE)));
}

#[test]
fn directed_rename_survives_the_old_instances_goodbye() {
    let mut f = Fixture::new();
    f.receive_multicast(120);
    f.events.drain().for_each(drop);
    f.receive_multicast(0);
    let (id, _) = f.query();
    let token = f.daemon.directed.pending[0].token;
    let new_name = "renamed._direct._udp.local.";
    let mut reply = DnsOutgoing::new(FLAGS_QR_RESPONSE | FLAGS_AA);
    reply.set_multicast(false);
    reply.set_id(id);
    reply.add_answer_record(DnsPointer::new(
        SERVICE,
        RRType::PTR,
        CLASS_IN,
        120,
        new_name.into(),
    ));
    reply.add_additional_answer(DnsSrv::new(
        new_name,
        CLASS_IN,
        120,
        0,
        0,
        8042,
        HOST.into(),
    ));
    reply.add_additional_answer(DnsTxt::new(new_name, CLASS_IN, 120, b"\x03x=2".to_vec()));
    reply.add_additional_answer(DnsAddress::new(
        HOST,
        RRType::A,
        CLASS_IN,
        120,
        LOCAL,
        f.interface.clone(),
    ));
    f.daemon
        .accept_directed(token, f.info(), wire(reply), Instant::now());
    f.daemon.cache.age_records(Duration::from_secs(2));
    f.daemon.evict_expired_services(Instant::now());
    let events: Vec<_> = f.events.drain().collect();
    assert!(events.iter().any(|e| matches!(e, ServiceEvent::ServiceResolved(s) if s.fullname == new_name && s.port == 8042)));
    assert!(events
        .iter()
        .any(|e| matches!(e, ServiceEvent::ServiceRemoved(_, n) if n == INSTANCE)));
    assert!(fresh(
        &f.daemon.cache,
        SERVICE,
        LOCAL,
        f.interface.index,
        Instant::now()
    ));
}

#[test]
fn directed_rejects_wrong_transactions_and_unrelated_answers() {
    let mut f = Fixture::new();
    let (id, _) = f.query();
    let pending = &f.daemon.directed.pending[0];
    let token = pending.token;
    let expired = pending.deadline;
    let now = Instant::now();
    let good = wire(f.reply(id, 120, LOCAL, false));
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let mut wrong_port = f.info();
    wrong_port.addr_src.set_port(1);
    for meta in [
        wrong_port,
        PktInfo {
            addr_dst: other,
            ..f.info()
        },
        PktInfo {
            if_index: 99999,
            ..f.info()
        },
        PktInfo {
            addr_src: (other, f.daemon.port).into(),
            ..f.info()
        },
    ] {
        f.daemon.accept_directed(token, meta, good.clone(), now);
    }
    let mut wrong_question = f.reply(id, 120, LOCAL, false);
    wrong_question.add_question("_other._udp.local.", RRType::PTR);
    for data in [
        vec![0; 4],
        wire(wrong_question),
        wire(f.reply(0, 120, LOCAL, false)),
        wire(f.reply(id, 120, other, false)),
        wire(f.reply(id, 0, LOCAL, false)),
    ] {
        f.daemon.accept_directed(token, f.info(), data, now);
    }
    for flags in [
        FLAGS_QR_QUERY,
        FLAGS_QR_RESPONSE | 3,
        FLAGS_QR_RESPONSE | crate::dns_parser::FLAGS_TC,
        FLAGS_QR_RESPONSE | 0x0800,
    ] {
        let mut invalid = good.clone();
        invalid[2..4].copy_from_slice(&flags.to_be_bytes());
        f.daemon.accept_directed(token, f.info(), invalid, now);
    }
    f.daemon
        .accept_directed(token, f.info(), good.clone(), expired);
    assert_eq!(f.daemon.cache.ptr_count(), 0);
    assert!(f.events.is_empty());
    assert_eq!(f.daemon.directed.pending.len(), 1);
    f.daemon.accept_directed(token, f.info(), good, now);
    assert_eq!(f.daemon.cache.ptr_count(), 1);
    assert!(f.daemon.directed.pending.is_empty());
}

#[test]
fn directed_short_legacy_answer_does_not_shorten_multicast_lifetime() {
    let mut f = Fixture::new();
    let (id, _) = f.query();
    let token = f.daemon.directed.pending[0].token;
    f.receive_multicast(120);
    let data = wire(f.reply(id, 10, LOCAL, false));
    f.daemon
        .accept_directed(token, f.info(), data, Instant::now());
    f.daemon.cache.age_records(Duration::from_secs(15));
    f.daemon.evict_expired_services(Instant::now());
    assert!(fresh(
        &f.daemon.cache,
        SERVICE,
        LOCAL,
        f.interface.index,
        Instant::now()
    ));
    assert_eq!(f.daemon.cache.get_srv(INSTANCE).unwrap().len(), 1);
    assert_eq!(f.daemon.cache.get_txt(INSTANCE).unwrap().len(), 1);
    assert_eq!(f.daemon.cache.get_addr(HOST).unwrap().len(), 1);
    assert!(!f
        .events
        .drain()
        .any(|e| matches!(e, ServiceEvent::ServiceRemoved(..))));
}

#[test]
fn directed_cancels_on_expiry_subscription_change_and_address_removal() {
    let mut f = Fixture::new();
    let index = f.interface.index;
    assert!(f
        .daemon
        .send_directed(SERVICE.into(), "192.0.2.1".parse().unwrap(), index)
        .is_err());
    f.query();
    f.daemon.directed.expire(Instant::now() + TIMEOUT);
    assert!(f.daemon.directed.pending.is_empty());
    let (id, _) = f.query();
    let token = f.daemon.directed.pending[0].token;
    let (sender, rx) = bounded(4);
    f.daemon.exec_command_browse(
        false,
        SERVICE.into(),
        1,
        false,
        sender,
        BrowseOptions::default(),
    );
    let data = wire(f.reply(id, 120, LOCAL, false));
    f.daemon
        .accept_directed(token, f.info(), data, Instant::now());
    assert!(matches!(rx.try_recv(), Ok(ServiceEvent::SearchStarted(_))));
    assert!(rx.is_empty());
    assert!(f.daemon.directed.pending.is_empty());
    f.query();
    let addr = f.daemon.my_intfs[&index]
        .addrs
        .iter()
        .find(|a| a.ip() == LOCAL)
        .unwrap()
        .clone();
    let interface = Interface {
        index: Some(index),
        name: f.interface.name,
        addr,
        oper_status: if_addrs::IfOperStatus::Up,
        is_p2p: false,
        #[cfg(windows)]
        adapter_name: String::new(),
    };
    f.daemon.del_interface_addr(&interface, &[]);
    assert!(f.daemon.directed.pending.is_empty());
    assert!(f.daemon.directed.links.is_empty());
}

#[test]
fn public_query_uses_the_browse_channel_and_releases_its_port() {
    let peer = UdpSocket::bind((LOCAL, 0)).unwrap();
    let port = peer.local_addr().unwrap().port();
    let (ready, started) = bounded(1);
    let handle = thread::spawn(move || {
        let (mut zc, commands) = crate::service_daemon::tests::new_test_zeroconf_with_receiver();
        zc.port = port;
        let index = zc.intfs_with_ip(&LOCAL).next().unwrap();
        let intf = InterfaceId::from(&zc.my_intfs[&index]);
        let daemon = ServiceDaemon {
            sender: zc.cmd_sender.clone(),
            ipv4_publication_only: zc.ipv4_publication_only,
            waker: zc.waker.clone(),
        };
        ready.send((daemon, intf)).unwrap();
        ServiceDaemon::daemon_thread(zc, commands);
    });
    let limit = Duration::from_secs(2);
    let (daemon, intf) = started.recv_timeout(limit).unwrap();
    let index = intf.index;
    let events = daemon.browse(SERVICE).unwrap();
    assert!(matches!(
        events.recv_timeout(limit),
        Ok(ServiceEvent::SearchStarted(_))
    ));
    assert!(daemon
        .query_unicast(SERVICE, GROUP_ADDR_V4.into(), index)
        .is_err());
    daemon.query_unicast(SERVICE, LOCAL, index).unwrap();
    peer.set_read_timeout(Some(limit)).unwrap();
    let mut data = [0; 512];
    let (n, src) = peer.recv_from(&mut data).unwrap();
    let query = DnsIncoming::new(data[..n].to_vec(), intf.clone()).unwrap();
    let mut response = DnsOutgoing::new(FLAGS_QR_RESPONSE | FLAGS_AA);
    response.set_multicast(false);
    response.set_id(query.id());
    response.add_question_from(&query.questions()[0]);
    response.add_answer_record(DnsPointer::new(
        SERVICE,
        RRType::PTR,
        CLASS_IN,
        30,
        INSTANCE.into(),
    ));
    response.add_additional_answer(DnsSrv::new(INSTANCE, CLASS_IN, 30, 0, 0, 8020, HOST.into()));
    let proxy: IpAddr = "127.0.0.2".parse().unwrap();
    response.add_additional_answer(DnsAddress::new(HOST, RRType::A, CLASS_IN, 30, proxy, intf));
    peer.send_to(&wire(response), src).unwrap();
    let deadline = Instant::now() + limit;
    loop {
        if let ServiceEvent::ServiceResolved(s) = events.recv_deadline(deadline).unwrap() {
            assert_eq!(s.fullname, INSTANCE);
            assert!(s.addresses.iter().any(|a| a.to_ip_addr() == proxy));
            break;
        }
    }
    daemon.shutdown().unwrap().recv_timeout(limit).unwrap();
    handle.join().unwrap();
    assert_eq!(UdpSocket::bind(src).unwrap().local_addr().unwrap(), src);
}

#[test]
fn public_monitor_observes_queries_without_registration() {
    let port = UdpSocket::bind((LOCAL, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let daemon = ServiceDaemon::new_with_port(port).unwrap();
    let hints = daemon.monitor_queries(SERVICE).unwrap();
    let limit = Duration::from_secs(2);
    daemon.status().unwrap().recv_timeout(limit).unwrap();
    let peer = UdpSocket::bind((LOCAL, 0)).unwrap();
    let mut q = DnsOutgoing::new(FLAGS_QR_QUERY);
    q.add_question(SERVICE, RRType::PTR);
    peer.send_to(&wire(q), (LOCAL, port)).unwrap();
    let hint = hints.recv_timeout(limit).unwrap();
    assert_eq!(hint.source, peer.local_addr().unwrap());
    assert_eq!(hint.destination, LOCAL);
    assert!(!hint.unicast_response);
    daemon.shutdown().unwrap().recv_timeout(limit).unwrap();
    assert!(hints.is_disconnected());
}

#[test]
fn directed_refresh_accepts_changed_port_txt_and_address() {
    let mut f = Fixture::new();
    let (id, _) = f.query();
    let token = f.daemon.directed.pending[0].token;
    let data = wire(f.reply(id, 10, LOCAL, false));
    f.daemon
        .accept_directed(token, f.info(), data, Instant::now());
    f.events.drain().for_each(drop);
    f.daemon.cache.age_records(Duration::from_secs(6));
    let (id, _) = f.query();
    let mut out = DnsOutgoing::new(FLAGS_QR_RESPONSE);
    out.set_multicast(false);
    out.set_id(id);
    out.add_answer_record(DnsPointer::new(
        SERVICE,
        RRType::PTR,
        CLASS_IN,
        10,
        INSTANCE.into(),
    ));
    out.add_additional_answer(DnsSrv::new(INSTANCE, CLASS_IN, 10, 0, 0, 9321, HOST.into()));
    out.add_additional_answer(DnsTxt::new(INSTANCE, CLASS_IN, 10, b"\x03x=2".to_vec()));
    out.add_additional_answer(DnsAddress::new(
        HOST,
        RRType::A,
        CLASS_IN,
        10,
        LOCAL,
        f.interface.clone(),
    ));
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    out.add_additional_answer(DnsAddress::new(
        HOST,
        RRType::AAAA,
        CLASS_IN,
        10,
        v6,
        f.interface.clone(),
    ));
    f.daemon
        .accept_directed(token, f.info(), wire(out), Instant::now());
    let ServiceEvent::ServiceResolved(service) = f.events.try_recv().unwrap() else {
        panic!()
    };
    assert_eq!(service.port, 9321);
    assert_eq!(service.txt_properties.get_property_val_str("x"), Some("2"));
    assert!(service.addresses.iter().any(|a| a.to_ip_addr() == v6));
    f.daemon.cache.age_records(Duration::from_secs(12));
    f.daemon.evict_expired_services(Instant::now());
    assert!(f
        .events
        .drain()
        .any(|e| matches!(e, ServiceEvent::ServiceRemoved(_, n) if n == INSTANCE)));
}

#[test]
fn directed_queries_bound_pending_work_and_recover_after_timeout() {
    let mut f = Fixture::new();
    let index = f.interface.index;
    for i in 0..MAX_PENDING {
        let name = format!("_service{i}._udp.local.");
        let sender = f.daemon.service_queriers[SERVICE].clone();
        f.daemon.service_queriers.insert(name.clone(), sender);
        f.daemon.send_directed(name, LOCAL, index).unwrap();
    }
    assert_eq!(
        f.daemon.send_directed(SERVICE.into(), LOCAL, index),
        Err(Error::Again)
    );
    assert_eq!(
        f.daemon
            .directed
            .pending
            .iter()
            .map(|p| p.id)
            .collect::<HashSet<_>>()
            .len(),
        MAX_PENDING
    );
    f.daemon.directed.expire(Instant::now() + TIMEOUT);
    f.daemon
        .send_directed(SERVICE.into(), LOCAL, index)
        .unwrap();
    assert_eq!(f.daemon.directed.pending.len(), 1);
}

#[test]
fn directed_stop_browse_and_shutdown_release_transactions() {
    let mut f = Fixture::new();
    f.query();
    f.daemon.exec_command_stop_browse(SERVICE.into());
    assert!(matches!(
        f.events.try_recv(),
        Ok(ServiceEvent::SearchStopped(_))
    ));
    assert!(f.daemon.directed.pending.is_empty());
    assert!(f
        .daemon
        .send_directed(SERVICE.into(), LOCAL, f.interface.index)
        .is_err());
    f.daemon.cleanup();
    assert!(f.daemon.directed.links.is_empty());
}
