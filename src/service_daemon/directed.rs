//! One-shot on-link DNS-SD queries. The normal browse owns all service state.
use super::*;
use crate::dns_cache::DnsRecordIntf;
use socket_pktinfo::PktInfo;

#[cfg(test)]
mod tests;

const TIMEOUT: Duration = Duration::from_secs(1);
const MAX_PENDING: usize = 64;

struct Link {
    interface: u32,
    local: IpAddr,
    socket: MyUdpSocket,
}

struct Pending {
    token: Token,
    target: IpAddr,
    service: String,
    id: u16,
    deadline: Instant,
}

#[derive(Default)]
pub(super) struct Queries {
    links: HashMap<Token, Link>,
    pending: Vec<Pending>,
}

fn scoped(ip: IpAddr, port: u16, interface: u32) -> SocketAddr {
    match ip {
        IpAddr::V6(v6) if is_unicast_link_local(&v6) => {
            SocketAddrV6::new(v6, port, 0, interface).into()
        }
        _ => SocketAddr::new(ip, port),
    }
}

fn local_address(intf: &MyIntf, target: IpAddr) -> Option<IpAddr> {
    // Prefer the most specific matching subnet on a multi-address interface.
    intf.addrs
        .iter()
        .filter(|a| valid_ip_on_intf(&target, a))
        .filter_map(|a| {
            let prefix = match a {
                IfAddr::V4(v4) => {
                    if v4.prefixlen < 31 {
                        let net = u32::from(v4.ip) & u32::from(v4.netmask);
                        let broadcast = net | !u32::from(v4.netmask);
                        if target == Ipv4Addr::from(net) || target == Ipv4Addr::from(broadcast) {
                            return None;
                        }
                    }
                    v4.prefixlen
                }
                IfAddr::V6(v6) => v6.prefixlen,
            };
            Some((prefix, a.ip()))
        })
        .max()
        .map(|(_, ip)| ip)
}

impl Link {
    fn open(interface: u32, local: IpAddr) -> io::Result<Self> {
        // Unlike the multicast sockets, this port must not be shared (RFC 6762 §15.1).
        let ipv4 = local.is_ipv4();
        let pktinfo = PktInfoUdpSocket::new(if ipv4 { Domain::IPV4 } else { Domain::IPV6 })?;
        let sock = socket2::Socket::from(pktinfo.try_clone_std()?);
        sock.set_nonblocking(true)?;
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos",
            target_os = "illumos",
            target_os = "solaris"
        ))]
        {
            let index = std::num::NonZeroU32::new(interface);
            if ipv4 {
                sock.bind_device_by_index_v4(index)?;
            } else {
                sock.bind_device_by_index_v6(index)?;
            }
        }
        if ipv4 {
            sock.set_ttl_v4(255)?;
        } else {
            sock.set_only_v6(true)?;
            sock.set_unicast_hops_v6(255)?;
        }
        sock.bind(&scoped(local, 0, interface).into())?;
        let socket = MyUdpSocket {
            pktinfo,
            mio: MioUdpSocket::from_std(sock.into()),
        };
        Ok(Self {
            interface,
            local,
            socket,
        })
    }
}

impl Queries {
    fn link(&mut self, registry: &Registry, index: u32, local: IpAddr) -> io::Result<Token> {
        if let Some((token, _)) = self
            .links
            .iter()
            .find(|(_, l)| l.interface == index && l.local == local)
        {
            return Ok(*token);
        }
        let mut link = Link::open(index, local)?;
        let mut token = Token(IPV6_SOCK_EVENT_KEY + 1);
        while self.links.contains_key(&token) {
            token.0 += 1;
        }
        registry.register(&mut link.socket, token, Interest::READABLE)?;
        self.links.insert(token, link);
        Ok(token)
    }

    pub(super) fn cancel(&mut self, service: &str) {
        self.pending.retain(|p| p.service != service);
    }

    pub(super) fn expire(&mut self, now: Instant) {
        self.pending.retain(|p| p.deadline > now);
    }

    fn close(&mut self, registry: &Registry, token: Token) {
        self.pending.retain(|p| p.token != token);
        if let Some(mut link) = self.links.remove(&token) {
            if let Err(e) = registry.deregister(&mut link.socket) {
                debug!("directed socket deregistration failed: {:?}", e.kind());
            }
        }
    }

    pub(super) fn remove_address(&mut self, registry: &Registry, index: u32, local: IpAddr) {
        let token = self
            .links
            .iter()
            .find(|(_, l)| l.interface == index && l.local == local)
            .map(|(t, _)| *t);
        if let Some(token) = token {
            self.close(registry, token);
        }
    }

    pub(super) fn clear(&mut self, registry: &Registry) {
        while let Some(token) = self.links.keys().next().copied() {
            self.close(registry, token);
        }
    }
}

impl Zeroconf {
    pub(super) fn send_directed(
        &mut self,
        service: String,
        target: IpAddr,
        interface: u32,
    ) -> Result<()> {
        if !self
            .service_queriers
            .get(&service)
            .is_some_and(|s| !s.is_disconnected())
        {
            return Err(e_fmt!("directed query requires an active browse"));
        }
        let intf = self
            .my_intfs
            .get(&interface)
            .ok_or_else(|| e_fmt!("inactive query interface"))?;
        let local =
            local_address(intf, target).ok_or_else(|| e_fmt!("query target is not on link"))?;
        let now = Instant::now();
        if fresh(&self.cache, &service, target, interface, now) {
            return Ok(());
        }
        let queries = &mut self.directed;
        queries.expire(now);
        if queries.pending.iter().any(|p| {
            p.target == target
                && p.service == service
                && queries.links[&p.token].interface == interface
        }) {
            return Ok(());
        }
        if queries.pending.len() >= MAX_PENDING {
            return Err(Error::Again);
        }
        let token = queries
            .link(self.poller.registry(), interface, local)
            .map_err(|e| e_fmt!("directed socket setup failed: {:?}", e.kind()))?;
        let mut id = fastrand::u16(1..=u16::MAX);
        while queries.pending.iter().any(|p| p.id == id) {
            id = id.checked_add(1).unwrap_or(1);
        }
        let mut out = DnsOutgoing::new(FLAGS_QR_QUERY);
        out.set_multicast(false);
        out.set_id(id);
        out.add_unicast_question(&service, RRType::PTR);
        let ipv4 = target.is_ipv4();
        let packets = out.to_packets(intf.max_packet_size(ipv4), ipv4);
        let packet = packets
            .first()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| e_fmt!("invalid directed question"))?;
        let dest = scoped(target, self.port, interface);
        queries.links[&token]
            .socket
            .pktinfo
            .send_to(packet.as_bytes(), &dest.into())
            .map_err(|e| e_fmt!("directed query send failed: {:?}", e.kind()))?;
        let deadline = now + TIMEOUT;
        queries.pending.push(Pending {
            token,
            target,
            service,
            id,
            deadline,
        });
        self.add_timer(deadline);
        Ok(())
    }

    pub(super) fn read_directed(&mut self, token: Token) {
        // Bound work per poll even when a peer sends unrelated datagrams continuously.
        for _ in 0..MAX_PENDING {
            let Some(link) = self.directed.links.get(&token) else {
                return;
            };
            let max = max_pkt_absolute(link.local.is_ipv4());
            let mut data = vec![0; max + 1];
            match link.socket.pktinfo.recv(&mut data) {
                Ok((size, info)) if size <= max => {
                    data.truncate(size);
                    self.accept_directed(token, info, data, Instant::now());
                }
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    debug!("directed receive failed: {:?}", e.kind());
                    break;
                }
            }
        }
        if let Some(link) = self.directed.links.get_mut(&token) {
            let registry = self.poller.registry();
            if let Err(e) = registry.reregister(&mut link.socket, token, Interest::READABLE) {
                self.directed.close(registry, token);
                self.notify_monitors(DaemonEvent::Error(e_fmt!(
                    "directed socket registration failed: {:?}",
                    e.kind()
                )));
            }
        }
    }

    fn accept_directed(&mut self, token: Token, info: PktInfo, data: Vec<u8>, now: Instant) {
        let link = &self.directed.links[&token];
        let index = link.interface;
        if info.if_index != u64::from(index)
            || info.addr_dst != link.local
            || info.addr_src.port() != self.port
        {
            return;
        }
        if !self
            .directed
            .pending
            .iter()
            .any(|p| p.token == token && p.target == info.addr_src.ip() && p.deadline > now)
        {
            return;
        }
        let Some(intf) = self.my_intfs.get(&index) else {
            return;
        };
        let Ok(mut msg) = DnsIncoming::new(data, intf.into()) else {
            return;
        };
        if !msg.is_complete_answer() {
            return;
        }
        let Some(pos) = self.directed.pending.iter().position(|p| {
            p.token == token
                && p.id == msg.id()
                && p.target == info.addr_src.ip()
                && p.deadline > now
        }) else {
            return;
        };
        let pending = &self.directed.pending[pos];
        if !self
            .service_queriers
            .get(&pending.service)
            .is_some_and(|s| !s.is_disconnected())
        {
            self.directed.pending.swap_remove(pos);
            return;
        }
        let strict = self
            .browse_options
            .get(&pending.service)
            .is_some_and(|o| o.direct_address_match);
        if !filter_answer(&mut msg, &pending.service, strict.then_some(pending.target)) {
            return;
        }
        self.directed.pending.swap_remove(pos);
        // Legacy replies often carry a shorter TTL and different flush flags. Do
        // not shorten an identical live multicast record on the same interface.
        let keep = |rr: &DnsRecordBox| !covered(&self.cache, index, rr.as_ref());
        msg.answers_mut().retain(keep);
        msg.additionals_mut().retain(keep);
        if !msg.answers().is_empty() || !msg.additionals().is_empty() {
            self.handle_response(msg, index);
        }
    }
}

fn covered(cache: &DnsCache, index: u32, rr: &dyn DnsRecordExt) -> bool {
    let name = rr.get_name();
    let entries = match rr.get_type() {
        RRType::PTR => cache.get_ptr(name),
        RRType::SRV => cache.get_srv(name),
        RRType::TXT => cache.get_txt(name),
        RRType::A | RRType::AAAA => cache.get_addr(name),
        _ => None,
    };
    entries.is_some_and(|records| {
        records.iter().any(|r| {
            r.src_intf.index == index && r.record.get_expire() >= rr.get_expire() && r.same_data(rr)
        })
    })
}

// Consult actual record ages. TTL-only updates need not emit ServiceResolved.
fn fresh(cache: &DnsCache, service: &str, target: IpAddr, index: u32, now: Instant) -> bool {
    let live = |r: &&DnsRecordIntf| {
        r.src_intf.index == index
            && !r.record.expires_soon(now)
            && !r.record.get_record().halflife_passed(now)
    };
    for ptr in cache.get_ptr(service).into_iter().flatten().filter(live) {
        let Some(ptr) = ptr.record.any().downcast_ref::<DnsPointer>() else {
            continue;
        };
        if !cache
            .get_txt(ptr.alias())
            .into_iter()
            .flatten()
            .any(|r| live(&r))
        {
            continue;
        }
        for srv in cache
            .get_srv(ptr.alias())
            .into_iter()
            .flatten()
            .filter(live)
        {
            let Some(srv) = srv.record.any().downcast_ref::<DnsSrv>() else {
                continue;
            };
            if cache
                .get_addr(srv.host())
                .into_iter()
                .flatten()
                .filter(live)
                .any(|r| {
                    r.record
                        .any()
                        .downcast_ref::<DnsAddress>()
                        .is_some_and(|a| a.ip() == target)
                })
            {
                return true;
            }
        }
    }
    false
}

/// Constrain every record before the ordinary response handler can update the
/// cache, process goodbyes or trigger name-conflict handling.
fn filter_answer(msg: &mut DnsIncoming, service: &str, peer: Option<IpAddr>) -> bool {
    if msg.num_questions() != 0
        && (msg.num_questions() != 1
            || !msg.questions().iter().any(|q| {
                q.is_class_in_or_any()
                    && q.entry_type() == RRType::PTR
                    && q.entry_name().eq_ignore_ascii_case(service)
            }))
    {
        return false;
    }
    msg.authorities_mut().clear();
    let records = || {
        msg.answers()
            .iter()
            .chain(msg.additionals())
            .filter(|rr| rr.get_class() == CLASS_IN && rr.get_record().get_ttl() > 1)
    };
    let primary = split_sub_domain(service).0;
    let mut instances = HashSet::new();
    for rr in records().filter(|rr| rr.get_type() == RRType::PTR && rr.get_name() == service) {
        if let Some(ptr) = rr.any().downcast_ref::<DnsPointer>() {
            let (label, suffix) = split_first_label(ptr.alias());
            if !label.is_empty() && suffix.strip_prefix('.') == Some(primary) {
                instances.insert(ptr.alias().to_owned());
            }
        }
    }
    if instances.is_empty() {
        return false;
    }
    let mut hosts = HashSet::new();
    let mut matched = HashSet::new();
    for rr in
        records().filter(|rr| rr.get_type() == RRType::SRV && instances.contains(rr.get_name()))
    {
        let Some(srv) = rr.any().downcast_ref::<DnsSrv>() else {
            continue;
        };
        if let Some(ip) = peer {
            if !records().any(|r| {
                r.get_name().eq_ignore_ascii_case(srv.host())
                    && r.any()
                        .downcast_ref::<DnsAddress>()
                        .is_some_and(|a| a.ip() == ip)
            }) {
                continue;
            }
            matched.insert(rr.get_name().to_owned());
        }
        hosts.insert(srv.host().to_ascii_lowercase());
    }
    if peer.is_some() {
        if matched.is_empty() {
            return false;
        }
        instances = matched;
    }
    let allowed = |rr: &DnsRecordBox| {
        if rr.get_class() != CLASS_IN || rr.get_record().get_ttl() <= 1 {
            return false;
        }
        match rr.get_type() {
            RRType::PTR => {
                rr.get_name() == service
                    && rr
                        .any()
                        .downcast_ref::<DnsPointer>()
                        .is_some_and(|p| instances.contains(p.alias()))
            }
            RRType::SRV => {
                instances.contains(rr.get_name())
                    && rr
                        .any()
                        .downcast_ref::<DnsSrv>()
                        .is_some_and(|s| hosts.contains(&s.host().to_ascii_lowercase()))
            }
            RRType::TXT => instances.contains(rr.get_name()),
            RRType::A | RRType::AAAA => {
                hosts.contains(&rr.get_name().to_ascii_lowercase())
                    && peer.map_or(true, |ip| {
                        rr.any()
                            .downcast_ref::<DnsAddress>()
                            .is_some_and(|a| a.ip().is_ipv4() != ip.is_ipv4() || a.ip() == ip)
                    })
            }
            _ => false,
        }
    };
    msg.answers_mut().retain(allowed);
    msg.additionals_mut().retain(allowed);
    true
}
