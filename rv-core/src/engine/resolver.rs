use super::*;
use tokio::sync::broadcast;

#[derive(Clone)]
pub(super) enum Answer {
    Addresses(Vec<IpAddr>, u32),
    Empty(u8),
    Timeout,
}

pub(super) type Lookups = HashMap<String, Option<broadcast::Sender<Answer>>>;

struct Lookup<'a> {
    engine: &'a Engine,
    key: &'a str,
    epoch: u64,
}

impl Drop for Lookup<'_> {
    fn drop(&mut self) {
        if self.engine.network_epoch.get() == self.epoch {
            self.engine.lookups.borrow_mut().remove(self.key);
        }
    }
}

impl Engine {
    pub fn dns_route(&self, query: &[u8]) -> DnsTarget {
        let q = crate::dns::question(query);
        let qname = q.as_ref().map(|q| q.name.as_str());
        let i = self.dns_pick(qname, true);
        if let Some(q) = &q
            && let Some(reply) = self.dns_answer(query, q, i)
        {
            return DnsTarget::Reply(reply);
        }
        if let Some(q) = &q {
            let non_ip = q.qtype != crate::dns::TYPE_A && q.qtype != crate::dns::TYPE_AAAA;
            if (non_ip && self.dns_reject_non_ip) || self.dns_block_types.contains(&q.qtype) {
                return DnsTarget::Reply(crate::dns::rcode(query, q, 5));
            }
            if let Some(Hosted::Alias(name)) = self.hosted(&q.name) {
                return DnsTarget::Lookup(name);
            }
            if !non_ip && self.dns.iter().any(|s| s.expected.is_some() || s.unexpected.is_some()) {
                return DnsTarget::Lookup(q.name.clone());
            }
        }
        let order: Vec<_> = self
            .dns_order(qname, false)
            .into_iter()
            .filter(|i| q.as_ref().is_none_or(|q| family_allowed(self.dns[*i].families, q.qtype)))
            .collect();
        if order.is_empty()
            && let Some(q) = &q
        {
            return DnsTarget::Reply(crate::dns::answer(query, q, &[], 10));
        }
        DnsTarget::Servers(order.into_iter().map(|i| (self.dns_hop(i), self.dns[i].timeout)).collect())
    }

    fn dns_hop(&self, i: usize) -> DnsHop {
        match &self.dns[i].up {
            Upstream::System => DnsHop::Direct(self.system_server()),
            Upstream::Udp(a) if matches!(self.dns_out(i), Out::Direct) => DnsHop::Direct(*a),
            _ => DnsHop::Stream(i),
        }
    }

    fn dns_pick(&self, qname: Option<&str>, fake: bool) -> usize {
        self.dns_order(qname, fake).first().copied().unwrap_or(self.dns.len() - 1)
    }

    pub(super) fn tailnet_dns(&self, name: &str) -> Option<usize> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if name != "ts.net" && !name.ends_with(".ts.net") {
            return None;
        }
        let ctx = dns_ctx(&name);
        let Decision::Outbound(tag) = self.user_router.route(&ctx) else { return None };
        self.dns.iter().position(|s| s.outbound.as_deref() == Some(tag.as_str()))
    }

    pub(super) fn dns_order(&self, qname: Option<&str>, fake: bool) -> Vec<usize> {
        if let Some(i) = qname.and_then(|name| self.tailnet_dns(name)) {
            return vec![i];
        }
        let ok = |s: &DnsServer| fake || s.up != Upstream::Fake;
        let mut out = Vec::new();
        let mut taken = vec![false; self.dns.len()];
        let matched = |s: &DnsServer| qname.is_some_and(|q| s.domains.as_ref().is_some_and(|d| d.domain_goes_to(q, "dns")));
        for (i, s) in self.dns.iter().enumerate() {
            if ok(s) && matched(s) {
                out.push(i);
                taken[i] = true;
                if s.final_query {
                    return out;
                }
            }
        }
        if !(self.no_fallback || self.no_fallback_if_match && !out.is_empty()) {
            for (i, s) in self.dns.iter().enumerate() {
                if ok(s) && !s.skip_fallback && !taken[i] {
                    out.push(i);
                    if s.final_query {
                        return out;
                    }
                }
            }
        }
        if out.is_empty() {
            out.extend(self.dns.iter().position(ok).or(Some(self.dns.len() - 1)));
        }
        out
    }

    pub(super) fn system_server(&self) -> SocketAddr {
        self.system_dns
            .lock()
            .ok()
            .and_then(|v| v.iter().copied().find(|a| !self.ipv4_only || a.is_ipv4()))
            .unwrap_or_else(|| DEFAULT_DNS.parse().unwrap())
    }

    pub(super) fn is_fake(&self, ip: IpAddr) -> bool {
        crate::dns::fake::is_fake(ip)
            && (self.fake_all || self.dns.iter().any(|s| s.up == Upstream::Fake) || crate::dns::fake::name_for(ip).is_some())
    }

    pub(super) fn fake_for(&self, name: &str, i: usize) -> bool {
        if self.tailnet_dns(name).is_some() {
            return false;
        }
        if !crate::dns::fake::valid(name) {
            return false;
        }
        if self.dns[i].up == Upstream::Fake {
            return true;
        }
        if !self.fake_all {
            return false;
        }
        let ctx = dns_ctx(name);
        matches!(self.route(&ctx), Out::Proxy(_))
    }

    fn goes_direct(&self, name: &str) -> bool {
        let ctx = dns_ctx(name);
        matches!(self.route(&ctx), Out::Direct)
    }

    pub async fn resolve_host(&self, name: &str) -> io::Result<IpAddr> {
        self.resolve_real(name).await
    }

    pub(super) async fn resolve_real(&self, name: &str) -> io::Result<IpAddr> {
        self.resolve_addresses(name).await?.into_iter().next().ok_or_else(|| io::Error::other("dns: empty response"))
    }

    pub(super) async fn resolve_addresses(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        if self.ipv4_only {
            return self.resolve_query(name, crate::dns::TYPE_A).await;
        }
        let mut v4 = Box::pin(self.resolve_query(name, crate::dns::TYPE_A));
        let mut v6 = Box::pin(self.resolve_query(name, crate::dns::TYPE_AAAA));
        let (v4, v6) = tokio::select! {
            r = &mut v4 => {
                let v6 = if r.as_ref().is_ok_and(|ips| !ips.is_empty()) {
                    tokio::time::timeout(AAAA_GRACE, &mut v6).await.unwrap_or_else(|_| Ok(Vec::new()))
                } else {
                    v6.await
                };
                (r, v6)
            }
            r = &mut v6 => (v4.await, r),
        };
        let ips: Vec<_> = v4.unwrap_or_default().into_iter().chain(v6.unwrap_or_default()).collect();
        if ips.is_empty() { Err(io::Error::other(format!("dns: {name} did not resolve"))) } else { Ok(ips) }
    }

    pub async fn dns_lookup(&self, query: &[u8], name: &str) -> Option<Vec<u8>> {
        let q = crate::dns::question(query)?;
        let (ips, ttl) = match self.resolve_query_ttl(name, q.qtype).await {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(c) = e.get_ref().and_then(|e| e.downcast_ref::<DnsRcode>()) {
                    return Some(crate::dns::rcode(query, &q, c.0));
                }
                (Vec::new(), 0)
            }
            Err(_) => return None,
        };
        Some(crate::dns::answer(query, &q, &ips, ttl))
    }

    pub(super) async fn resolve_query(&self, name: &str, qtype: u16) -> io::Result<Vec<IpAddr>> {
        self.resolve_query_ttl(name, qtype).await.map(|(ips, _)| ips)
    }

    pub(super) async fn resolve_query_ttl(&self, name: &str, qtype: u16) -> io::Result<(Vec<IpAddr>, u32)> {
        if !family_allowed(self.dns_families, qtype) {
            return Ok((Vec::new(), 0));
        }
        let mut name = name.strip_suffix('.').unwrap_or(name).to_string();
        match self.hosted(&name) {
            Some(Hosted::Ips(ips)) => {
                return Ok((ips.into_iter().filter(|ip| ip.is_ipv4() == (qtype == crate::dns::TYPE_A)).collect(), 10));
            }
            Some(Hosted::Rcode(_)) => return Ok((Vec::new(), 0)),
            Some(Hosted::Alias(alias)) => name = alias,
            None => {}
        }
        if !crate::dns::fits_query(&name) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "dns: name does not fit a query"));
        }
        let key = format!("{qtype}:{name}");
        let answer = loop {
            let epoch = self.network_epoch.get();
            if !self.no_cache
                && let Some((ips, until)) = self.real.borrow().get(&key)
                && Instant::now() < *until
            {
                return Ok((ips.clone(), until.saturating_duration_since(Instant::now()).as_secs() as u32));
            }
            let waiter = self.lookups.borrow_mut().get_mut(&key).map(|slot| {
                slot.get_or_insert_with(|| broadcast::channel(1).0).subscribe()
            });
            if let Some(mut waiter) = waiter {
                if let Ok(result) = waiter.recv().await
                    && epoch == self.network_epoch.get()
                {
                    break result;
                }
                continue;
            }

            self.lookups.borrow_mut().insert(key.clone(), None);
            let lookup = Lookup { engine: self, key: &key, epoch };
            let answer = self.query_upstream(&name, qtype).await;
            if epoch == self.network_epoch.get()
                && let Some(Some(sender)) = self.lookups.borrow().get(&key)
            {
                let _ = sender.send(answer.clone());
            }
            drop(lookup);
            if let Answer::Addresses(ips, ttl) = &answer
                && !self.no_cache && *ttl > 0
            {
                self.cache_real(epoch, key, ips, *ttl);
            }
            break answer;
        };
        match answer {
            Answer::Addresses(ips, ttl) => Ok((ips, ttl)),
            Answer::Empty(code) if code != 0 => Err(io::Error::new(io::ErrorKind::NotFound, DnsRcode(code))),
            Answer::Empty(_) => Err(io::Error::new(io::ErrorKind::NotFound, format!("dns: {name} did not resolve"))),
            Answer::Timeout => Err(io::Error::new(io::ErrorKind::TimedOut, format!("dns: {name} did not resolve"))),
        }
    }

    async fn query_upstream(&self, name: &str, qtype: u16) -> Answer {
        let query = crate::dns::query_for(name, qtype);
        let order: Vec<usize> =
            self.dns_order(Some(name), false).into_iter().filter(|i| family_allowed(self.dns[*i].families, qtype)).collect();
        let proxied: Vec<bool> = order.iter().map(|&i| matches!(self.dns_out(i), Out::Proxy(_))).collect();
        let query = &query;
        let attempt = |k: usize| -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<u8>>> + '_>> {
            let i = order[k];
            Box::pin(async move {
                match self.dns_hop(i) {
                    DnsHop::Direct(a) => tokio::time::timeout(self.dns[i].timeout, self.dns_direct(a, query)).await.ok().flatten(),
                    DnsHop::Stream(i) => self.dns_exchange(i, query).await,
                }
            })
        };
        let mut pending: PendingDns<'_> = Vec::new();
        let mut next = 0;
        let mut hedge_at = tokio::time::Instant::now();
        let mut fallback: Option<(usize, Vec<u8>)> = None;
        let mut fallback_at = None;
        let (mut ips, mut ttl) = (Vec::new(), 0);
        loop {
            if pending.is_empty() {
                if next >= order.len() {
                    break;
                }
                pending.push((next, attempt(next)));
                hedge_at = tokio::time::Instant::now() + DNS_HEDGE;
                next += 1;
            }
            let hedge = next < order.len() && pending.iter().all(|(k, _)| proxied[*k] == proxied[next]);
            let give_up = dns_give_up(fallback_at, next >= order.len(), pending.iter().map(|(k, _)| *k), hedge_at);
            let sleep = tokio::time::sleep_until(give_up.unwrap_or(hedge_at));
            tokio::pin!(sleep);
            let ev = std::future::poll_fn(|cx| {
                for (j, (_, f)) in pending.iter_mut().enumerate() {
                    if let std::task::Poll::Ready(r) = f.as_mut().poll(cx) {
                        return std::task::Poll::Ready(Some((j, r)));
                    }
                }
                if (hedge || give_up.is_some()) && sleep.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(None);
                }
                std::task::Poll::Pending
            })
            .await;
            let Some((j, reply)) = ev else {
                if give_up.is_some() {
                    break;
                }
                pending.push((next, attempt(next)));
                hedge_at = tokio::time::Instant::now() + DNS_HEDGE;
                next += 1;
                continue;
            };
            let (k, _) = pending.swap_remove(j);
            let Some(reply) = reply else { continue };
            let i = order[k];
            let mut got: Vec<IpAddr> =
                crate::dns::addresses(&reply).into_iter().filter(|ip| ip.is_ipv4() == (qtype == crate::dns::TYPE_A)).collect();
            if let Some(f) = &self.dns[i].expected {
                f.apply(&mut got, false);
            }
            if let Some(f) = &self.dns[i].unexpected {
                f.apply(&mut got, true);
            }
            got.truncate(DNS_ADDRS_MAX);
            if !got.is_empty() {
                ttl = crate::dns::answer_ttl(&reply);
                ips = got;
                break;
            }
            if fallback.as_ref().is_none_or(|(f, _)| k < *f) {
                fallback = Some((k, reply));
            }
            fallback_at.get_or_insert_with(|| (tokio::time::Instant::now(), next));
        }
        drop(pending);
        if !ips.is_empty() {
            Answer::Addresses(ips, ttl.min(REAL_TTL_MAX))
        } else if let Some((_, reply)) = fallback {
            Answer::Empty(reply.get(3).map_or(0, |v| v & 15))
        } else {
            Answer::Timeout
        }
    }

    fn hosted(&self, name: &str) -> Option<Hosted> {
        let mut name = name.to_ascii_lowercase();
        for depth in 0..=5 {
            let mut ips = Vec::new();
            let mut alias = None;
            let mut found = false;
            for (_, h) in self.hosts.iter().filter(|(r, _)| r.domain_goes_to(&name, "hosts")) {
                found = true;
                match h {
                    Hosted::Ips(v) => ips.extend_from_slice(v),
                    Hosted::Rcode(c) => return Some(Hosted::Rcode(*c)),
                    Hosted::Alias(a) => alias = Some(a.clone()),
                }
            }
            if !ips.is_empty() {
                ips.sort();
                ips.dedup();
                return Some(Hosted::Ips(ips));
            }
            if let Some(a) = alias {
                if depth < 5 {
                    name = a;
                    continue;
                } else {
                    return Some(Hosted::Alias(a));
                }
            }
            return if found {
                Some(Hosted::Ips(ips))
            } else if depth > 0 {
                Some(Hosted::Alias(name))
            } else {
                None
            };
        }
        None
    }

    fn dns_answer(&self, query: &[u8], q: &crate::dns::Question, server: usize) -> Option<Vec<u8>> {
        use crate::dns::{TYPE_A, TYPE_AAAA};
        if q.qtype != TYPE_A && q.qtype != TYPE_AAAA {
            return None;
        }
        if !family_allowed(self.dns_families, q.qtype) {
            return Some(crate::dns::answer(query, q, &[], 10));
        }
        let fixed = self.hosted(&q.name);
        let want_v4 = q.qtype == TYPE_A;
        match fixed {
            Some(Hosted::Rcode(code)) => Some(crate::dns::rcode(query, q, code)),
            Some(Hosted::Ips(ips)) => {
                let ips: Vec<IpAddr> = ips.iter().copied().filter(|i| i.is_ipv4() == want_v4).collect();
                Some(crate::dns::answer(query, q, &ips, 10))
            }
            Some(Hosted::Alias(_)) => None,
            None if !want_v4 && self.fake_for(&q.name, server) => Some(crate::dns::answer(query, q, &[], 300)),
            None if !want_v4 && !rv_net::direct_v6() && self.goes_direct(&q.name) => Some(crate::dns::answer(query, q, &[], 10)),
            None if self.fake_for(&q.name, server) => {
                let ip = crate::dns::fake::ip_for(&q.name);
                tracing::debug!(target: "rv::dns", "{} fake={ip}", q.name);
                Some(crate::dns::answer(query, q, &[ip.into()], crate::dns::fake::TTL))
            }
            None => None,
        }
    }

    pub fn dns_cache(&self) -> bool {
        !self.no_cache
    }

    pub(super) fn dns_out(&self, i: usize) -> Out {
        let s = &self.dns[i];
        if let Some(tag) = &s.outbound {
            return self.outs.get(tag).cloned().unwrap_or(Out::Block);
        }
        if s.local {
            return Out::Direct;
        }
        let (host, port) = s.up.endpoint();
        let ip = host.parse::<IpAddr>().ok();
        let ctx = RouteCtx {
            domain: ip.is_none().then_some(host.as_str()),
            ip,
            port,
            source_port: None,
            network: if matches!(s.up, Upstream::Udp(_)) { Network::Udp } else { Network::Tcp },
            protocol: None,
            inbound_tag: None,
            process: None,
        };
        self.route(&ctx)
    }

    pub fn dns_pinned(&self, i: usize) -> bool {
        self.dns.get(i).is_some_and(|s| s.outbound.is_some())
    }

    pub fn dns_label(&self, i: usize) -> String {
        self.dns.get(i).map(|s| s.up.to_string()).unwrap_or_default()
    }

    pub async fn dns_stream(&self, i: usize) -> io::Result<BoxStream> {
        let s = self.dns.get(i).ok_or_else(|| io::Error::other("no such dns server"))?;
        let (host, port) = s.up.endpoint();
        if let Upstream::Quic { .. } = s.up {
            return crate::dns::doq(&host, port, self.protect.as_ref(), self.ipv4_only).await;
        }
        let io: BoxStream = match self.dns_out(i) {
            Out::Proxy(p) => {
                let dest = match host.parse::<IpAddr>() {
                    Ok(ip) => Address::from_ip(ip),
                    Err(_) if self.ipv4_only => {
                        let ips = rv_net::resolve_protected(&host, self.protect.as_ref()).await?;
                        Address::from_ip(
                            rv_net::Family::V4 { force: true }
                                .pick(ips)?
                                .into_iter()
                                .next()
                                .ok_or_else(|| io::Error::other("dns: no IPv4 address"))?,
                        )
                    }
                    Err(_) => Address::Domain(host.clone()),
                };
                self.dial(&p, dest, port, None).await.map_err(io::Error::other)?
            }
            Out::Direct => Box::new(rv_net::dial_tcp(&host, port, &self.direct_dial).await?),
            Out::Block => return Err(io::Error::new(io::ErrorKind::PermissionDenied, "dns: route blocked")),
        };
        match &s.up {
            Upstream::Https { path, .. } => crate::dns::doh(io, &host, port, path).await,
            Upstream::Tls { .. } => crate::dns::dot(io, &host).await,
            _ => Ok(io),
        }
    }

    async fn dns_exchange(&self, i: usize, query: &[u8]) -> Option<Vec<u8>> {
        let timeout = self.dns[i].timeout;
        tokio::time::timeout(timeout, async {
            let mut s = self.dns_stream(i).await?;
            let mut frame = (query.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(query);
            s.write_all(&frame).await?;
            s.flush().await?;
            let mut len = [0u8; 2];
            s.read_exact(&mut len).await?;
            let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut r).await?;
            io::Result::Ok(r)
        })
        .await
        .ok()
        .and_then(Result::ok)
    }

    pub async fn dns_direct(&self, server: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
        if self.ipv4_only && server.is_ipv6() {
            return None;
        }
        let sock = rv_net::udp_socket(server.is_ipv6(), self.protect.as_ref()).ok()?;
        sock.connect(server).await.ok()?;
        sock.send(msg).await.ok()?;
        let mut buf = vec![0u8; 4096];
        let n = sock.recv(&mut buf).await.ok()?;
        buf.truncate(n);
        if buf.len() > 2
            && buf[2] & 0x02 != 0
            && let Some(full) = self.dns_direct_tcp(server, msg).await
        {
            return Some(full);
        }
        Some(buf)
    }

    async fn dns_direct_tcp(&self, server: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
        let mut s = rv_net::dial_tcp_resolved(vec![server.ip()], server.port(), &self.direct_dial).await.ok()?;
        let mut frame = (msg.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(msg);
        s.write_all(&frame).await.ok()?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await.ok()?;
        let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut r).await.ok()?;
        Some(r)
    }
}
