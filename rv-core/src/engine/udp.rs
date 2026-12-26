use super::*;

const UDP_ROUTES_MAX: usize = 1024;

fn prune_udp<K: Copy + Eq + std::hash::Hash, V>(cache: &mut HashMap<K, (V, Instant)>, now: Instant, ttl: Duration, limit: usize) {
    cache.retain(|_, (_, at)| now - *at < ttl);
    if cache.len() < limit {
        return;
    }
    let mut ages: Vec<_> = cache.iter().map(|(&key, (_, at))| (key, *at)).collect();
    let count = (limit / 8).max(1);
    ages.select_nth_unstable_by_key(count - 1, |(_, at)| *at);
    for (key, _) in ages.into_iter().take(count) {
        cache.remove(&key);
    }
}

impl Engine {
    pub(super) fn udp_process(&self, src: Option<SocketAddr>, dst: SocketAddr) -> Option<String> {
        let key = src.filter(|_| self.owner.is_some())?;
        let now = Instant::now();
        if let Some((p, at)) = self.udp_owners.borrow().get(&key)
            && now - *at < UDP_OWNER_TTL
        {
            return p.clone();
        }
        let p = self.process(false, src, dst);
        let mut owners = self.udp_owners.borrow_mut();
        if owners.len() >= self.udp_owners_sweep.get() {
            prune_udp(&mut owners, now, UDP_OWNER_TTL, UDP_OWNERS_MAX);
            self.udp_owners_sweep.set((2 * owners.len()).clamp(UDP_SWEEP_MIN, UDP_OWNERS_MAX));
        }
        owners.insert(key, (p.clone(), now));
        p
    }

    pub fn udp_allowed(&self, dst: SocketAddr) -> bool {
        self.udp_route(None, dst).is_some()
    }

    pub fn udp_route(&self, src: Option<SocketAddr>, dst: SocketAddr) -> Option<u64> {
        if self.ipv4_only && dst.is_ipv6() {
            return None;
        }
        let now = Instant::now();
        if let Some((r, at)) = self.udp_routes.borrow_mut().get_mut(&(src, dst))
            && now - *at < UDP_ROUTE_TTL
        {
            *at = now;
            return *r;
        }
        let r = self.udp_route_uncached(src, dst);
        let mut routes = self.udp_routes.borrow_mut();
        if routes.len() >= UDP_ROUTES_MAX {
            prune_udp(&mut routes, now, UDP_ROUTE_TTL, UDP_ROUTES_MAX);
        }
        routes.insert((src, dst), (r, now));
        r
    }

    fn udp_route_uncached(&self, src: Option<SocketAddr>, dst: SocketAddr) -> Option<u64> {
        let fake = self.is_fake(dst.ip());
        let name = fake.then(|| crate::dns::fake::name_for(dst.ip())).flatten();
        let process = self.udp_process(src, dst);
        if process.as_deref() == Some(OUTSIDE_APP) {
            return None;
        }
        let mut ctx = udp_ctx(src, dst, fake, process.as_deref());
        ctx.domain = name.as_deref();
        let class = match self.route(&ctx) {
            Out::Proxy(p) if dst.port() == 443 && self.no_udp443.contains(&Rc::as_ptr(&p)) => return None,
            Out::Proxy(p) if p.udp_allowed(dst.port()) => Rc::as_ptr(&p) as u64,
            Out::Proxy(_) | Out::Block => return None,
            Out::Direct => 1,
        };
        Some(match dst.ip() {
            std::net::IpAddr::V4(a) if fake => (1 << 63) | u64::from(u32::from(a)),
            _ => class,
        })
    }

    pub(super) fn udp_session_out(&self, src: Option<SocketAddr>, dst: SocketAddr, process: Option<&str>) -> (Out, Trace) {
        let (out, mut trace) = self.route_tagged(&udp_ctx(src, dst, false, process));
        let Some(class) = self.udp_routes.borrow().get(&(src, dst)).and_then(|(r, _)| *r) else { return (out, trace) };
        if udp_class(&out) == Some(class) {
            return (out, trace);
        }
        match self.outs.iter().find(|(_, o)| udp_class(o) == Some(class)) {
            Some((tag, o)) => {
                trace.last = Some(tag.clone());
                (o.clone(), trace)
            }
            None => (out, trace),
        }
    }

    pub async fn udp(&self, rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>, reply: &dyn Fn(SocketAddr, &[u8])) -> Result<(), Error> {
        self.udp_from(None, rx, reply).await
    }

    pub async fn udp_from(
        &self,
        src: Option<SocketAddr>,
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
    ) -> Result<(), Error> {
        let Some(first) = rx.recv().await else {
            return Ok(());
        };
        let t0 = Instant::now();
        let dst = first.0;
        if self.ipv4_only && dst.is_ipv6() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "IPv6 is disabled").into());
        }
        let process = self.udp_process(src, dst);
        if process.as_deref() == Some(OUTSIDE_APP) {
            tracing::debug!(target: "rv::conn", "drop udp {dst}: app outside the vpn");
            return Ok(());
        }
        if self.is_fake(dst.ip()) {
            return self.udp_fake(first, rx, reply, process.as_deref(), src).await;
        }
        let (out, trace) = self.udp_session_out(src, dst, process.as_deref());
        let served = main_proxy(&out, trace.last.as_deref()).then(|| std::cell::Cell::new(false));
        let counted = crate::traffic::open(process.as_deref().unwrap_or_default(), &dst.ip().to_string(), target(&out, &trace));
        counted.fetch_add(first.1.len() as u64, Relaxed);
        let seen = |from: SocketAddr, data: &[u8]| {
            counted.fetch_add(data.len() as u64, Relaxed);
            if let Some(s) = &served {
                s.set(true);
            }
            reply(from, data)
        };
        let via = trace.path;
        let r = match out {
            Out::Block => Ok(()),
            Out::Proxy(p) => p.udp_session_from(src, first, rx, &seen).await,
            Out::Direct => direct_udp(first, rx, reply, self.protect.as_ref()).await.map_err(Error::Io),
        };
        if r.is_err() {
            self.udp_routes.borrow_mut().remove(&(src, dst));
        }
        if let Some(s) = served {
            note_served(s.get());
        }
        tracing::debug!(
            target: "rv::conn",
            "udp {dst} via={via} ms={} err={}",
            t0.elapsed().as_millis(),
            r.as_ref().err().map(ToString::to_string).unwrap_or_default(),
        );
        r
    }

    async fn udp_fake(
        &self,
        first: (SocketAddr, Vec<u8>),
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
        process: Option<&str>,
        source: Option<SocketAddr>,
    ) -> Result<(), Error> {
        let t0 = Instant::now();
        let fake = first.0;
        let name =
            crate::dns::fake::name_for(fake.ip()).ok_or_else(|| Error::Io(io::Error::other(format!("fakedns: unknown address {fake}"))))?;
        let mut ctx = udp_ctx(source, fake, true, process);
        ctx.domain = Some(&name);
        let (out, trace) = Box::pin(self.route_async(&ctx)).await;
        let counted = crate::traffic::open(process.unwrap_or_default(), &name, target(&out, &trace));
        counted.fetch_add(first.1.len() as u64, Relaxed);
        let via = trace.path;
        if matches!(out, Out::Block) {
            return Ok(());
        }
        let real = self.resolve_real(&name).await?;
        let to_real = |d: SocketAddr| if d.ip() == fake.ip() { SocketAddr::new(real, d.port()) } else { d };
        let served = main_proxy(&out, trace.last.as_deref()).then(|| std::cell::Cell::new(false));
        let back = |from: SocketAddr, data: &[u8]| {
            counted.fetch_add(data.len() as u64, Relaxed);
            if let Some(s) = &served {
                s.set(true);
            }
            reply(if from.ip() == real { SocketAddr::new(fake.ip(), from.port()) } else { from }, data)
        };
        let (tx, mut inner) = mpsc::channel(64);
        let forward = async {
            while let Some((d, data)) = rx.recv().await {
                if tx.send((to_real(d), data)).await.is_err() {
                    break;
                }
            }
        };
        let first = (to_real(first.0), first.1);
        let session = async {
            match out {
                Out::Proxy(p) => p.udp_session_from(source, first, &mut inner, &back).await,
                _ => direct_udp(first, &mut inner, &back, self.protect.as_ref()).await.map_err(Error::Io),
            }
        };
        let r = tokio::select! {
            r = session => r,
            _ = forward => Ok(()),
        };
        if let Some(s) = served {
            note_served(s.get());
        }
        tracing::debug!(
            target: "rv::conn",
            "udp {fake} host={name} real={real} via={via} ms={} err={}",
            t0.elapsed().as_millis(),
            r.as_ref().err().map(ToString::to_string).unwrap_or_default(),
        );
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_entries_make_room_without_evicting_live_owners() {
        let now = Instant::now();
        let mut owners = HashMap::from([(1, ("old", now - UDP_OWNER_TTL)), (2, ("current", now))]);
        prune_udp(&mut owners, now, UDP_OWNER_TTL, 2);
        assert_eq!(owners, HashMap::from([(2, ("current", now))]));
    }

    #[test]
    fn full_cache_keeps_recent_entries_even_with_tied_timestamps() {
        let now = Instant::now();
        for (limit, ttl) in [(UDP_ROUTES_MAX, UDP_ROUTE_TTL), (UDP_OWNERS_MAX, UDP_OWNER_TTL)] {
            let mut cache: HashMap<_, _> = (0..limit).map(|key| (key, ((), now - ttl / 2))).collect();
            cache.insert(0, ((), now));
            prune_udp(&mut cache, now, ttl, limit);
            assert!(cache.contains_key(&0));
            assert_eq!(cache.len(), limit - limit / 8);
        }
    }
}
