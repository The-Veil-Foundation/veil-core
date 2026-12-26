use super::*;

impl Engine {
    pub async fn watch_balancers(self: Rc<Self>) {
        self.probe_balancers().await;
        if !self.background {
            return;
        }
        let (weak, every, used) = (Rc::downgrade(&self), self.probe_every, self.balancer_wake.clone());
        drop(self);
        loop {
            if !balancer_due(&used, every, || weak.strong_count() > 0).await {
                break;
            }
            let Some(e) = weak.upgrade() else { break };
            if e.balancer_used.replace(false) {
                e.probe_balancers().await;
            }
        }
    }

    pub async fn probe_balancers(&self) {
        tokio::select! {
            biased;
            () = self.cancel_setup.notified() => {}
            () = self.probe_candidates() => {}
        }
    }

    async fn probe_candidates(&self) {
        let epoch = self.network_epoch.get();
        let mut probed = std::collections::HashSet::new();
        for (tag, list) in &self.candidates {
            let start = Instant::now();
            if !matches!(self.strategies.get(tag), Some(crate::balance::Strategy::LeastPing)) {
                let mut probes: Vec<_> = list
                    .iter()
                    .filter(|(t, _)| probed.insert(t.clone()))
                    .map(|(t, p)| {
                        let (t, p) = (t.clone(), p.clone());
                        Some(Box::pin(async move { (t, crate::ping::probe_observatory(&p, &self.probe_url).await) }))
                    })
                    .collect();
                std::future::poll_fn(|cx| {
                    use std::future::Future;
                    for slot in &mut probes {
                        if let Some(f) = slot
                            && let std::task::Poll::Ready((t, r)) = f.as_mut().poll(cx)
                        {
                            if self.network_epoch.get() == epoch {
                                let mut health = self.health.borrow_mut();
                                let h = health.entry(t).or_default();
                                match self.burst_window {
                                    Some(n) => h.observe_window(r, n),
                                    None => h.observe(r),
                                }
                            }
                            *slot = None;
                        }
                    }
                    if probes.iter().all(Option::is_none) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
                })
                .await;
                if self.network_epoch.get() != epoch {
                    return;
                }
                if self.strategies.get(tag).is_some_and(crate::balance::Strategy::measured) {
                    self.refresh_balance(tag);
                }
                self.udp_routes.borrow_mut().clear();
                continue;
            }
            let probes = list.iter().map(|(t, p)| {
                let p = p.clone();
                let t = t.clone();
                async move { crate::ping::probe_observatory(&p, &self.probe_url).await.map(|rtt| (t, p, rtt)).ok_or(()) }
            });
            let first = first_ok(probes).await;
            if self.network_epoch.get() != epoch {
                return;
            }
            match first {
                Some(Ok((t, p, rtt))) => {
                    tracing::info!("balancer {tag}: {t} ({rtt:?}, {:?} total)", start.elapsed());
                    self.balancers.borrow_mut().insert(tag.clone(), Out::Proxy(p));
                    self.health.borrow_mut().entry(t).or_default().observe(Some(rtt));
                    self.udp_routes.borrow_mut().clear();
                }
                _ => tracing::info!("balancer {tag}: no candidate answered"),
            }
        }
    }

    fn usable<'a, T>(&self, tag: &str, all: &'a [(String, T)], dead: impl Fn(&str) -> bool) -> Option<Vec<&'a (String, T)>> {
        let mut list: Vec<_> = all.iter().filter(|(t, _)| !dead(t)).collect();
        if list.is_empty() {
            if self.fallbacks.contains_key(tag) {
                return None;
            }
            list = all.iter().collect();
        }
        (!list.is_empty()).then_some(list)
    }

    pub(super) fn balance_choice(&self, tag: &str) -> Option<(String, Out)> {
        if !self.balancer_used.replace(true) {
            self.balancer_wake.notify_one();
        }
        let measured = self.strategies.get(tag).is_some_and(crate::balance::Strategy::measured);
        if measured && !self.health.borrow().is_empty() {
            self.refresh_balance(tag);
        }
        let choices = self.choices.borrow();
        let h = self.health.borrow();
        let dead = |t: &str| h.get(t).is_some_and(|h| h.fresh() && !h.alive);
        if measured && choices.get(tag).is_none_or(Vec::is_empty) {
            let list = self.usable(tag, self.candidates.get(tag)?, dead)?;
            let pick = if matches!(self.strategies.get(tag), Some(crate::balance::Strategy::Fallback)) { 0 } else { crate::balance::random(list.len()) };
            let (t, p) = list[pick];
            return Some((t.clone(), Out::Proxy(p.clone())));
        }
        let list = self.usable(tag, choices.get(tag)?, dead)?;
        let index = if matches!(self.strategies.get(tag), Some(crate::balance::Strategy::RoundRobin)) {
            let mut rr = self.round_robin.borrow_mut();
            let i = rr.entry(tag.to_string()).or_default();
            let n = *i % list.len();
            *i = (n + 1) % list.len();
            n
        } else {
            crate::balance::random(list.len())
        };
        Some((*list[index]).clone())
    }

    fn refresh_balance(&self, tag: &str) {
        let (Some(strategy), Some(list)) = (self.strategies.get(tag), self.candidates.get(tag)) else { return };
        let h = self.health.borrow();
        let nodes: Vec<_> = list.iter().map(|(t, _)| (t.as_str(), h.get(t).cloned().unwrap_or_default())).collect();
        let selected = strategy.select(&nodes);
        drop(h);
        let choices: Vec<_> = selected.into_iter().map(|i| (list[i].0.clone(), Out::Proxy(list[i].1.clone()))).collect();
        self.balancers.borrow_mut().remove(tag);
        self.choices.borrow_mut().insert(tag.to_string(), choices);
    }

    pub(super) fn observe_proxy(&self, proxy: &Rc<Proxy>, rtt: Option<Duration>, epoch: u64) {
        if epoch != self.network_epoch.get() {
            return;
        }
        let Some((tag, _)) = self.outs.iter().find(|(_, out)| matches!(out, Out::Proxy(p) if Rc::ptr_eq(p, proxy))) else { return };
        self.health.borrow_mut().entry(tag.clone()).or_default().transport(rtt);
        for (b, list) in &self.candidates {
            if list.iter().any(|(t, _)| t == tag) && self.strategies.get(b).is_some_and(crate::balance::Strategy::measured) {
                self.refresh_balance(b);
            }
        }
    }

    pub(super) async fn failover(
        &self,
        tag: &str,
        failed: &Rc<Proxy>,
        dest: Address,
        port: u16,
        err: Error,
        pending: Option<&std::cell::Cell<Option<Rc<Proxy>>>>,
    ) -> Result<crate::BoxStream, Error> {
        let Some(list) = self.candidates.get(tag) else { return Err(err) };
        for (t, p) in list {
            if Rc::ptr_eq(p, failed) {
                continue;
            }
            let current = match self.balancers.borrow().get(tag) {
                Some(Out::Proxy(c)) if !Rc::ptr_eq(c, failed) => Some(c.clone()),
                _ => None,
            };
            let p = current.as_ref().unwrap_or(p);
            let (started, epoch) = (Instant::now(), self.network_epoch.get());
            let r = self.dial(p, dest.clone(), port, pending).await;
            if !r.as_ref().err().is_some_and(dial_held) {
                self.observe_proxy(p, r.as_ref().ok().map(|_| started.elapsed()), epoch);
            }
            if let Ok(s) = r {
                if current.is_none() {
                    tracing::info!("balancer {tag}: {t} (previous failed: {err})");
                    self.balancers.borrow_mut().insert(tag.to_string(), Out::Proxy(p.clone()));
                    self.udp_routes.borrow_mut().clear();
                }
                return Ok(s);
            }
            if current.is_some() {
                break;
            }
        }
        Err(err)
    }

    pub fn has_balancers(&self) -> bool {
        self.candidates.values().any(|l| !l.is_empty())
    }
}
