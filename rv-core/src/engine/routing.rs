use super::*;

impl Engine {
    pub fn route(&self, ctx: &RouteCtx<'_>) -> Out {
        self.resolve(ctx, None)
    }

    pub(super) fn route_tagged(&self, ctx: &RouteCtx<'_>) -> (Out, Trace) {
        let mut t = Trace::default();
        let out = self.resolve(ctx, Some(&mut t));
        (out, t)
    }

    fn resolve(&self, ctx: &RouteCtx<'_>, mut trace: Option<&mut Trace>) -> Out {
        self.resolve_with_ips(ctx, &[], trace.take())
    }

    fn resolve_with_ips(&self, ctx: &RouteCtx<'_>, ips: &[IpAddr], mut trace: Option<&mut Trace>) -> Out {
        if self.ipv4_only && ctx.ip.is_some_and(|ip| ip.is_ipv6()) {
            return Out::Block;
        }
        use std::fmt::Write;
        let note = |t: &mut Option<&mut Trace>, args: std::fmt::Arguments| {
            if let Some(t) = t.as_deref_mut() {
                let _ = t.path.write_fmt(args);
            }
        };
        let finish = |t: &mut Option<&mut Trace>, balancer: Option<&str>, last: Option<&str>| {
            if let Some(t) = t.as_deref_mut() {
                t.balancer = balancer.map(str::to_string);
                t.last = last.map(str::to_string);
            }
        };
        let mut ctx = ctx.clone();
        for _ in 0..4 {
            let tag = match self.router.route_resolved(&ctx, ips) {
                Decision::Outbound(t) if !self.outs.contains_key(&t) && self.strategies.contains_key(&t) => {
                    if let Some((tag, out)) = self.balance_choice(&t) {
                        note(&mut trace, format_args!("balancer:{t}"));
                        finish(&mut trace, Some(&t), Some(&tag));
                        return out;
                    }
                    note(&mut trace, format_args!("balancer:{t}"));
                    finish(&mut trace, Some(&t), Some(&self.default_tag));
                    return self.default.clone();
                }
                Decision::Outbound(t) => t,
                Decision::Balancer(t) => {
                    if let Some((tag, out)) = self.balance_choice(&t) {
                        note(&mut trace, format_args!("balancer:{t}"));
                        finish(&mut trace, Some(&t), Some(&tag));
                        return out;
                    }
                    match self.fallbacks.get(&t) {
                        Some(f) => {
                            note(&mut trace, format_args!("balancer:{t}>"));
                            f.clone()
                        }
                        None => {
                            note(&mut trace, format_args!("balancer:{t}"));
                            finish(&mut trace, Some(&t), Some(&self.default_tag));
                            return self.default.clone();
                        }
                    }
                }
                Decision::Default => {
                    note(&mut trace, format_args!("default"));
                    finish(&mut trace, None, Some(&self.default_tag));
                    return self.default.clone();
                }
            };
            if let Some(inbound) = self.loopbacks.get(&tag) {
                note(&mut trace, format_args!("{tag}>"));
                ctx.inbound_tag = Some(inbound.as_str());
                continue;
            }
            note(&mut trace, format_args!("{tag}"));
            finish(&mut trace, None, Some(&tag));
            return self.outs.get(&tag).cloned().unwrap_or_else(
                || {
                    if self.known.contains(&tag) { self.default.clone() } else { Out::Block }
                },
            );
        }
        note(&mut trace, format_args!("loop"));
        finish(&mut trace, None, None);
        Out::Block
    }

    pub fn direct_nets(&self) -> &[(IpAddr, u8)] {
        &self.direct_nets
    }

    pub fn tunnel_nets(&self) -> Vec<(IpAddr, u8)> {
        self.user_router.explicit_nets(|tag| !matches!(self.outs.get(tag), Some(Out::Direct)))
    }

    pub fn default_proxy(&self) -> Option<Rc<Proxy>> {
        match &self.default {
            Out::Proxy(p) => Some(p.clone()),
            _ => self.outs.values().find_map(|o| if let Out::Proxy(p) = o { Some(p.clone()) } else { None }),
        }
    }

    pub(super) fn process(&self, tcp: bool, src: Option<SocketAddr>, dst: SocketAddr) -> Option<String> {
        self.process_when(quiet(), tcp, src, dst)
    }

    pub(super) fn process_when(&self, quiet: bool, tcp: bool, src: Option<SocketAddr>, dst: SocketAddr) -> Option<String> {
        let (owner, src) = (self.owner.as_ref()?, src?);
        if !self.owner_routes && (quiet || !self.log_apps && !crate::traffic::watched()) {
            return None;
        }
        let found = owner(tcp, src, dst);
        let forwarded = self.forwarded.borrow_mut().remove(&(tcp, src));
        found.filter(|app| !forwarded || app != OUTSIDE_APP)
    }

    pub fn forwarded(&self, tcp: bool, src: SocketAddr) {
        if self.owner.is_none() {
            return;
        }
        let mut seen = self.forwarded.borrow_mut();
        if seen.len() >= FORWARDED_MAX {
            seen.clear();
        }
        seen.insert((tcp, src));
    }

    pub(super) async fn route_async(&self, ctx: &RouteCtx<'_>) -> (Out, Trace) {
        let ips = if self.router.needs_ip_lookup(ctx) {
            self.resolve_addresses(ctx.domain.unwrap()).await.unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut trace = Trace::default();
        let out = self.resolve_with_ips(ctx, &ips, Some(&mut trace));
        (out, trace)
    }
}
