use std::net::IpAddr;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Way {
    pub index: u32,
    pub hop: Option<IpAddr>,
    pub local: Vec<IpAddr>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Path {
    pub v4: Option<Way>,
    pub v6: Option<Way>,
}

impl Path {
    pub fn empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }
}

pub fn identity(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(_) => Some(ip),
        IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80 => None,
        IpAddr::V6(v) => Some(IpAddr::V6((u128::from(v) & !u128::from(u64::MAX)).into())),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Event {
    Changed,
    Lost { v6: bool, index: u32 },
    Woke,
}

pub struct Watch {
    last: Path,
    dirty: bool,
}

impl Watch {
    pub fn new(now: Path) -> Self {
        Self { last: now, dirty: false }
    }

    pub fn note(&mut self, e: Event) {
        let used = |w: &Option<Way>, index: u32| w.as_ref().is_some_and(|w| w.index == index);
        self.dirty |= match e {
            Event::Changed => false,
            Event::Lost { v6: false, index } => used(&self.last.v4, index),
            Event::Lost { v6: true, index } => self.last.v4.is_none() && used(&self.last.v6, index),
            Event::Woke => true,
        };
    }

    pub fn settle(&mut self, now: Path) -> bool {
        let moved = |old: &Option<Way>, new: &Option<Way>| old.is_some() && old != new;
        self.dirty |= self.last.empty() || moved(&self.last.v4, &now.v4) || moved(&self.last.v6, &now.v6);
        if now.empty() {
            return false;
        }
        self.last = now;
        std::mem::take(&mut self.dirty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn way(index: u32, hop: &str, local: &str) -> Option<Way> {
        Some(Way { index, hop: Some(hop.parse().unwrap()), local: vec![local.parse().unwrap()] })
    }

    fn home() -> Path {
        Path { v4: way(8, "192.168.1.1", "192.168.1.20"), v6: None }
    }

    #[test]
    fn a_new_temporary_ipv6_address_is_the_same_network() {
        let id = |s: &str| identity(s.parse().unwrap());
        assert_eq!(id("2001:db8:1:2:aaaa::1"), id("2001:db8:1:2:bbbb::9"));
        assert_ne!(id("2001:db8:1:2::1"), id("2001:db8:1:3::1"));
        assert_eq!(id("fe80::1"), None);
        assert_eq!(id("192.168.1.2"), Some("192.168.1.2".parse().unwrap()));
    }

    #[test]
    fn repeated_events_without_a_move_are_silent() {
        let mut w = Watch::new(home());
        for _ in 0..3 {
            w.note(Event::Changed);
            assert!(!w.settle(home()));
        }
        w.note(Event::Lost { v6: false, index: 12 });
        assert!(!w.settle(home()), "another adapter lost its route");
    }

    #[test]
    fn another_network_or_adapter_is_reported_once() {
        let mut w = Watch::new(home());
        let office = Path { v4: way(8, "10.0.0.1", "10.0.0.7"), v6: None };
        assert!(w.settle(office.clone()));
        assert!(!w.settle(office.clone()));
        assert!(w.settle(Path { v4: way(15, "10.0.0.1", "10.0.0.8"), v6: None }), "wi-fi to dock");
    }

    #[test]
    fn a_short_loss_with_the_same_result_is_reported() {
        let mut w = Watch::new(home());
        w.note(Event::Lost { v6: false, index: 8 });
        assert!(w.settle(home()));
        assert!(!w.settle(home()));
    }

    #[test]
    fn an_offline_gap_waits_for_the_network() {
        let mut w = Watch::new(home());
        assert!(!w.settle(Path::default()));
        assert!(!w.settle(Path::default()));
        assert!(w.settle(home()));
        let mut w = Watch::new(Path::default());
        assert!(w.settle(home()), "started without a network");
        assert!(!w.settle(home()));
    }

    #[test]
    fn waking_up_reports_even_the_same_network() {
        let mut w = Watch::new(home());
        w.note(Event::Woke);
        assert!(!w.settle(Path::default()), "wi-fi is still off");
        assert!(w.settle(home()));
        assert!(!w.settle(home()));
    }

    #[test]
    fn ipv6_that_comes_late_does_not_cut_ipv4() {
        let mut w = Watch::new(home());
        let v6 = way(8, "fe80::1", "2001:db8::");
        assert!(!w.settle(Path { v6: v6.clone(), ..home() }));
        w.note(Event::Lost { v6: true, index: 8 });
        assert!(!w.settle(Path { v6: v6.clone(), ..home() }));
        assert!(w.settle(Path { v6: way(8, "fe80::1", "2001:db8:1::"), ..home() }), "the provider changed the prefix");
        let mut w = Watch::new(Path { v4: None, v6: v6.clone() });
        w.note(Event::Lost { v6: true, index: 8 });
        assert!(w.settle(Path { v4: None, v6 }), "ipv6-only network came back");
    }
}
