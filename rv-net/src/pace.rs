use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

use rv_stats::Slot;

const SHORT: Duration = Duration::from_millis(4);
const LONG: Duration = Duration::from_millis(8);
const QUIET: Duration = Duration::from_millis(12);
const RAMP: u32 = 12;
const NEAR: Duration = Duration::from_millis(3);
const READY: Duration = Duration::from_micros(300);
const REST: Duration = Duration::from_secs(1);
const TAU: Duration = Duration::from_millis(32);
const CYCLE: f64 = 96.0 * 1024.0;
const FLOW: f64 = 8.0 * 1024.0;
const FAST: f64 = 600.0 * 1024.0;
const DROP: f64 = 3.0;
const LOW: u32 = 8;
const PROBE: u32 = 32;
const PROBE_MAX: u32 = 512;
const ENTER: u32 = 4;
const FULL: u32 = 16;
const MISS: u32 = 4;

static SCREEN_OFF: AtomicBool = AtomicBool::new(false);

thread_local! {
    static ATTACHED: Cell<bool> = const { Cell::new(false) };
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static PACE: RefCell<Pace> = RefCell::new(Pace::new(Instant::now()));
}

pub fn attach(b: &mut tokio::runtime::Builder) -> &mut tokio::runtime::Builder {
    ATTACHED.set(true);
    b.on_thread_park(|| PACE.with_borrow_mut(Pace::before)).on_thread_unpark(|| PACE.with_borrow_mut(|p| p.woke(Instant::now())))
}

pub fn set_quiet(on: bool) {
    SCREEN_OFF.store(on, Relaxed);
}

fn attached() -> bool {
    ATTACHED.get()
}

pub fn active() -> bool {
    ACTIVE.get()
}

pub fn hold() {
    if attached() {
        PACE.with_borrow_mut(|p| p.rest = Some(Instant::now() + REST));
    }
}

struct Meter {
    slot: Slot,
    seen: u64,
    level: f64,
}

impl Meter {
    fn new(slot: Slot) -> Self {
        Meter { slot, seen: rv_stats::get(slot), level: 0.0 }
    }

    fn read(&mut self) {
        let n = rv_stats::get(self.slot);
        self.level += n.saturating_sub(self.seen) as f64;
        self.seen = n;
    }
}

struct Pace {
    at: Instant,
    down: Meter,
    up: Meter,
    heat: u32,
    run: u32,
    low: u32,
    free: f64,
    probe: u32,
    rest: Option<Instant>,
}

impl Pace {
    fn new(now: Instant) -> Self {
        Pace { at: now, down: Meter::new(Slot::Down), up: Meter::new(Slot::Up), heat: 0, run: 0, low: 0, free: 0.0, probe: PROBE, rest: None }
    }

    fn before(&mut self) {
        self.down.read();
        self.up.read();
        let span = self.span(Instant::now());
        ACTIVE.set(span.is_some());
        if let Some(span) = span {
            std::thread::sleep(span);
            self.slept(span, Instant::now());
        }
    }

    fn pass(&mut self, now: Instant) -> Duration {
        let gone = now.duration_since(self.at);
        let kept = 1.0 - (gone.as_secs_f64() / TAU.as_secs_f64()).min(1.0);
        self.down.level *= kept;
        self.up.level *= kept;
        self.at = now;
        gone
    }

    fn span(&mut self, now: Instant) -> Option<Duration> {
        self.pass(now);
        self.check(now);
        let span = self.wanted(now, SCREEN_OFF.load(Relaxed));
        if span.is_none() {
            self.run = 0;
        }
        span
    }

    fn check(&mut self, now: Instant) {
        if self.run == 0 {
            self.free = self.down.level;
        }
        self.low = if self.run >= RAMP && self.down.level * DROP < self.free { self.low + 1 } else { 0 };
        if self.low >= LOW {
            self.rest = Some(now + REST * 10);
        } else if self.run >= self.probe {
            self.probe = (self.probe * 2).min(PROBE_MAX);
            self.rest = Some(now + TAU * 2);
        }
    }

    fn wanted(&self, now: Instant, quiet: bool) -> Option<Duration> {
        let (down, up) = (self.down.level, self.up.level);
        if self.heat < ENTER || !(FLOW..FAST).contains(&down) || up * 2.0 > down || self.rest.is_some_and(|t| now < t) {
            return None;
        }
        let span = match (self.run < RAMP, quiet) {
            (true, _) => SHORT,
            (_, true) => QUIET,
            _ => LONG,
        };
        Some(span.min(TAU.mul_f64(CYCLE / down)))
    }

    fn slept(&mut self, span: Duration, now: Instant) {
        self.run += 1;
        if self.pass(now) > span * 3 {
            self.heat = 0;
            self.rest = Some(now + REST);
        }
    }

    fn woke(&mut self, now: Instant) {
        let near = if self.run > 0 { READY } else { NEAR };
        let idle = now.duration_since(self.at);
        let hit = idle < near;
        self.heat = if hit { (self.heat + 1).min(FULL) } else { self.heat.saturating_sub(MISS) };
        if idle > REST {
            self.probe = PROBE;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn hot(now: Instant, down: f64, up: f64) -> Pace {
        let mut p = Pace::new(now);
        p.heat = FULL;
        p.down.level = down;
        p.up.level = up;
        p
    }

    #[test]
    fn only_a_busy_download_is_paced() {
        let now = Instant::now();
        assert_eq!(hot(now, 40_000.0, 1_000.0).span(now), Some(4 * MS));
        assert_eq!(hot(now, 4_000.0, 0.0).span(now), None, "calls and games stay prompt");
        assert_eq!(hot(now, 40_000.0, 30_000.0).span(now), None, "uploads keep their own timers");
        let mut cold = hot(now, 40_000.0, 0.0);
        cold.heat = ENTER - 1;
        assert_eq!(cold.span(now), None);
        assert_eq!(hot(now, 40_000.0, 0.0).span(now + TAU), None, "an old burst does not count");
    }

    #[test]
    fn long_downloads_sleep_longer_and_fast_ones_shorter() {
        let now = Instant::now();
        let mut p = hot(now, 40_000.0, 0.0);
        p.run = RAMP;
        assert_eq!(p.wanted(now, false), Some(8 * MS));
        assert_eq!(p.wanted(now, true), Some(12 * MS));
        p.down.level = 5.0 * CYCLE;
        assert_eq!(p.span(now), Some(TAU / 5));
        p.down.level = FAST;
        assert_eq!(p.span(now), None);
    }

    #[test]
    fn a_sleep_that_ran_over_turns_pacing_off_for_a_while() {
        let mut now = Instant::now();
        let mut p = hot(now, 40_000.0, 0.0);
        let span = p.span(now).unwrap();
        now += 50 * MS;
        p.slept(span, now);
        for _ in 0..FULL {
            p.woke(now);
        }
        p.down.level = 40_000.0;
        assert_eq!(p.span(now), None);
        now += REST;
        p.at = now;
        assert_eq!(p.span(now), Some(4 * MS));
    }

    #[test]
    fn a_link_that_slows_down_from_pauses_is_left_alone() {
        let mut now = Instant::now();
        let mut p = hot(now, 300_000.0, 0.0);
        let mut pauses = 0;
        while let Some(span) = p.span(now) {
            now += span;
            p.slept(span, now);
            p.woke(now);
            p.down.level = 32_000.0;
            pauses += 1;
        }
        assert_eq!(pauses, RAMP + LOW - 1);
        p.down.level = 300_000.0;
        p.at = now + 9 * REST;
        assert_eq!(p.span(p.at), None);
        p.at = now + 10 * REST;
        assert!(p.span(p.at).is_some());
    }

    #[test]
    fn a_download_is_measured_without_pauses_early_and_then_less_often() {
        let mut now = Instant::now();
        let mut p = hot(now, 40_000.0, 0.0);
        for every in [32, 64, 128, 256, 512, 512] {
            for _ in 0..every {
                let span = p.span(now).unwrap();
                now += span;
                p.slept(span, now);
                p.woke(now);
                p.down.level = 40_000.0;
            }
            assert_eq!(p.span(now), None);
            now += TAU * 2;
            p.down.level = 90_000.0;
            p.at = now;
            assert!(p.span(now).is_some());
            assert_eq!(p.free, 90_000.0);
        }
        p.woke(now + REST / 2);
        assert_eq!(p.probe, PROBE_MAX);
        p.woke(now + REST * 2);
        assert_eq!(p.probe, PROBE);
    }

    #[test]
    fn empty_sleeps_cool_it_down() {
        let mut now = Instant::now();
        let mut p = hot(now, 40_000.0, 0.0);
        for _ in 0..4 {
            let Some(span) = p.span(now) else { break };
            now += span;
            p.slept(span, now);
            now += 10 * MS;
            p.woke(now);
            p.down.level = 40_000.0;
        }
        assert_eq!(p.span(now), None);
    }
}
