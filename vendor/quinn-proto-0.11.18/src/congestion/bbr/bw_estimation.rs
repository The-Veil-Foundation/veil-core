use std::collections::VecDeque;
use std::fmt::{Debug, Display, Formatter};

use super::min_max::MinMax;
use crate::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub(crate) struct SentState {
    pub(crate) in_flight: u64,
    pub(crate) app_limited: bool,
    at: Instant,
    packet: u64,
    total_sent: u64,
    total_acked: u64,
    anchor: Anchor,
}

#[derive(Clone, Copy, Debug)]
struct Anchor {
    total_sent: u64,
    sent_at: Instant,
    acked_at: Instant,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct BandwidthEstimation {
    total_acked: u64,
    total_sent: u64,
    anchor: Option<Anchor>,
    sent: VecDeque<SentState>,
    last_packet: u64,
    app_limited_until: Option<u64>,
    best: Option<(u64, bool)>,
    last_acked: Option<SentState>,
    max_filter: MinMax,
    acked_at_last_window: u64,
}

impl BandwidthEstimation {
    pub(crate) fn on_sent(&mut self, now: Instant, bytes: u64, packet: u64, in_flight: u64) {
        self.last_packet = packet;
        self.total_sent += bytes;
        if in_flight == 0 {
            self.anchor = Some(Anchor { total_sent: self.total_sent, sent_at: now, acked_at: now });
        }
        let Some(anchor) = self.anchor else { return };
        if let Some(last) = self.sent.back_mut().filter(|s| s.at == now) {
            last.packet = packet;
            last.total_sent = self.total_sent;
            last.in_flight = in_flight + bytes;
            return;
        }
        self.sent.push_back(SentState {
            in_flight: in_flight + bytes,
            app_limited: self.app_limited_until.is_some(),
            at: now,
            packet,
            total_sent: self.total_sent,
            total_acked: self.total_acked,
            anchor,
        });
    }

    pub(crate) fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64) {
        self.total_acked += bytes;
        let i = self.sent.partition_point(|s| s.at < sent);
        let Some(&s) = self.sent.get(i).filter(|s| s.at == sent) else { return };
        self.anchor = Some(Anchor { total_sent: s.total_sent, sent_at: s.at, acked_at: now });
        self.last_acked = Some(s);
        if self.app_limited_until.is_some_and(|until| s.packet > until) {
            self.app_limited_until = None;
        }
        let Some(ack_rate) = Self::bw_from_delta(
            self.total_acked - s.total_acked,
            now.saturating_duration_since(s.anchor.acked_at),
        ) else {
            return;
        };
        let send_rate = Self::bw_from_delta(
            s.total_sent.saturating_sub(s.anchor.total_sent),
            s.at.saturating_duration_since(s.anchor.sent_at),
        );
        let rate = send_rate.map_or(ack_rate, |r| r.min(ack_rate));
        if self.best.map_or(true, |(best, _)| rate > best) {
            self.best = Some((rate, s.app_limited));
        }
    }

    pub(crate) fn on_app_limited(&mut self) {
        self.app_limited_until = Some(self.last_packet);
    }

    pub(crate) fn bytes_acked_this_window(&self) -> u64 {
        self.total_acked - self.acked_at_last_window
    }

    pub(crate) fn end_acks(&mut self, round: u64) -> Option<SentState> {
        self.acked_at_last_window = self.total_acked;
        if let Some((rate, app_limited)) = self.best.take() {
            if !app_limited || rate > self.max_filter.get() {
                self.max_filter.update_max(round, rate);
            }
        }
        let last = self.last_acked.take()?;
        while self.sent.front().is_some_and(|s| s.at < last.at) {
            self.sent.pop_front();
        }
        Some(last)
    }

    pub(crate) fn get_estimate(&self) -> u64 {
        self.max_filter.get()
    }

    pub(crate) const fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
        let window_duration_ns = delta.as_nanos();
        if window_duration_ns == 0 {
            return None;
        }
        Some((bytes as u128 * 1_000_000_000 / window_duration_ns) as u64)
    }
}

impl Display for BandwidthEstimation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:.3} MB/s",
            self.get_estimate() as f32 / (1024 * 1024) as f32
        )
    }
}
