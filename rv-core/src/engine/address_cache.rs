use super::*;

impl Engine {
    pub(super) fn cache_real(&self, epoch: u64, key: String, ips: &[IpAddr], ttl: u32) {
        if self.network_epoch.get() != epoch {
            return;
        }
        let mut real = self.real.borrow_mut();
        let now = Instant::now();
        if real.len() >= REAL_MAX && !real.contains_key(&key) {
            real.retain(|_, (_, until)| *until > now);
            if real.len() >= REAL_MAX {
                let mut entries: Vec<_> = real.iter().map(|(key, (_, until))| (key, *until)).collect();
                let count = REAL_MAX / 8;
                entries.select_nth_unstable_by_key(count, |(_, until)| *until);
                let victims: Vec<String> = entries.into_iter().take(count).map(|(key, _)| key.clone()).collect();
                for key in victims {
                    real.remove(&key);
                }
            }
        }
        real.insert(key, (ips.to_vec(), now + Duration::from_secs(ttl.min(REAL_TTL_MAX).into())));
    }
}
