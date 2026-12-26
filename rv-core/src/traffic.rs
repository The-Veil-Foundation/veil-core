use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const ROWS_MAX: usize = 256;

pub type Bytes = Arc<AtomicU64>;

struct Row {
    to: String,
    bytes: Bytes,
    count: u32,
    at: Instant,
}

type Rows = HashMap<(String, String), Row>;

const WATCH: Duration = Duration::from_secs(120);

static WATCHED: Mutex<Option<Instant>> = Mutex::new(None);
static ROWS: Mutex<Option<Rows>> = Mutex::new(None);

fn rows() -> MutexGuard<'static, Option<Rows>> {
    ROWS.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn open(app: &str, host: &str, to: &str) -> Bytes {
    let (mut all, now) = (rows(), Instant::now());
    let all = all.get_or_insert_default();
    let key = (app.to_string(), host.to_string());
    if all.len() >= ROWS_MAX
        && !all.contains_key(&key)
        && let Some(old) = all.iter().min_by_key(|(_, r)| (Arc::strong_count(&r.bytes) > 1, r.at)).map(|(k, _)| k.clone())
    {
        all.remove(&old);
    }
    let row = all.entry(key).or_insert_with(|| Row { to: String::new(), bytes: Bytes::default(), count: 0, at: now });
    if row.to != to {
        row.to = to.to_string();
    }
    row.count = row.count.saturating_add(1);
    row.at = now;
    row.bytes.clone()
}

pub fn moved(app: &str, host: &str, to: &str) {
    if let Some(row) = rows().as_mut().and_then(|all| all.get_mut(&(app.to_string(), host.to_string()))) {
        row.to = to.to_string();
    }
}

pub fn reset() {
    *rows() = None;
}

pub fn watched() -> bool {
    WATCHED.lock().unwrap_or_else(PoisonError::into_inner).is_some_and(|at| at.elapsed() < WATCH)
}

pub fn snapshot() -> Value {
    let now = Instant::now();
    *WATCHED.lock().unwrap_or_else(PoisonError::into_inner) = Some(now);
    let mut list: Vec<Value> = Vec::new();
    for ((app, host), r) in rows().iter().flatten() {
        let ago = now.saturating_duration_since(r.at).as_secs();
        let live = Arc::strong_count(&r.bytes) > 1;
        list.push(json!({ "app": app, "host": host, "to": r.to, "bytes": r.bytes.load(Relaxed), "count": r.count, "ago": ago, "live": live }));
    }
    Value::Array(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_add_up_and_the_oldest_finished_one_leaves() {
        reset();
        let a = open("app", "a.example", "proxy");
        a.fetch_add(5, Relaxed);
        open("app", "a.example", "direct").fetch_add(7, Relaxed);
        moved("app", "a.example", "proxy");
        let row = |host: &str| snapshot().as_array().unwrap().iter().find(|r| r["host"] == host).cloned();
        let got = row("a.example").unwrap();
        assert_eq!((&got["to"], &got["bytes"], &got["count"], &got["live"]), (&json!("proxy"), &json!(12), &json!(2), &json!(true)));
        for i in 0..ROWS_MAX {
            open("", &format!("{i}.example"), "block");
        }
        assert_eq!(snapshot().as_array().unwrap().len(), ROWS_MAX);
        assert!(row("a.example").is_some());
        assert!(row("0.example").is_none());
        reset();
        assert_eq!(snapshot(), json!([]));
    }
}
