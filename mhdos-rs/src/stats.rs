//! Request / byte counters (outgoing), human-readable formatting.
//!
//! **Load path:** `record_send` / `record_error` use atomics only. `record_response` pushes to a
//! **bounded** `sync_channel`; a dedicated aggregator thread merges into histogram + latency vec.
//! Workers never take locks on the hot path (try_send only). If the queue fills, samples are
//! dropped and counted via [`FloodStats::dropped_response_samples`].
//! **Read path:** `status_histogram` / `percentiles` wait until outstanding queue items are merged
//! (O(samples) in the aggregator; percentiles sort is O(n log n) in sample count).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Capacity for pending HTTP response samples. Beyond this, `try_send` fails and samples are dropped.
const RESPONSE_QUEUE_CAP: usize = 65_536;

enum StatMsg {
    Response { status: u16, latency_ms: u64 },
}

struct SharedAgg {
    statuses: Mutex<BTreeMap<u16, u64>>,
    latency_ms: Mutex<Vec<u64>>,
}

struct FloodStatsInner {
    interval_requests: AtomicU64,
    interval_bytes_out: AtomicU64,
    total_requests: AtomicU64,
    total_bytes_out: AtomicU64,
    errors: AtomicU64,
    response_tx: SyncSender<StatMsg>,
    /// Incremented before queueing; decremented after merge into [`SharedAgg`].
    response_outstanding: AtomicU64,
    response_dropped: AtomicU64,
}

/// Stats for L7/L4 load: atomics for sends/errors; HTTP responses merged off-worker.
pub struct FloodStats {
    inner: Arc<FloodStatsInner>,
    shared: Arc<SharedAgg>,
}

impl FloodStats {
    pub fn new() -> Self {
        let shared = Arc::new(SharedAgg {
            statuses: Mutex::new(BTreeMap::new()),
            latency_ms: Mutex::new(Vec::new()),
        });
        let (tx, rx) = sync_channel(RESPONSE_QUEUE_CAP);
        let inner = Arc::new(FloodStatsInner {
            interval_requests: AtomicU64::new(0),
            interval_bytes_out: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            total_bytes_out: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            response_tx: tx,
            response_outstanding: AtomicU64::new(0),
            response_dropped: AtomicU64::new(0),
        });
        let inner_th = Arc::clone(&inner);
        let shared_th = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("mhdos-flood-stats-agg".to_string())
            .spawn(move || aggregate_loop(rx, shared_th, inner_th))
            .expect("spawn flood stats aggregator");
        FloodStats { inner, shared }
    }

    /// Samples dropped because the response queue was full (bounded backpressure).
    pub fn dropped_response_samples(&self) -> u64 {
        self.inner.response_dropped.load(Ordering::Relaxed)
    }

    pub fn record_send(&self, bytes: u64) {
        self.inner.interval_requests.fetch_add(1, Ordering::Relaxed);
        self.inner
            .interval_bytes_out
            .fetch_add(bytes, Ordering::Relaxed);
        self.inner.total_requests.fetch_add(1, Ordering::Relaxed);
        self.inner
            .total_bytes_out
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_response(&self, status: u16, latency: Duration) {
        let latency_ms = latency.as_millis() as u64;
        self.inner
            .response_outstanding
            .fetch_add(1, Ordering::AcqRel);
        let msg = StatMsg::Response { status, latency_ms };
        match self.inner.response_tx.try_send(msg) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.inner
                    .response_outstanding
                    .fetch_sub(1, Ordering::AcqRel);
                self.inner.response_dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {
                self.inner
                    .response_outstanding
                    .fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    pub fn record_error(&self) {
        self.inner.errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot then reset interval counters (per-interval PPS/BPS telemetry).
    pub fn take_interval(&self) -> (u64, u64) {
        let r = self.inner.interval_requests.swap(0, Ordering::Relaxed);
        let b = self.inner.interval_bytes_out.swap(0, Ordering::Relaxed);
        (r, b)
    }

    pub fn total_requests(&self) -> u64 {
        self.inner.total_requests.load(Ordering::Relaxed)
    }

    pub fn total_bytes_out(&self) -> u64 {
        self.inner.total_bytes_out.load(Ordering::Relaxed)
    }

    pub fn total_errors(&self) -> u64 {
        self.inner.errors.load(Ordering::Relaxed)
    }

    fn wait_response_queue_drained(&self) {
        while self.inner.response_outstanding.load(Ordering::Acquire) > 0 {
            std::hint::spin_loop();
        }
    }

    /// HTTP status counts from the **load** phase only (sorted by status code for stable output).
    pub fn status_histogram(&self) -> Vec<(u16, u64)> {
        self.wait_response_queue_drained();
        let statuses = self
            .shared
            .statuses
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<(u16, u64)> = statuses.iter().map(|(k, val)| (*k, *val)).collect();
        v.sort_by_key(|(code, _)| *code);
        v
    }

    pub fn percentiles(&self) -> Option<(u64, u64, u64)> {
        self.wait_response_queue_drained();
        let mut lat = self
            .shared
            .latency_ms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if lat.is_empty() {
            return None;
        }
        lat.sort_unstable();
        Some((
            percentile_sorted(&lat, 50.0),
            percentile_sorted(&lat, 95.0),
            percentile_sorted(&lat, 99.0),
        ))
    }
}

impl Default for FloodStats {
    fn default() -> Self {
        Self::new()
    }
}

fn aggregate_loop(
    rx: std::sync::mpsc::Receiver<StatMsg>,
    shared: Arc<SharedAgg>,
    inner: Arc<FloodStatsInner>,
) {
    while let Ok(msg) = rx.recv() {
        match msg {
            StatMsg::Response { status, latency_ms } => {
                {
                    let mut st = shared.statuses.lock().unwrap_or_else(|e| e.into_inner());
                    *st.entry(status).or_insert(0) += 1;
                }
                {
                    let mut lat = shared.latency_ms.lock().unwrap_or_else(|e| e.into_inner());
                    lat.push(latency_ms);
                }
                inner.response_outstanding.fetch_sub(1, Ordering::Release);
            }
        }
    }
}

fn percentile_sorted(values: &[u64], p: f64) -> u64 {
    let n = values.len();
    if n == 0 {
        return 0;
    }
    let rank = ((p / 100.0) * ((n - 1) as f64)).round() as usize;
    values[rank.min(n - 1)]
}

/// Decimal (`binary = false`) or IEC (`binary = true`) human-readable byte scale.
pub fn human_bytes(i: u64, binary: bool) -> String {
    if i == 0 {
        return "-- B".to_string();
    }
    let base = if binary { 1024_f64 } else { 1000_f64 };
    let mut m = ((i as f64).ln() / base.ln()).floor() as i32;
    m = m.clamp(0, 8);
    let value = i as f64 / base.powi(m);
    let suffix = match (m, binary) {
        (0, _) => "B".to_string(),
        (1, true) => "kiB".to_string(),
        (1, false) => "kB".to_string(),
        (2, true) => "MiB".to_string(),
        (2, false) => "MB".to_string(),
        (3, true) => "GiB".to_string(),
        (3, false) => "GB".to_string(),
        (4, true) => "TiB".to_string(),
        (4, false) => "TB".to_string(),
        (5, true) => "PiB".to_string(),
        (5, false) => "PB".to_string(),
        (6, true) => "EiB".to_string(),
        (6, false) => "EB".to_string(),
        (7, true) => "ZiB".to_string(),
        (7, false) => "ZB".to_string(),
        _ if binary => "YiB".to_string(),
        _ => "YB".to_string(),
    };
    format!("{value:.2} {suffix}")
}

pub fn human_count(num: u64) -> String {
    let suffixes = ["", "k", "m", "g", "t", "p"];
    if num <= 999 {
        return num.to_string();
    }
    let mut o = 1usize;
    while o + 1 < suffixes.len() && (num as f64 / 1000_f64.powi(o as i32 + 1)) >= 1.0 {
        o += 1;
    }
    let v = num as f64 / 1000_f64.powi(o as i32);
    format!("{v:.2}{}", suffixes[o])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn human_count_small() {
        assert_eq!(human_count(42), "42");
    }

    #[test]
    fn human_bytes_nonzero() {
        let s = human_bytes(1500, false);
        assert!(s.contains("kB") || s.contains('B'));
    }

    #[test]
    fn percentile_is_computed() {
        let stats = FloodStats::default();
        for ms in [10_u64, 20, 30, 40, 50] {
            stats.record_response(200, Duration::from_millis(ms));
        }
        let p = stats.percentiles().expect("percentiles");
        assert_eq!(p.0, 30);
    }

    #[test]
    fn status_histogram_sorted_by_code() {
        let stats = FloodStats::default();
        stats.record_response(404, Duration::from_millis(1));
        stats.record_response(200, Duration::from_millis(2));
        stats.record_response(200, Duration::from_millis(3));
        let h = stats.status_histogram();
        assert_eq!(h[0].0, 200);
        assert_eq!(h[0].1, 2);
        assert_eq!(h[1].0, 404);
    }

    #[test]
    fn concurrent_record_response_maintains_histogram_and_percentiles() {
        let stats = Arc::new(FloodStats::default());
        let threads = 16usize;
        let per_thread = 500usize;
        let mut handles = Vec::new();
        for _ in 0..threads {
            let s = Arc::clone(&stats);
            handles.push(thread::spawn(move || {
                for i in 0..per_thread {
                    let status = if i % 2 == 0 { 200_u16 } else { 404 };
                    s.record_response(status, Duration::from_micros(i as u64 % 10_000));
                }
            }));
        }
        for h in handles {
            h.join().expect("thread");
        }
        assert_eq!(stats.dropped_response_samples(), 0);

        let h = stats.status_histogram();
        let c200 = h
            .iter()
            .find(|(c, _)| *c == 200)
            .map(|(_, n)| *n)
            .unwrap_or(0);
        let c404 = h
            .iter()
            .find(|(c, _)| *c == 404)
            .map(|(_, n)| *n)
            .unwrap_or(0);
        let total = c200 + c404;
        assert_eq!(total, (threads * per_thread) as u64);
        assert_eq!(c200, (threads * per_thread / 2) as u64);
        assert_eq!(c404, (threads * per_thread / 2) as u64);

        let p = stats.percentiles().expect("percentiles");
        assert!(p.0 <= p.1 && p.1 <= p.2);
    }
}
