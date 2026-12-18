use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use concord_common::sync::lock;

const MIN_BURST: u64 = 8 * 1460;

struct BucketState {
    rate_bps: u64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl BucketState {
    fn new(rate_bps: u64) -> Self {
        let burst = burst_for(rate_bps);
        Self {
            rate_bps,
            burst,
            tokens: burst,
            last: Instant::now(),
        }
    }

    fn set_rate(&mut self, rate_bps: u64) {
        if self.rate_bps == rate_bps {
            return;
        }
        let burst = burst_for(rate_bps);
        self.rate_bps = rate_bps;
        self.burst = burst;
        self.tokens = self.tokens.min(burst);
        self.last = Instant::now();
    }

    fn reserve(&mut self, bytes: u64) -> Option<Duration> {
        if self.rate_bps == 0 || bytes == 0 {
            return None;
        }
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate_bps as f64).min(self.burst);
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 {
            None
        } else {
            let deficit = -self.tokens;
            Some(Duration::from_secs_f64(deficit / self.rate_bps as f64))
        }
    }
}

pub fn burst_for(rate_bps: u64) -> f64 {
    (rate_bps / 100).max(MIN_BURST) as f64
}

pub struct TokenBucket {
    rate_bps: AtomicU64,
    state: Mutex<BucketState>,
}

impl Default for TokenBucket {
    fn default() -> Self {
        Self::new(0)
    }
}

impl TokenBucket {
    pub fn new(rate_bps: u64) -> Self {
        Self {
            rate_bps: AtomicU64::new(rate_bps),
            state: Mutex::new(BucketState::new(rate_bps)),
        }
    }

    pub fn set_limit(&self, rate_bps: u64) {
        self.rate_bps.store(rate_bps, Ordering::Relaxed);
        let mut state = lock(&self.state);
        state.set_rate(rate_bps);
    }

    pub fn limit(&self) -> u64 {
        self.rate_bps.load(Ordering::Relaxed)
    }

    pub fn is_limited(&self) -> bool {
        self.limit() > 0
    }

    /// Reserves `bytes` synchronously and returns how long the caller must wait
    /// before moving more data. Never holds a lock across `.await`.
    pub fn reserve(&self, bytes: u64) -> Option<Duration> {
        if !self.is_limited() || bytes == 0 {
            return None;
        }
        let mut state = lock(&self.state);
        state.reserve(bytes)
    }

    pub async fn wait(&self, bytes: u64) {
        if !self.is_limited() || bytes == 0 {
            return;
        }
        let mut remaining = bytes;
        let max_chunk = burst_for(self.limit()) as u64;
        while remaining > 0 {
            let chunk = remaining.min(max_chunk.max(1));
            remaining -= chunk;
            if let Some(delay) = self.reserve(chunk) {
                tokio::time::sleep(delay).await;
            }
        }
    }
}

#[derive(Default)]
pub struct SpeedLimiter {
    upload: TokenBucket,
    download: TokenBucket,
}

impl SpeedLimiter {
    pub fn new(upload_bps: u64, download_bps: u64) -> Self {
        Self {
            upload: TokenBucket::new(upload_bps),
            download: TokenBucket::new(download_bps),
        }
    }

    pub fn set_upload_limit(&self, bps: u64) {
        self.upload.set_limit(bps);
    }

    pub fn set_download_limit(&self, bps: u64) {
        self.download.set_limit(bps);
    }

    pub fn upload_limit(&self) -> u64 {
        self.upload.limit()
    }

    pub fn download_limit(&self) -> u64 {
        self.download.limit()
    }

    pub fn is_upload_limited(&self) -> bool {
        self.upload.is_limited()
    }

    pub fn is_download_limited(&self) -> bool {
        self.download.is_limited()
    }

    pub fn is_limited(&self) -> bool {
        self.is_upload_limited() || self.is_download_limited()
    }

    pub fn reserve_upload(&self, bytes: u64) -> Option<Duration> {
        self.upload.reserve(bytes)
    }

    pub fn reserve_download(&self, bytes: u64) -> Option<Duration> {
        self.download.reserve(bytes)
    }

    pub async fn wait_upload(&self, bytes: u64) {
        self.upload.wait(bytes).await;
    }

    pub async fn wait_download(&self, bytes: u64) {
        self.download.wait(bytes).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_matches_minimum_and_one_percent_rule() {
        assert_eq!(burst_for(100_000), MIN_BURST as f64);
        assert_eq!(burst_for(5_000_000), 50_000.0);
    }

    #[tokio::test]
    async fn zero_limit_is_immediate_passthrough() {
        let limiter = SpeedLimiter::default();
        assert!(!limiter.is_limited());
        let start = Instant::now();
        limiter.wait_upload(10 * 1024 * 1024).await;
        limiter.wait_download(10 * 1024 * 1024).await;
        assert!(start.elapsed() < Duration::from_millis(50));
    }

    #[tokio::test]
    async fn token_bucket_throttles_after_burst() {
        let limiter = SpeedLimiter::new(200_000, 0);
        assert!(limiter.is_upload_limited());
        assert!(!limiter.is_download_limited());
        let burst = burst_for(200_000) as u64;
        let first = limiter.reserve_upload(burst);
        assert!(first.is_none());
        let second = limiter.reserve_upload(20_000);
        assert!(second.is_some_and(|d| d >= Duration::from_millis(80)));
        limiter.set_upload_limit(0);
        assert!(limiter.reserve_upload(1_000_000).is_none());
    }
}
