//! How fast an agent's plugin may have the bridge store its messages.
//!
//! Every runtime may send on its own (`kind: notify`), and each message is
//! kept in the bridge's database and queued to its owner's devices. An
//! agent that sends in a loop would fill both. Past a burst, the bridge
//! reads the plugin's next message only when there is room again: the
//! plugin waits, as it would on a slow network, and nothing is lost, since
//! it keeps each message until the bridge's `ack`.

use std::time::{Duration, Instant};

/// The messages an agent may have stored at once, after a quiet time.
pub const BURST: f64 = 120.0;
/// How many more it may have stored each minute, past the burst.
pub const PER_MINUTE: f64 = 60.0;

/// The usage reports (`usage`) an agent's plugin may send at once, and
/// each minute past that: one per model call, so far more than messages;
/// still bounded, so a plugin in a loop fills neither the database nor
/// the devices' queues.
pub const USAGE_BURST: f64 = 1_000.0;
pub const USAGE_PER_MINUTE: f64 = 600.0;

/// Everything else a plugin sends (typing, tool steps, titles, activity,
/// answers to the bridge's requests) at once, and each minute past that.
/// None of it is stored, but each is queued to the person's devices, so a
/// plugin in a loop would fill their queues: a turn sends a few a second
/// at most, and a loop is held to this.
pub const SIGNALS_BURST: f64 = 2_000.0;
pub const SIGNALS_PER_MINUTE: f64 = 1_200.0;

/// One agent's room for messages: a token bucket of [`BURST`], filled at
/// [`PER_MINUTE`]; or another of its own size.
#[derive(Debug, Clone)]
pub struct Pace {
    room: f64,
    at: Instant,
    burst: f64,
    per_minute: f64,
}

impl Pace {
    pub fn new(now: Instant) -> Pace {
        Pace::of(now, BURST, PER_MINUTE)
    }

    /// The bucket for an agent's usage reports.
    pub fn usage(now: Instant) -> Pace {
        Pace::of(now, USAGE_BURST, USAGE_PER_MINUTE)
    }

    /// The bucket for what an agent's plugin sends besides messages and
    /// usage reports.
    pub fn signals(now: Instant) -> Pace {
        Pace::of(now, SIGNALS_BURST, SIGNALS_PER_MINUTE)
    }

    fn of(now: Instant, burst: f64, per_minute: f64) -> Pace {
        Pace {
            room: burst,
            at: now,
            burst,
            per_minute,
        }
    }

    /// Takes room for one message at `now`; else how long until there is.
    pub fn take(&mut self, now: Instant) -> Result<(), Duration> {
        let since = now.saturating_duration_since(self.at).as_secs_f64();
        self.room = (self.room + since * self.per_minute / 60.0).min(self.burst);
        self.at = now;
        if self.room >= 1.0 {
            self.room -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64(
                (1.0 - self.room) * 60.0 / self.per_minute,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_have_a_bucket_of_their_own_size() {
        let start = Instant::now();
        let mut pace = Pace::signals(start);
        for _ in 0..2_000 {
            assert_eq!(pace.take(start), Ok(()));
        }
        // then 1,200 a minute: one every 50 ms
        assert_eq!(pace.take(start).unwrap_err(), Duration::from_millis(50));
    }

    #[test]
    fn usage_reports_have_a_bucket_of_their_own_size() {
        let start = Instant::now();
        let mut pace = Pace::usage(start);
        for _ in 0..1_000 {
            assert_eq!(pace.take(start), Ok(()));
        }
        // then 600 a minute: one every 100 ms
        assert_eq!(pace.take(start).unwrap_err(), Duration::from_millis(100));
    }

    #[test]
    fn a_burst_is_stored_then_one_message_at_the_pace() {
        let start = Instant::now();
        let mut pace = Pace::new(start);
        // 120 at once, as docs/protocol.md says
        for _ in 0..120 {
            assert_eq!(pace.take(start), Ok(()));
        }
        // then 60 a minute: one a second
        let wait = pace.take(start).unwrap_err();
        assert_eq!(wait, Duration::from_secs(1));
        // Half the wait is not enough; all of it is.
        assert!(pace.take(start + wait / 2).is_err());
        assert_eq!(pace.take(start + wait), Ok(()));
        assert!(pace.take(start + wait).is_err());
    }

    #[test]
    fn a_quiet_time_gives_back_the_burst_and_no_more() {
        let start = Instant::now();
        let mut pace = Pace::new(start);
        for _ in 0..BURST as usize {
            pace.take(start).unwrap();
        }
        let later = start + Duration::from_secs(3_600);
        for _ in 0..BURST as usize {
            assert_eq!(pace.take(later), Ok(()));
        }
        assert!(pace.take(later).is_err());
    }
}
