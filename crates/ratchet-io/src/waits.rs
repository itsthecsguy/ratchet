//! File systems that make every call wait: a network share, a folder of
//! Windows seen from WSL, a shared folder of a virtual machine. There the
//! time goes by in waiting and not in the processor, so many calls can be
//! under way at once, whatever the number of processors.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A look at a file that takes this long has waited: a local disk answers in
/// a few microseconds.
const SLOW_CALL: Duration = Duration::from_micros(50);

/// The looks to time before anything is said about the others. Half of them
/// have to be slow: one may only have been interrupted.
pub(crate) const SAMPLE: usize = 8;

/// The most looks that are under way at a time where they wait.
pub(crate) const THREADS: usize = 32;

/// Times looks that are made anyway, to tell what the next ones will take.
pub(crate) struct Sample {
    slow_from: Duration,
    looks: usize,
    slow: usize,
}

impl Default for Sample {
    fn default() -> Sample {
        Sample::slow_from(SLOW_CALL)
    }
}

impl Sample {
    /// Counts a look as slow that takes this long.
    pub(crate) fn slow_from(slow_from: Duration) -> Sample {
        Sample { slow_from, looks: 0, slow: 0 }
    }

    pub(crate) fn time<T>(&mut self, look: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let seen = look();
        self.looks += 1;
        self.slow += usize::from(start.elapsed() >= self.slow_from);
        seen
    }

    /// Whether the file system makes calls wait.
    pub(crate) fn waits(&self) -> bool {
        self.looks >= SAMPLE && self.slow >= self.looks.div_ceil(2)
    }
}

/// `look` of each of `items`, in the order of `items`, on up to `threads`
/// threads with this one. What a thread did not bring back (it could not be
/// started, it panicked) is looked at here, so nothing is left out.
pub(crate) fn side_by_side<T: Sync, R: Send>(threads: usize, items: &[T], look: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = threads.min(items.len());
    if threads <= 1 {
        return items.iter().map(look).collect();
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let mut seen = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(i) else { return seen };
            seen.push((i, look(item)));
        }
    };
    let mut all: Vec<Option<R>> = items.iter().map(|_| None).collect();
    std::thread::scope(|scope| {
        let others: Vec<_> =
            (1..threads).map_while(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok()).collect();
        let own = work();
        for (i, seen) in own.into_iter().chain(others.into_iter().filter_map(|t| t.join().ok()).flatten()) {
            all[i] = Some(seen);
        }
    });
    items.iter().zip(all).map(|(item, seen)| seen.unwrap_or_else(|| look(item))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn a_file_system_waits_when_half_of_the_first_looks_did() {
        let sample = |slow: usize, fast: usize| {
            let mut sample = Sample::default();
            for _ in 0..slow {
                assert_eq!(sample.time(|| std::thread::sleep(Duration::from_millis(1))), ());
            }
            // Not timed: a busy machine may interrupt a look that does nothing.
            sample.looks += fast;
            sample.waits()
        };
        assert!(sample(4, 4) && sample(8, 0) && sample(7, 6));
        assert!(!sample(0, 0) && !sample(7, 0) && !sample(3, 5) && !sample(6, 7));
    }

    #[test]
    fn side_by_side_gives_what_one_after_the_other_gives() {
        let items: Vec<usize> = (0..100).collect();
        let threads = Mutex::new(std::collections::HashSet::new());
        let look = |i: &usize| {
            std::thread::sleep(Duration::from_millis(1));
            threads.lock().unwrap().insert(std::thread::current().id());
            i * 2
        };
        let doubled: Vec<usize> = items.iter().map(|i| i * 2).collect();
        assert_eq!(side_by_side(1, &items, look), doubled);
        assert_eq!(threads.lock().unwrap().len(), 1);
        assert_eq!(side_by_side(THREADS, &items, look), doubled);
        assert!(threads.lock().unwrap().len() > 4);
        assert_eq!(side_by_side(THREADS, &items[..0], look), Vec::<usize>::new());
        assert_eq!(side_by_side(THREADS, &items[..3], look), [0, 2, 4]);
    }

    #[test]
    fn what_a_thread_does_not_bring_back_is_looked_at_again() {
        let items: Vec<usize> = (0..64).collect();
        let me = std::thread::current().id();
        let seen = side_by_side(8, &items, |i| {
            std::thread::sleep(Duration::from_millis(1));
            // Not a panic: that would print into the output of the tests.
            if std::thread::current().id() != me && i % 5 == 0 {
                std::panic::resume_unwind(Box::new("lost"));
            }
            *i
        });
        assert_eq!(seen, items);
    }
}
