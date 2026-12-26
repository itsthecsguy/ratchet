//! File systems that make every call wait: a network share, a folder of
//! Windows seen from WSL, a shared folder of a virtual machine. There the
//! time goes by in waiting and not in the processor, so many calls can be
//! under way at once, whatever the number of processors.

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
#[derive(Default)]
pub(crate) struct Sample {
    looks: usize,
    slow: usize,
}

impl Sample {
    pub(crate) fn time<T>(&mut self, look: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let seen = look();
        self.looks += 1;
        self.slow += usize::from(start.elapsed() >= SLOW_CALL);
        seen
    }

    /// Whether the file system makes calls wait.
    pub(crate) fn waits(&self) -> bool {
        self.looks >= SAMPLE && self.slow >= self.looks.div_ceil(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
