//! Reading a source on a thread of its own.

use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use mola_core::{Capture, CaptureStats, Captured};

/// Blocks that can wait to be taken.
const QUEUE: usize = 4;

/// Runs another [`Capture`] on a thread of its own, so that it can take as long as
/// it likes: deadlines are kept all the same.
///
/// For sources that may wait, but cannot say for how long, such as a pipe from
/// another program. Without it, timeouts are not noticed while nothing arrives.
///
/// ```no_run
/// use mola_io::{Background, ChunkReader};
///
/// // As in `tcpdump -w - | program`.
/// let mut capture = Background::new(|| ChunkReader::new(std::io::stdin()));
/// # let _ = &mut capture;
/// ```
///
/// Once dropped, the thread ends when its source hands over something.
#[derive(Debug)]
pub struct Background<C: Capture> {
    receive: Receiver<Result<Captured<C::Block>, C::Error>>,
    stats: Arc<Mutex<CaptureStats>>,
    thread: Option<JoinHandle<()>>,
    finished: bool,
}

impl<C> Background<C>
where
    C: Capture,
    C::Block: 'static,
    C::Error: Send + 'static,
{
    /// Opens the source on a new thread, as that may already have to wait. If it
    /// fails, the error comes instead of the first packets.
    pub fn new(open: impl FnOnce() -> Result<C, C::Error> + Send + 'static) -> Self {
        let (send, receive) = sync_channel(QUEUE);
        let stats = Arc::new(Mutex::new(CaptureStats::default()));
        let shared = Arc::clone(&stats);
        let thread = std::thread::spawn(move || {
            let mut capture = match open() {
                Ok(capture) => capture,
                Err(error) => {
                    let _ = send.send(Err(error));
                    return;
                }
            };
            loop {
                let next = capture.next(Instant::now() + Duration::from_secs(1));
                *shared.lock().unwrap_or_else(PoisonError::into_inner) = capture.stats();
                let last = matches!(next, Ok(Captured::End) | Err(_));
                // An error here means that nobody listens any more.
                if send.send(next).is_err() || last {
                    return;
                }
            }
        });
        Self {
            receive,
            stats,
            thread: Some(thread),
            finished: false,
        }
    }
}

impl<C: Capture> Capture for Background<C> {
    type Block = C::Block;
    type Error = C::Error;

    fn next(&mut self, deadline: Instant) -> Result<Captured<C::Block>, C::Error> {
        if self.finished {
            return Ok(Captured::End);
        }
        let wait = deadline.saturating_duration_since(Instant::now());
        let next = match self.receive.recv_timeout(wait) {
            Ok(next) => next,
            Err(RecvTimeoutError::Timeout) => return Ok(Captured::Idle),
            Err(RecvTimeoutError::Disconnected) => {
                // It ended without saying so.
                if let Some(Err(panic)) = self.thread.take().map(JoinHandle::join) {
                    std::panic::resume_unwind(panic);
                }
                Ok(Captured::End)
            }
        };
        self.finished = matches!(next, Ok(Captured::End) | Err(_));
        next
    }

    fn stats(&mut self) -> CaptureStats {
        *self.stats.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
