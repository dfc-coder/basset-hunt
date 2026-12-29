use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;

use anyhow::{Context, Result, ensure};

/// How to handle pending results when job admission fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingResults {
    Emit,
    Discard,
}

/// Backpressure limits for the scan pool.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Maximum number of pending jobs. Must be nonzero.
    pub window: usize,
    /// Reservation budget in bytes. Oversized jobs are allowed
    /// when no bytes are currently reserved.
    pub budget: u64,
}

pub(crate) struct ScanPool {
    threads: usize,
}

impl ScanPool {
    /// Returns `None` when there is nothing to parallelize, so the caller can run sequentially.
    pub(crate) fn new(threads: usize) -> Option<Self> {
        (threads > 1).then_some(Self { threads })
    }

    /// Processes jobs concurrently and consumes results in submission order.
    ///
    /// If no worker thread can be started, jobs run on the calling thread, one at a time.
    /// A job that panics ends the run with an error instead of a result.
    ///
    /// Admission failures follow the `pending_results` policy.
    /// Errors while receiving or consuming results discard pending results
    /// and take precedence over admission errors.
    pub(crate) fn run_ordered<J, R, N, P, C>(
        &self,
        limits: Limits,
        mut next: N,
        process: P,
        mut consume: C,
        pending_results: PendingResults,
    ) -> Result<()>
    where
        J: Send,
        R: Send,
        N: FnMut() -> Result<Option<(J, u64)>>,
        P: Fn(J) -> R + Sync,
        C: FnMut(R) -> Result<()>,
    {
        ensure!(limits.window > 0, "ordered pool window must be at least 1");

        // Declared before the scope so the workers can borrow them.
        let (tasks, inbox) = mpsc::channel::<Task<J, R>>();
        let inbox = Mutex::new(inbox);
        let (inbox, process) = (&inbox, &process);

        thread::scope(|scope| {
            let mut workers = 0;
            for _ in 0..self.threads {
                let started =
                    thread::Builder::new().spawn_scoped(scope, move || work(inbox, process));
                workers += usize::from(started.is_ok());
            }
            if workers == 0 {
                eprintln!("basset: could not start worker threads; scanning on one thread");
            }

            let mut queue = OrderedQueue::new();
            let mut admission_error = None;
            let mut failure = None;

            loop {
                let (job, reservation) = match next() {
                    Ok(Some(item)) => item,
                    Ok(None) => break,
                    Err(error) => {
                        admission_error = Some(error);
                        break;
                    }
                };

                // Make room by consuming the oldest results first.
                while queue.is_full_for(reservation, limits) {
                    if let Err(error) = queue.consume_oldest(&mut consume) {
                        failure = Some(error);
                        break;
                    }
                }

                // Stop admitting jobs but drain pending results below.
                if failure.is_some() {
                    break;
                }

                // Buffer one result so the worker doesn't block on the consumer.
                let (sender, receiver) = mpsc::sync_channel(1);
                if workers == 0 {
                    let _ = sender.send(process(job));
                } else {
                    let _ = tasks.send((job, sender));
                }
                queue.push(receiver, reservation);
            }
            // Workers leave once the queued tasks are done.
            drop(tasks);

            // Drain pending results according to the failure policy.
            while !queue.is_empty() {
                let discard = failure.is_some()
                    || (admission_error.is_some() && pending_results == PendingResults::Discard);

                if discard {
                    let _ = queue.take_oldest();
                } else if let Err(error) = queue.consume_oldest(&mut consume) {
                    failure = Some(error);
                }
            }

            match (failure, admission_error) {
                (Some(error), _) | (None, Some(error)) => Err(error),
                (None, None) => Ok(()),
            }
        })
    }
}

type Task<J, R> = (J, SyncSender<R>);

/// Runs queued tasks until the queue is closed and empty.
fn work<J, R>(inbox: &Mutex<Receiver<Task<J, R>>>, process: &impl Fn(J) -> R) {
    loop {
        // The lock is held while waiting for a task, never while running one.
        let task = inbox.lock().ok().and_then(|tasks| tasks.recv().ok());
        let Some((job, sender)) = task else {
            return;
        };
        // A panic drops `sender`, which the consumer sees as a failed job.
        if let Ok(result) = catch_unwind(AssertUnwindSafe(|| process(job))) {
            let _ = sender.send(result);
        }
    }
}

struct InFlight<R> {
    result: Receiver<R>,
    reservation: u64,
}

/// Keeps pending results in submission order and tracks their reservations.
struct OrderedQueue<R> {
    in_flight: VecDeque<InFlight<R>>,
    reserved_bytes: u64,
}

impl<R> OrderedQueue<R> {
    fn new() -> Self {
        Self {
            in_flight: VecDeque::new(),
            reserved_bytes: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.in_flight.is_empty()
    }

    fn is_full_for(&self, reservation: u64, limits: Limits) -> bool {
        // Allow an oversized reservation when no bytes are reserved.
        self.in_flight.len() >= limits.window
            || (self.reserved_bytes > 0
                && self.reserved_bytes.saturating_add(reservation) > limits.budget)
    }

    fn push(&mut self, result: Receiver<R>, reservation: u64) {
        self.reserved_bytes = self.reserved_bytes.saturating_add(reservation);
        self.in_flight.push_back(InFlight {
            result,
            reservation,
        });
    }

    /// Waits for the oldest submitted job.
    fn take_oldest(&mut self) -> Result<R> {
        let InFlight {
            result,
            reservation,
        } = self
            .in_flight
            .pop_front()
            .context("ordered pool has no pending result")?;

        // Release the reservation even if recv() fails.
        self.reserved_bytes = self
            .reserved_bytes
            .checked_sub(reservation)
            .context("invalid ordered pool reservation")?;

        result
            .recv()
            .context("ordered pool result channel closed unexpectedly")
    }

    fn consume_oldest<C>(&mut self, consume: &mut C) -> Result<()>
    where
        C: FnMut(R) -> Result<()>,
    {
        let result = self.take_oldest()?;
        consume(result)
    }
}
