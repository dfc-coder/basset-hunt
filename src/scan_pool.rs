use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, Receiver};

use anyhow::{Context, Result};
use rayon::{ThreadPool, ThreadPoolBuilder};

pub(crate) enum PendingResults {
    Emit,
    Discard,
}

pub(crate) struct ScanPool {
    pool: ThreadPool,
}

impl ScanPool {
    pub(crate) fn new(threads: usize) -> Option<Self> {
        (threads > 1)
            .then(|| ThreadPoolBuilder::new().num_threads(threads).build().ok())
            .flatten()
            .map(|pool| Self { pool })
    }

    pub(crate) fn run_ordered<J, R, N, P, C>(
        &self,
        window: usize,
        budget: u64,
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
        C: FnMut(std::thread::Result<R>) -> Result<()>,
    {
        self.pool.in_place_scope_fifo(|scope| {
            let mut pending: VecDeque<(Receiver<std::thread::Result<R>>, u64)> = VecDeque::new();
            let mut pending_bytes = 0u64;
            let mut admission_error = None;
            let mut failure = None;
            let mut exhausted = false;

            loop {
                if exhausted || admission_error.is_some() || failure.is_some() {
                    break;
                }
                let item = match next() {
                    Ok(Some(item)) => item,
                    Ok(None) => {
                        exhausted = true;
                        continue;
                    }
                    Err(error) => {
                        admission_error = Some(error);
                        break;
                    }
                };
                let (job, reservation) = item;
                while pending.len() >= window
                    || (pending_bytes > 0 && pending_bytes.saturating_add(reservation) > budget)
                {
                    if let Err(error) = receive_next(&mut pending, &mut pending_bytes, &mut consume)
                    {
                        failure = Some(error);
                        break;
                    }
                }
                if failure.is_some() {
                    break;
                }
                let (sender, receiver) = mpsc::sync_channel(1);
                let process = &process;
                scope.spawn_fifo(move |_| {
                    let result = catch_unwind(AssertUnwindSafe(|| process(job)));
                    let _ = sender.send(result);
                });
                pending_bytes = pending_bytes.saturating_add(reservation);
                pending.push_back((receiver, reservation));
            }

            while !pending.is_empty() {
                if failure.is_some()
                    || (admission_error.is_some()
                        && matches!(pending_results, PendingResults::Discard))
                {
                    let (receiver, reservation) = pending.pop_front().expect("pending item exists");
                    let _ = receiver.recv();
                    pending_bytes = pending_bytes.saturating_sub(reservation);
                } else if let Err(error) =
                    receive_next(&mut pending, &mut pending_bytes, &mut consume)
                {
                    failure = Some(error);
                }
            }
            if let Some(error) = failure {
                Err(error)
            } else if let Some(error) = admission_error {
                Err(error)
            } else {
                Ok(())
            }
        })
    }
}

fn receive_next<R, C>(
    pending: &mut VecDeque<(Receiver<std::thread::Result<R>>, u64)>,
    pending_bytes: &mut u64,
    consume: &mut C,
) -> Result<()>
where
    C: FnMut(std::thread::Result<R>) -> Result<()>,
{
    let (receiver, reservation) = pending
        .pop_front()
        .context("ordered pool has no pending result")?;
    let result = receiver
        .recv()
        .context("ordered pool result channel closed unexpectedly")?;
    *pending_bytes = pending_bytes
        .checked_sub(reservation)
        .context("invalid ordered pool reservation")?;
    consume(result)
}
