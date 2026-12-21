use std::io;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::deadline;
use crate::git_url::{interrupt_pending, isolate_process, stop_child};

pub(crate) struct Process {
    pub(crate) stdin: Option<ChildStdin>,
    pub(crate) stdout: Option<ChildStdout>,
    wait: Wait,
}

enum Wait {
    Local(Child),
    Remote {
        stop: Sender<()>,
        worker: Option<JoinHandle<io::Result<ExitStatus>>>,
    },
}

impl Process {
    pub(crate) fn spawn(command: &mut Command, remote: bool) -> io::Result<Self> {
        // With a deadline every child is watched, so a stalled pipe can be unblocked by killing it.
        let watched = remote || deadline::active();
        if remote && interrupt_pending() {
            return Err(io::Error::other("HTTPS Git scan interrupted"));
        }
        if watched {
            isolate_process(command);
        }
        deadline::check().map_err(io::Error::other)?;
        let mut child = command.spawn()?;
        let (stdin, stdout) = (child.stdin.take(), child.stdout.take());
        let wait = if watched {
            let (stop, stopped) = mpsc::channel();
            let mut child = Unreaped(Some(child));
            // Watch on another thread so cancellation can unblock a read on a Git pipe.
            let worker = thread::Builder::new().spawn(move || {
                loop {
                    if interrupt_pending() {
                        return Err(io::Error::other(if remote {
                            "HTTPS Git scan interrupted"
                        } else {
                            "scan interrupted"
                        }));
                    }
                    if deadline::expired() {
                        return Err(io::Error::other("scan deadline exceeded"));
                    }
                    if let Some(status) = child.0.as_mut().expect("live Git child").try_wait()? {
                        child.0.take();
                        return Ok(status);
                    }
                    if !matches!(
                        stopped.recv_timeout(Duration::from_millis(25)),
                        Err(RecvTimeoutError::Timeout)
                    ) {
                        return Err(io::Error::other("Git process stopped"));
                    }
                }
            })?;
            Wait::Remote {
                stop,
                worker: Some(worker),
            }
        } else {
            Wait::Local(child)
        };
        Ok(Self {
            stdin,
            stdout,
            wait,
        })
    }

    pub(crate) fn kill(&mut self) {
        match &mut self.wait {
            Wait::Local(child) => {
                let _ = child.kill();
            }
            Wait::Remote { stop, .. } => {
                let _ = stop.send(());
            }
        }
    }

    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        self.stdin.take();
        match &mut self.wait {
            Wait::Local(child) => child.wait(),
            Wait::Remote { worker, .. } => worker
                .take()
                .expect("Git process has one waiter")
                .join()
                .map_err(|_| io::Error::other("Git process watcher failed"))?,
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if matches!(
            &self.wait,
            Wait::Remote {
                worker: Some(_),
                ..
            }
        ) {
            self.kill();
            let _ = self.wait();
        }
    }
}

struct Unreaped(Option<Child>);

impl Drop for Unreaped {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            stop_child(child);
        }
    }
}
