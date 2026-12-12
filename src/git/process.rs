use std::io;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::git_url::{interrupt_pending, isolate_process, stop_child};

pub(super) struct Process {
    pub(super) stdin: Option<ChildStdin>,
    pub(super) stdout: Option<ChildStdout>,
    wait: Wait,
}

enum Wait {
    Local(Child),
    Remote { stop: Sender<()>, worker: Option<JoinHandle<io::Result<ExitStatus>>> },
}

impl Process {
    pub(super) fn spawn(command: &mut Command, remote: bool) -> io::Result<Self> {
        if remote {
            if interrupt_pending() { return Err(io::Error::other("HTTPS Git scan interrupted")); }
            isolate_process(command);
        }
        let mut child = command.spawn()?;
        let (stdin, stdout) = (child.stdin.take(), child.stdout.take());
        let wait = if remote {
            let (stop, stopped) = mpsc::channel();
            let mut child = Unreaped(Some(child));
            // Watch on another thread so cancellation can unblock a read on a Git pipe.
            let worker = thread::Builder::new().spawn(move || {
                loop {
                    if interrupt_pending() { return Err(io::Error::other("HTTPS Git scan interrupted")); }
                    if let Some(status) = child.0.as_mut().expect("live Git child").try_wait()? {
                        child.0.take();
                        return Ok(status);
                    }
                    if !matches!(stopped.recv_timeout(Duration::from_millis(25)), Err(RecvTimeoutError::Timeout)) {
                        return Err(io::Error::other("Git process stopped"));
                    }
                }
            })?;
            Wait::Remote { stop, worker: Some(worker) }
        } else {
            Wait::Local(child)
        };
        Ok(Self { stdin, stdout, wait })
    }

    pub(super) fn kill(&mut self) {
        match &mut self.wait {
            Wait::Local(child) => { let _ = child.kill(); }
            Wait::Remote { stop, .. } => { let _ = stop.send(()); }
        }
    }

    pub(super) fn wait(&mut self) -> io::Result<ExitStatus> {
        self.stdin.take();
        match &mut self.wait {
            Wait::Local(child) => child.wait(),
            Wait::Remote { worker, .. } => worker.take().expect("Git process has one waiter").join()
                .map_err(|_| io::Error::other("Git process watcher failed"))?,
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if matches!(&self.wait, Wait::Remote { worker: Some(_), .. }) {
            self.kill();
            let _ = self.wait();
        }
    }
}

struct Unreaped(Option<Child>);

impl Drop for Unreaped {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 { stop_child(child); }
    }
}
