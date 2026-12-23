//! Single-use process. The guest never owns the authenticated request or any
//! file handles. The parent treats every frame, including the final one, as input.
use super::{guest, MAX_OUTPUT, MAX_SOURCE};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) const ROLE: &str = "__code-mode-worker-v1";
const FAILED: &str = "CODE_MODE_EXECUTION_FAILED";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Frame {
    Read(Value),
    Result(Value),
}

fn receive<T: DeserializeOwned>(mut input: impl BufRead, limit: usize) -> Option<T> {
    let mut line = Vec::new();
    input.by_ref().take(limit as u64 + 1).read_until(b'\n', &mut line).ok()?;
    if line.pop()? != b'\n' { return None; }
    serde_json::from_slice(&line).ok()
}

fn send(mut output: impl Write, value: &impl Serialize) -> Option<()> {
    let mut line = serde_json::to_vec(value).ok()?;
    line.push(b'\n');
    output.write_all(&line).ok()?;
    output.flush().ok()
}

pub(crate) fn serve() -> Option<()> {
    let source: String = receive(io::stdin().lock(), MAX_SOURCE * 6 + 2)?;
    if source.len() > MAX_SOURCE { return None; }
    let value = guest::run(&source, |args| {
        send(io::stdout().lock(), &Frame::Read(args))?;
        receive(io::stdin().lock(), crate::read_batches::MAX_ITEM)
    })?;
    send(io::stdout().lock(), &Frame::Result(value))
}

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn run(
    code: &str, deadline: Instant, cancelled: &(dyn Fn() -> bool + Sync),
    read: impl FnMut(Value) -> Result<Value, &'static str>,
) -> Result<Value, &'static str> {
    run_guarded(code, deadline, cancelled, read, |_| Ok(()), |_, _| true)
}

// The experimental engine supplies a process envelope. Existing callers retain their contract.
pub(super) fn run_guarded<G: Send>(
    code: &str, deadline: Instant, cancelled: &(dyn Fn() -> bool + Sync),
    mut read: impl FnMut(Value) -> Result<Value, &'static str>,
    guard: impl FnOnce(&Child) -> io::Result<G>, within: fn(&G, &Child) -> bool,
) -> Result<Value, &'static str> {
    #[cfg(target_os = "linux")]
    let exe = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let exe = std::env::current_exe().map_err(|_| FAILED)?;
    let mut command = Command::new(&exe);
    command.arg(ROLE).current_dir(exe.parent().ok_or(FAILED)?).env_clear()
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut worker = Worker(command.spawn().map_err(|_| FAILED)?);
    // The new process is trusted startup blocked on stdin. No guest bytes before admission.
    let guard = guard(&worker.0).map_err(|_| FAILED)?;
    if cancelled() || Instant::now() >= deadline { return Err(FAILED); }
    let mut input = worker.0.stdin.take().ok_or(FAILED)?;
    let mut output = BufReader::new(worker.0.stdout.take().ok_or(FAILED)?);
    std::thread::scope(|scope| {
        // Keep the authority on this thread. A watchdog owns the child and
        // breaks blocking pipe I/O on timeout, cancellation or parent unwind.
        let (stop, signal) = std::sync::mpsc::channel::<()>();
        let watch = std::thread::Builder::new().spawn_scoped(scope, move || {
            loop {
                // Recheck even after exit: a short program may finish between watchdog ticks.
                let status = worker.0.try_wait();
                if !within(&guard, &worker.0) { return false; }
                match status {
                    Ok(Some(status)) => return status.success(),
                    Err(_) => return false,
                    _ => {}
                }
                if cancelled() || Instant::now() >= deadline
                    || !matches!(signal.recv_timeout(Duration::from_millis(10)),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)) {
                    return false;
                }
            }
        }).map_err(|_| FAILED)?;
        send(&mut input, &code).ok_or(FAILED)?;
        let value = loop {
            match receive(&mut output, MAX_OUTPUT + 32).ok_or(FAILED)? {
                Frame::Read(args) => send(&mut input, &read(args)?).ok_or(FAILED)?,
                Frame::Result(value) if value.to_string().len() <= MAX_OUTPUT => break value,
                Frame::Result(_) => return Err(FAILED),
            }
        };
        drop(input);
        if !watch.join().map_err(|_| FAILED)? { return Err(FAILED); }
        drop(stop);
        Ok(value)
    })
}
