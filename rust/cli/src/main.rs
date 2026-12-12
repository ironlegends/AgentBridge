use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(windows)]
    if args.first().is_some_and(|arg| arg == "start") {
        use std::io::{stderr, stdin, stdout};
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
        use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_DISK, FILE_TYPE_PIPE};

        // The host uses NUL, but Windows can still pass it the launcher's original pipes.
        for handle in [stdin().as_raw_handle(), stdout().as_raw_handle(), stderr().as_raw_handle()] {
            // SAFETY: Only change inheritance on redirected handles in this short-lived CLI.
            if matches!(unsafe { GetFileType(handle) }, FILE_TYPE_PIPE | FILE_TYPE_DISK)
                && unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0
            {
                eprintln!("agent-bridge: cannot isolate redirected I/O: {}", std::io::Error::last_os_error());
                return ExitCode::FAILURE;
            }
        }
    }
    match agent_bridge::run_cli(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("agent-bridge: {error}");
            ExitCode::FAILURE
        }
    }
}
