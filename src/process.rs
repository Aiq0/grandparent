use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::cli::Config;

pub(crate) struct RunStats {
    pub(crate) exit_code: i32,
    pub(crate) max_rss: i64,
    pub(crate) cpu_time: i64,
    pub(crate) real_time: u128,
    pub(crate) timeouted: bool,
}

fn wait_child(pid: libc::pid_t, flags: libc::c_int) -> io::Result<Option<(libc::c_int, libc::rusage)>> {
    loop {
        let mut status = 0;
        let mut usage = std::mem::MaybeUninit::uninit();

        match unsafe { libc::wait4(pid, &mut status, flags, usage.as_mut_ptr()) } {
            0 => return Ok(None),
            r if r > 0 => return Ok(Some((status, unsafe { usage.assume_init() }))),
            _ => {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
    }
}

fn wait_with_deadline(
    pid: libc::pid_t,
    start: Instant,
    limit: Duration,
) -> io::Result<Option<(libc::c_int, libc::rusage)>> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as libc::c_int };
    if fd >= 0 {
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut pfd = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };

        loop {
            let remaining = limit.saturating_sub(start.elapsed());
            let ts = libc::timespec { tv_sec: remaining.as_secs() as _, tv_nsec: remaining.subsec_nanos() as _ };

            let ready = unsafe { libc::ppoll(&mut pfd, 1, &ts, std::ptr::null()) };
            if ready == 0 {
                // Check for an already exited child even when ppoll reported a deadline.
                return wait_child(pid, libc::WNOHANG);
            }
            if ready > 0 {
                if pfd.revents & libc::POLLIN == 0 {
                    return Err(io::Error::other("unexpected pidfd poll event"));
                }
                return wait_child(pid, 0);
            }

            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    let err = io::Error::last_os_error();
    let _ = writeln!(io::stderr(), "grandparent: pidfd_open failed: {err}; falling back to polling");

    // Older kernels (or an outer sandbox) may not support pidfd_open.
    loop {
        let remaining = limit.saturating_sub(start.elapsed());
        let result = wait_child(pid, libc::WNOHANG)?;
        if result.is_some() || remaining.is_zero() {
            return Ok(result);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}

fn kill_child(pid: libc::pid_t) -> io::Result<()> {
    if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
        return Ok(());
    }
    Err(io::Error::last_os_error())
}

fn cpu_timed_out(cpu_ms: i64, limit_ms: u64, exit_code: i32) -> bool {
    let hard_limit_ms = limit_ms.div_ceil(1000).saturating_mul(1000);

    cpu_ms >= 0 && (cpu_ms as u64 >= limit_ms || (exit_code == -libc::SIGKILL && cpu_ms as u64 >= hard_limit_ms - 15))
}

pub(crate) fn parent_main(pid: libc::pid_t, cfg: &Config, start: Instant) -> io::Result<RunStats> {
    let mut sent_kill = false;

    let result = match cfg.real_time_ms {
        Some(ms) => wait_with_deadline(pid, start, Duration::from_millis(ms)),
        _ => wait_child(pid, 0),
    };

    let (status, usage) = match result {
        Ok(Some(result)) => result,
        Ok(_) => {
            // The child has not been reaped, so its PID cannot be reused here.
            match kill_child(pid) {
                Ok(()) => sent_kill = true,
                Err(err) if err.raw_os_error() == Some(libc::ESRCH) => (),
                Err(err) => return Err(err),
            }
            wait_child(pid, 0)?.expect("blocking wait4 must reap a child")
        }
        Err(err) => {
            if err.raw_os_error() != Some(libc::ECHILD) && kill_child(pid).is_ok() {
                let _ = wait_child(pid, 0);
            }
            return Err(err);
        }
    };

    let cpu_ms = (usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) * 1000
        + (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1000;
    let exit_code = if libc::WIFSIGNALED(status) { -libc::WTERMSIG(status) } else { libc::WEXITSTATUS(status) };
    let timeouted = (sent_kill && exit_code == -libc::SIGKILL)
        || cfg.cpu_time_ms.is_some_and(|cpu_limit_ms| cpu_timed_out(cpu_ms, cpu_limit_ms, exit_code));

    Ok(RunStats {
        exit_code,
        max_rss: usage.ru_maxrss * 1024 / 1000,
        cpu_time: cpu_ms,
        real_time: start.elapsed().as_millis(),
        timeouted,
    })
}
