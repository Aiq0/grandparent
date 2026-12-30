use std::io::{self, Write};
use std::process::exit;
use std::time::Instant;

mod child;
mod cli;
mod landlock;
mod limits;
mod privileges;
mod process;
mod seccomp;
mod sys;

fn abort_child(pid: libc::pid_t) {
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
        libc::kill(pid, libc::SIGKILL);
    }

    loop {
        let mut status = 0;
        if unsafe { libc::waitpid(pid, &mut status, 0) } >= 0 {
            break;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
}

fn main() {
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };

    let cfg = cli::parse_args();
    if let Err(e) = privileges::validate(&cfg) {
        match e {
            privileges::ValidationError::Policy(msg) => cli::usage_error(&msg),
            privileges::ValidationError::Runtime(msg) => {
                eprintln!("grandparent: {msg}");
                exit(125);
            }
        }
    }

    let start = Instant::now();

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        eprintln!("grandparent: fork failed: {}", std::io::Error::last_os_error());
        exit(125);
    }
    if pid == 0 {
        child::child_main(&cfg);
    }

    let _ = unsafe { libc::setpgid(pid, pid) };

    if let Err(e) = privileges::trim_parent_caps(&cfg) {
        abort_child(pid);
        eprintln!("grandparent: could not reduce parent capabilities: {}", io::Error::from_raw_os_error(e));
        exit(125);
    }

    let run_stats = process::parent_main(pid, &cfg, start).unwrap_or_else(|e| {
        eprintln!("grandparent: could not supervise child: {e}");
        exit(125);
    });

    if let Some(path) = &cfg.stats {
        let stats = format!(
            "{{\"exit_code\":{},\"max_rss\":{},\"cpu_time\":{},\"real_time\":{},\"timeouted\":{}}}",
            run_stats.exit_code, run_stats.max_rss, run_stats.cpu_time, run_stats.real_time, run_stats.timeouted
        );

        let result = if path == "-" {
            let mut stdout = io::stdout().lock();
            stdout.write_all(stats.as_bytes()).and_then(|()| stdout.flush())
        } else {
            std::fs::write(path, stats)
        };

        if let Err(e) = result {
            eprintln!("grandparent: could not write stats: {e}");
            exit(1);
        }
    }

    exit(run_stats.exit_code);
}
