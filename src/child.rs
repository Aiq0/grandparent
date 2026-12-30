use std::collections::BTreeMap;
use std::ffi::{CString, OsString, c_char, c_int};
use std::fs::File;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;

use crate::cli::Config;
use crate::landlock::build_landlock;
use crate::limits::{self, CAP_SETGID, CAP_SETUID, apply_rlimits};
use crate::privileges;
use crate::seccomp::{build_seccomp, install_seccomp};
use crate::sys::{check, cstring, last_errno};

struct Prepared {
    program: CString,
    args: Vec<CString>,
    env: Vec<CString>,
    io: [Option<c_int>; 3],
    landlock: Option<c_int>,
    seccomp: Option<Vec<libc::sock_filter>>,
}

fn report_error(fd: i32, stage: &str, errno: i32) {
    let mut f = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
    let _ = writeln!(f, "grandparent: {stage}: errno {errno}");
}

fn open_opt(path: &Option<OsString>, flags: c_int) -> Result<Option<c_int>, i32> {
    let Some(path) = path else { return Ok(None) };
    let path = cstring(path.as_bytes())?;
    let fd = unsafe { libc::open(path.as_ptr(), flags, 0o666) };
    check(fd)?;

    Ok(Some(fd))
}

fn prepare(cfg: &Config) -> Result<Prepared, i32> {
    let program = cstring(cfg.program.as_bytes())?;
    let args = cfg.args.iter().map(|a| cstring(a.as_bytes())).collect::<Result<_, _>>()?;

    let mut vars: BTreeMap<OsString, OsString> =
        if cfg.empty_env { BTreeMap::new() } else { std::env::vars_os().collect() };
    vars.extend(cfg.env.iter().cloned());

    let mut env = Vec::with_capacity(vars.len());
    for (key, val) in vars {
        let key = key.as_bytes();
        if key.contains(&b'=') {
            return Err(libc::EINVAL);
        }
        let entry = [key, &b"="[..], val.as_bytes()].concat();
        env.push(cstring(&entry)?);
    }

    let seccomp = build_seccomp(cfg, unsafe { libc::getpid() })?;

    let io = [
        open_opt(&cfg.io[0], libc::O_RDONLY)?,
        open_opt(&cfg.io[1], libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC)?,
        open_opt(&cfg.io[2], libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC)?,
    ];

    let landlock = build_landlock(cfg)?;

    Ok(Prepared { program, args, env, io, landlock, seccomp })
}

fn apply_stdio(cfg: &Config, io: &[Option<c_int>; 3]) -> Result<(), i32> {
    for (to, fd) in io.iter().enumerate() {
        let Some(fd) = *fd else { continue };
        let res = check(unsafe { libc::dup2(fd, to as c_int) });
        unsafe { libc::close(fd) };
        res?;
    }

    if cfg.stderr_to_stdout {
        check(unsafe { libc::dup2(1, 2) })?;
    }

    Ok(())
}

fn setup(cfg: &Config, p: &Prepared) -> Result<(), (&'static str, i32)> {
    let target_uid = cfg.setuid.unwrap_or_else(|| unsafe { libc::geteuid() });
    let nonroot_target = target_uid != 0;
    let require_no_new_privs = p.landlock.is_some()
        || cfg.drop_caps
        || p.seccomp.is_some()
        || (nonroot_target && (cfg.setuid.is_some() || limits::get_caps().map_err(|e| ("capabilities", e))?.any()));

    if require_no_new_privs {
        check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64) })
            .map_err(|e| ("no_new_privs", e))?;
    }

    if let Some(fd) = p.landlock {
        let r = check(unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd, 0u32) });
        unsafe { libc::close(fd) };
        r.map_err(|e| ("landlock", e))?;
    }

    if cfg.drop_caps {
        limits::drop_bounding_caps();
    }

    if nonroot_target {
        let keep = if cfg.setuid.is_some() { CAP_SETUID | CAP_SETGID } else { 0 };
        limits::retain_caps(keep).map_err(|e| ("capabilities", e))?;
    }

    privileges::switch_identity(cfg)?;

    if nonroot_target || cfg.drop_caps {
        limits::clear_caps().map_err(|e| ("clear_caps", e))?;
    }

    apply_rlimits(cfg).map_err(|e| ("setrlimit", e))?;
    apply_stdio(cfg, &p.io).map_err(|e| ("stdio", e))?;

    if let Some(ins) = &p.seccomp {
        install_seccomp(ins).map_err(|e| ("seccomp", e))?;
    }

    Ok(())
}

pub(crate) fn child_main(cfg: &Config) -> ! {
    let errfd = unsafe { libc::fcntl(2, libc::F_DUPFD_CLOEXEC, 3) }.max(2);

    if unsafe { libc::setpgid(0, 0) } != 0 {
        report_error(errfd, "setpgid", last_errno());
        unsafe { libc::_exit(125) };
    }

    let p = prepare(cfg).unwrap_or_else(|e| {
        report_error(errfd, "setup", e);
        unsafe { libc::_exit(125) }
    });

    if let Err((stage, e)) = setup(cfg, &p) {
        report_error(errfd, stage, e);
        unsafe { libc::_exit(125) }
    }

    let argv: Vec<*const c_char> = std::iter::once(p.program.as_ptr())
        .chain(p.args.iter().map(|a| a.as_ptr()))
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let envp: Vec<*const c_char> = p.env.iter().map(|e| e.as_ptr()).chain(std::iter::once(std::ptr::null())).collect();

    unsafe { libc::execve(p.program.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    let e = last_errno();
    report_error(errfd, "exec", e);

    unsafe { libc::_exit(126 + i32::from(matches!(e, libc::ENOENT | libc::ENOTDIR))) }
}
