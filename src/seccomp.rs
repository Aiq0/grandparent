use std::collections::BTreeMap;

use crate::cli::Config;
use crate::sys::check;

use libc::{SECCOMP_RET_ALLOW as ALLOW, SECCOMP_RET_KILL_PROCESS as KILL};
use syscalls::Sysno;

const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
const LOAD_WORD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
const JUMP_EQ: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
const JUMP_SET: u32 = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
const RETURN: u32 = libc::BPF_RET | libc::BPF_K;

const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;
const SECCOMP_DATA_ARG0_LO: u32 = 16;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(target_arch = "riscv64")]
const AUDIT_ARCH: u32 = 0xC000_00F3;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
compile_error!("unsupported target architecture");

#[derive(Clone, Copy)]
struct Rule {
    action: u32,
    allowed_pid: Option<u32>,
}

fn push(ins: &mut Vec<libc::sock_filter>, code: u32, jt: u8, jf: u8, k: u32) {
    ins.push(libc::sock_filter { code: code as u16, jt, jf, k });
}

pub(crate) fn build_seccomp(cfg: &Config, pid: i32) -> Result<Option<Vec<libc::sock_filter>>, i32> {
    let default = match cfg.seccomp_default.as_deref() {
        Some("none") => return Ok(None),
        Some("deny") => DENY,
        Some("kill") => KILL,
        _ => ALLOW,
    };

    let mut rules = BTreeMap::new();
    for (syscalls, action) in [(&cfg.seccomp_allow, ALLOW), (&cfg.seccomp_deny, DENY), (&cfg.seccomp_kill, KILL)] {
        for syscall in syscalls {
            rules.insert(syscall.id(), Rule { action, allowed_pid: None });
        }
    }

    let mut implicit = |syscall: Sysno, rule: Rule| {
        rules.entry(syscall.id()).or_insert(rule);
    };

    if cfg.seccomp_default.is_none() {
        for syscall in [Sysno::kill, Sysno::tgkill, Sysno::tkill] {
            // The child shares the wrapper's process group, so allow only its own PID.
            implicit(syscall, Rule { action: DENY, allowed_pid: Some(pid as u32) });
        }
        for syscall in
            [Sysno::rt_sigqueueinfo, Sysno::rt_tgsigqueueinfo, Sysno::pidfd_send_signal, Sysno::setsid, Sysno::setpgid]
        {
            implicit(syscall, Rule { action: DENY, allowed_pid: None });
        }
    }
    if cfg.seccomp_default.as_deref() == Some("deny") {
        implicit(Sysno::exit, Rule { action: ALLOW, allowed_pid: None });
        implicit(Sysno::exit_group, Rule { action: ALLOW, allowed_pid: None });
    }

    let mut ins = Vec::new();

    push(&mut ins, LOAD_WORD, 0, 0, SECCOMP_DATA_ARCH);
    push(&mut ins, JUMP_EQ, 1, 0, AUDIT_ARCH);
    push(&mut ins, RETURN, 0, 0, KILL);

    push(&mut ins, LOAD_WORD, 0, 0, SECCOMP_DATA_NR);
    push(&mut ins, JUMP_SET, 0, 1, X32_SYSCALL_BIT);
    push(&mut ins, RETURN, 0, 0, KILL);

    for (nr, rule) in rules {
        let block = if rule.allowed_pid.is_some() { 4 } else { 1 };

        if ins.len() + block + 3 > libc::BPF_MAXINSNS as usize {
            return Err(libc::E2BIG);
        }

        push(&mut ins, LOAD_WORD, 0, 0, 0);
        push(&mut ins, JUMP_EQ, 0, block as u8, nr as u32);

        if let Some(pid) = rule.allowed_pid {
            push(&mut ins, LOAD_WORD, 0, 0, SECCOMP_DATA_ARG0_LO);
            push(&mut ins, JUMP_EQ, 0, 1, pid);
            push(&mut ins, RETURN, 0, 0, ALLOW);
        }

        push(&mut ins, RETURN, 0, 0, rule.action);
    }

    push(&mut ins, RETURN, 0, 0, default);
    Ok(Some(ins))
}

pub(crate) fn install_seccomp(ins: &[libc::sock_filter]) -> Result<(), i32> {
    let prog = libc::sock_fprog { len: ins.len() as _, filter: ins.as_ptr() as _ };
    check(unsafe { libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0u32, &prog) })
}
