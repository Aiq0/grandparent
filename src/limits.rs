use crate::cli::{Config, StackLimit};
use crate::sys::check;

fn set_rlimit(resource: u32, value: u64) -> Result<(), i32> {
    let lim = libc::rlimit { rlim_cur: value as _, rlim_max: value as _ };

    check(unsafe { libc::setrlimit(resource as _, &lim) })
}

fn set_opt_rlimit(resource: u32, value: Option<u64>) -> Result<(), i32> {
    value.map_or(Ok(()), |v| set_rlimit(resource, v))
}

pub(crate) fn apply_rlimits(cfg: &Config) -> Result<(), i32> {
    set_opt_rlimit(libc::RLIMIT_DATA as _, cfg.memory)?;
    set_opt_rlimit(libc::RLIMIT_FSIZE as _, cfg.file_size)?;

    match cfg.stack {
        Some(StackLimit::Unlimited) => {
            if set_rlimit(libc::RLIMIT_STACK as _, libc::RLIM_INFINITY).is_err() {
                let mut cur: libc::rlimit = unsafe { std::mem::zeroed() };
                check(unsafe { libc::getrlimit(libc::RLIMIT_STACK, &mut cur) })?;
                set_rlimit(libc::RLIMIT_STACK as _, cur.rlim_max)?;
            }
        }
        Some(StackLimit::Bytes(bytes)) => set_rlimit(libc::RLIMIT_STACK as _, bytes)?,
        _ => {}
    }

    set_opt_rlimit(libc::RLIMIT_CPU as _, cfg.cpu_time_ms.map(|ms| ms.div_ceil(1000)))?;
    set_opt_rlimit(libc::RLIMIT_NPROC as _, cfg.processes)?;

    set_rlimit(libc::RLIMIT_CORE as _, 0)
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

pub(crate) fn drop_caps() -> Result<(), i32> {
    for cap in 0u64..64 {
        unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0u64, 0u64, 0u64) }; // best effort
    }

    let header = CapHeader { version: libc::_LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let data = [CapData::default(), CapData::default()];

    check(unsafe { libc::syscall(libc::SYS_capset, &header, &data) })?;
    unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as u64, 0u64, 0u64, 0u64) };
    Ok(())
}
