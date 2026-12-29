use crate::cli::{Config, StackLimit};
use crate::sys::check;

pub(crate) const CAP_KILL: u64 = 1 << libc::CAP_KILL;
pub(crate) const CAP_SETGID: u64 = 1 << libc::CAP_SETGID;
pub(crate) const CAP_SETUID: u64 = 1 << libc::CAP_SETUID;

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
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Capabilities {
    pub(crate) effective: u64,
    pub(crate) permitted: u64,
    pub(crate) inheritable: u64,
}

impl Capabilities {
    pub(crate) fn any(&self) -> bool {
        (self.effective | self.permitted | self.inheritable) != 0
    }
}

pub(crate) fn get_caps() -> Result<Capabilities, i32> {
    let header = CapHeader { version: libc::_LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let mut data = [CapData::default(), CapData::default()];
    check(unsafe { libc::syscall(libc::SYS_capget, &header, data.as_mut_ptr()) })?;

    Ok(Capabilities {
        effective: u64::from(data[0].effective) | (u64::from(data[1].effective) << 32),
        permitted: u64::from(data[0].permitted) | (u64::from(data[1].permitted) << 32),
        inheritable: u64::from(data[0].inheritable) | (u64::from(data[1].inheritable) << 32),
    })
}

fn set_caps(caps: Capabilities) -> Result<(), i32> {
    let header = CapHeader { version: libc::_LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let data = [
        CapData {
            effective: caps.effective as u32,
            permitted: caps.permitted as u32,
            inheritable: caps.inheritable as u32,
        },
        CapData {
            effective: (caps.effective >> 32) as u32,
            permitted: (caps.permitted >> 32) as u32,
            inheritable: (caps.inheritable >> 32) as u32,
        },
    ];
    check(unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) })
}

fn clear_ambient_caps() {
    unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as u64, 0u64, 0u64, 0u64) };
}

pub(crate) fn retain_caps(mask: u64) -> Result<(), i32> {
    let caps = get_caps()?;
    set_caps(Capabilities { effective: caps.effective & mask, permitted: caps.permitted & mask, inheritable: 0 })?;
    clear_ambient_caps();
    Ok(())
}

pub(crate) fn clear_caps() -> Result<(), i32> {
    set_caps(Capabilities::default())?;
    clear_ambient_caps();
    Ok(())
}

pub(crate) fn drop_bounding_caps() {
    for cap in 0u64..64 {
        unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0u64, 0u64, 0u64) }; // best effort
    }
}
