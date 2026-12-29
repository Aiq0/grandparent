use std::fmt;

use crate::cli::Config;
use crate::limits::{self, CAP_KILL, CAP_SETGID, CAP_SETUID, Capabilities};
use crate::sys::check;

#[derive(Clone, Copy)]
struct Credentials {
    uids: [u32; 3],
    gids: [u32; 3],
    caps: Capabilities,
}

impl Credentials {
    fn get() -> Result<Self, i32> {
        let (mut ruid, mut euid, mut suid) = (0, 0, 0);
        check(unsafe { libc::getresuid(&mut ruid, &mut euid, &mut suid) })?;

        let (mut rgid, mut egid, mut sgid) = (0, 0, 0);
        check(unsafe { libc::getresgid(&mut rgid, &mut egid, &mut sgid) })?;

        Ok(Self { uids: [ruid, euid, suid], gids: [rgid, egid, sgid], caps: limits::get_caps()? })
    }
}

#[derive(Debug)]
pub(crate) enum ValidationError {
    Policy(String),
    Runtime(String),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(msg) | Self::Runtime(msg) => f.write_str(msg),
        }
    }
}

fn validate_with(cfg: &Config, current: &Credentials) -> Result<(), ValidationError> {
    let target_uids = cfg.setuid.map_or(current.uids, |uid| [uid; 3]);
    let target_gids = cfg.setgid.map_or(current.gids, |gid| [gid; 3]);
    if !cfg.allow_root && (target_uids.contains(&0) || target_gids.contains(&0)) {
        return Err(ValidationError::Policy(format!(
            "Refusing to run a child with UID {} and GID {}. Use --setuid and --setgid to switch to non-root user or use --dangerously-allow-root.",
            target_uids[1], target_gids[1]
        )));
    }

    let mut required = 0;
    if cfg.setuid.is_some() {
        required |= CAP_SETGID | CAP_SETUID;
        if cfg.setuid != Some(current.uids[1]) {
            required |= CAP_KILL;
        }
    }

    let missing = required & !(current.caps.effective & current.caps.permitted);
    if missing != 0 {
        let mut names = Vec::new();
        for (bit, name) in [(CAP_SETUID, "CAP_SETUID"), (CAP_SETGID, "CAP_SETGID"), (CAP_KILL, "CAP_KILL")] {
            if missing & bit != 0 {
                names.push(name);
            }
        }
        return Err(ValidationError::Runtime(format!("missing required capabilities: {}", names.join(", "))));
    }

    Ok(())
}

pub(crate) fn validate(cfg: &Config) -> Result<(), ValidationError> {
    let current = Credentials::get().map_err(|e| {
        ValidationError::Runtime(format!(
            "could not read process credentials: {}",
            std::io::Error::from_raw_os_error(e)
        ))
    })?;
    validate_with(cfg, &current)
}

pub(crate) fn trim_parent_caps(cfg: &Config) -> Result<(), i32> {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        return Ok(());
    }

    let keep = if cfg.setuid.is_some_and(|uid| uid != euid) { CAP_KILL } else { 0 };
    limits::retain_caps(keep)
}

pub(crate) fn switch_identity(cfg: &Config) -> Result<(), (&'static str, i32)> {
    let (Some(uid), Some(gid)) = (cfg.setuid, cfg.setgid) else {
        return Ok(());
    };

    check(unsafe { libc::setgroups(0, std::ptr::null()) }).map_err(|e| ("setgroups", e))?;
    check(unsafe { libc::setresgid(gid, gid, gid) }).map_err(|e| ("setgid", e))?;
    check(unsafe { libc::setresuid(uid, uid, uid) }).map_err(|e| ("setuid", e))?;
    Ok(())
}
