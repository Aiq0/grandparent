use std::ffi::{OsStr, c_int};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

use crate::cli::{Config, FsMode};
use crate::sys::{check, cstring};

const FS_RO_FILE: u64 = (1 << 0) // EXECUTE
    | (1 << 2); // READ_FILE
const FS_RO_DIR: u64 = FS_RO_FILE | (1 << 3); // READ_DIR
const FS_WO_FILE: u64 = 1 << 1; // WRITE_FILE
const FS_WO_DIR: u64 = FS_WO_FILE
    | (1 << 3) // READ_DIR
    | (1 << 4) // REMOVE_DIR
    | (1 << 5) // REMOVE_FILE
    | (1 << 7) // MAKE_DIR
    | (1 << 8); // MAKE_REG
const FS_REFER: u64 = 1 << 13; // REFER (ABI 2)
const FS_TRUNCATE: u64 = 1 << 14; // TRUNCATE (ABI 3)
const FS_IOCTL_DEV: u64 = 1 << 15; // IOCTL_DEV (ABI 5)

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

#[repr(C, packed)]
struct RuleAttr(u64, c_int);

fn add_landlock_rule(fd: c_int, path: &OsStr, file: u64, dir: u64) -> Result<(), i32> {
    let cpath = cstring(path.as_bytes())?;
    let pfd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if let Err(errno) = check(pfd) {
        let err = std::io::Error::from_raw_os_error(errno);
        eprintln!("grandparent: landlock: '{}': {err}", path.to_string_lossy());
        unsafe { libc::_exit(125) };
    }

    let pfd = unsafe { OwnedFd::from_raw_fd(pfd) };
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    check(unsafe { libc::fstat(pfd.as_raw_fd(), stat.as_mut_ptr()) })?;

    let stat = unsafe { stat.assume_init() };

    let is_dir = stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
    let attr = RuleAttr(if is_dir { dir } else { file }, pfd.as_raw_fd());
    check(unsafe { libc::syscall(libc::SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &attr, 0u32) })
}

pub(crate) fn build_landlock(cfg: &Config) -> Result<Option<c_int>, i32> {
    if cfg.fs.is_empty() {
        return Ok(None);
    }

    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    check(abi)?;

    let abi = abi as u32;
    let handled = 0x1FFFu64
        | if abi >= 2 { FS_REFER } else { 0 }
        | if abi >= 3 { FS_TRUNCATE } else { 0 }
        | if abi >= 5 { FS_IOCTL_DEV } else { 0 };

    // A ruleset attribute with only handled_access_fs is just this u64.
    let fd = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &handled as *const u64, 8usize, 0u32) as c_int };
    check(fd)?;

    let (trunc, refer) = (if abi >= 3 { FS_TRUNCATE } else { 0 }, if abi >= 2 { FS_REFER } else { 0 });

    let res = cfg.fs.iter().try_for_each(|(mode, path)| {
        let (file, dir) = match mode {
            FsMode::Ro => (FS_RO_FILE, FS_RO_DIR),
            FsMode::Wo => (FS_WO_FILE | trunc, FS_WO_DIR | trunc | refer),
            FsMode::Rw => (FS_RO_FILE | FS_WO_FILE | trunc, FS_RO_DIR | FS_WO_DIR | trunc | refer),
        };
        add_landlock_rule(fd, path, file, dir)
    });

    res.inspect_err(|_| unsafe {
        libc::close(fd);
    })
    .map(|_| Some(fd))
}
