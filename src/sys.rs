use std::ffi::CString;

pub(crate) fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

pub(crate) fn check<T: Into<i64>>(r: T) -> Result<(), i32> {
    (r.into() >= 0).then_some(()).ok_or_else(last_errno)
}

pub(crate) fn cstring(bytes: &[u8]) -> Result<CString, i32> {
    CString::new(bytes).map_err(|_| libc::EINVAL)
}
