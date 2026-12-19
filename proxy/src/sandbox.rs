// pledge(2) and unveil(2) on OpenBSD, no-ops elsewhere.

/// execpromises stay unset, so a program exec'd later (the shell, katagrapho,
/// a hook) starts unpledged. A pledge without "unveil" also locks unveil.
#[cfg(target_os = "openbsd")]
pub fn pledge(promises: &str) -> Result<(), String> {
    let c = std::ffi::CString::new(promises).map_err(|_| "null byte in promises")?;
    if unsafe { libc::pledge(c.as_ptr(), std::ptr::null()) } != 0 {
        return Err(format!(
            "pledge(\"{promises}\"): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// A path whose directory does not exist is left hidden, which changes nothing.
#[cfg(target_os = "openbsd")]
pub fn unveil(path: &str, perms: &str) -> Result<(), String> {
    let p = std::ffi::CString::new(path).map_err(|_| "null byte in unveil path")?;
    let m = std::ffi::CString::new(perms).map_err(|_| "null byte in unveil permissions")?;
    if unsafe { libc::unveil(p.as_ptr(), m.as_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(format!("unveil({path}, {perms}): {err}"));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn pledge(_promises: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn unveil(_path: &str, _perms: &str) -> Result<(), String> {
    Ok(())
}
