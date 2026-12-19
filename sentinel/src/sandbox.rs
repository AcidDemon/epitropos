use std::io;
use std::path::Path;

/// unveil(2) each path, lock the view, then pledge(2). A no-op elsewhere: on
/// Linux the systemd unit carries the equivalent hardening.
#[cfg(target_os = "openbsd")]
pub fn restrict(paths: &[(&Path, &str)], promises: &str) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    fn check(rc: libc::c_int, what: &dyn std::fmt::Display) -> io::Result<()> {
        if rc == -1 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(e.kind(), format!("{what}: {e}")));
        }
        Ok(())
    }
    for (path, perms) in paths {
        let p = CString::new(path.as_os_str().as_bytes())?;
        let m = CString::new(*perms)?;
        check(
            unsafe { libc::unveil(p.as_ptr(), m.as_ptr()) },
            &format_args!("unveil {}", path.display()),
        )?;
    }
    check(
        unsafe { libc::unveil(std::ptr::null(), std::ptr::null()) },
        &"unveil lock",
    )?;
    let promises = CString::new(promises)?;
    check(
        unsafe { libc::pledge(promises.as_ptr(), std::ptr::null()) },
        &"pledge",
    )
}

#[cfg(not(target_os = "openbsd"))]
pub fn restrict(_paths: &[(&Path, &str)], _promises: &str) -> io::Result<()> {
    Ok(())
}
