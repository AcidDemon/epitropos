use std::os::unix::io::RawFd;

use libc::{F_GETFD, F_SETFD, FD_CLOEXEC};

pub struct Pty {
    pub master: RawFd,
    pub slave: RawFd,
}

impl Pty {
    /// Allocate a new PTY pair, both ends close-on-exec. The caller owns and
    /// closes the slave; the master is closed on drop.
    pub fn open() -> Result<Self, String> {
        let (mut master, mut slave): (RawFd, RawFd) = (-1, -1);
        if unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        } != 0
        {
            return Err(format!(
                "openpty failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        for fd in [master, slave] {
            let flags = unsafe { libc::fcntl(fd, F_GETFD) };
            if flags < 0 || unsafe { libc::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) } < 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    libc::close(master);
                    libc::close(slave);
                }
                return Err(format!("fcntl(FD_CLOEXEC) on pty failed: {err}"));
            }
        }
        Ok(Pty { master, slave })
    }
}

/// Path of the slave device, for utmp.
#[cfg(target_os = "linux")]
pub fn slave_path(master: RawFd) -> Result<String, String> {
    let mut buf = [0u8; 256];
    let ret = unsafe { libc::ptsname_r(master, buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if ret != 0 {
        return Err(format!(
            "ptsname_r failed: {}",
            std::io::Error::from_raw_os_error(ret)
        ));
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8(buf[..len].to_vec()).map_err(|e| format!("ptsname_r: invalid UTF-8: {e}"))
}

impl Drop for Pty {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.master);
        }
    }
}

/// Query the terminal dimensions for `fd`.  Returns `(cols, rows)`.
pub fn get_terminal_size(fd: RawFd) -> Result<(u16, u16), String> {
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } < 0 {
        return Err(format!(
            "ioctl(TIOCGWINSZ) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok((ws.ws_col, ws.ws_row))
}

/// Set the terminal dimensions for `fd`.
pub fn set_terminal_size(fd: RawFd, cols: u16, rows: u16) -> Result<(), String> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) } < 0 {
        return Err(format!(
            "ioctl(TIOCSWINSZ) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Close all file descriptors >= `min_fd`, except `keep` if provided. `keep`
/// lets a post-fork child preserve one fd (e.g. an exec-sync pipe write end)
/// across the hygiene sweep that must survive until `execv`.
#[cfg(target_os = "linux")]
pub fn close_fds_above(min_fd: RawFd, keep: Option<RawFd>) -> Result<(), String> {
    // close_range(2) needs no /proc and cannot partially succeed. When `keep`
    // sits inside the range we close around it, in two calls.
    let cr = |lo: u32, hi: u32| -> i64 {
        if lo > hi {
            return 0;
        }
        unsafe { libc::syscall(libc::SYS_close_range, lo, hi, 0u32) }
    };
    let lo = min_fd as u32;
    let ok = match keep {
        Some(k) if k >= min_fd => {
            let k = k as u32;
            let a = cr(lo, k.saturating_sub(1));
            let b = if a == 0 { cr(k + 1, u32::MAX) } else { -1 };
            a == 0 && b == 0
        }
        _ => cr(lo, u32::MAX) == 0,
    };
    if ok {
        return Ok(());
    }

    // Fallback for kernels without close_range (< 5.9). A failure here is
    // fatal, not ignorable: silently closing nothing would leave the recorded
    // shell holding the katagrapho pipe write end and the PTY master, which is
    // exactly the isolation this function exists to guarantee.
    let dir = match std::fs::read_dir("/proc/self/fd") {
        Ok(d) => d,
        Err(e) => return Err(format!("close_fds_above: /proc/self/fd: {e}")),
    };
    // Collect into a Vec first so we are not iterating the directory while
    // closing the fd that backs the directory stream.
    let fds: Vec<RawFd> = dir
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let s = name.to_str()?;
            s.parse::<RawFd>().ok()
        })
        .filter(|&fd| fd >= min_fd && Some(fd) != keep)
        .collect();

    for fd in fds {
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}

#[cfg(target_os = "openbsd")]
pub fn close_fds_above(min_fd: RawFd, keep: Option<RawFd>) -> Result<(), String> {
    let from = match keep {
        Some(k) if k >= min_fd => {
            for fd in min_fd..k {
                unsafe { libc::close(fd) };
            }
            k + 1
        }
        _ => min_fd,
    };
    // EBADF: nothing open at or above `from`.
    if unsafe { libc::closefrom(from) } != 0
        && std::io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
    {
        return Err(format!("closefrom: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}
