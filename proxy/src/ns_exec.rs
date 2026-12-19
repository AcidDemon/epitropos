// epitropos-ns-exec — PID namespace helper.
// Creates PID + mount namespaces, remounts /proc, drops caps, execs shell.
// Deployed with cap_sys_admin+ep file capability. Linux only; on OpenBSD
// the recorder isolates itself (process::isolate_recorder).

#[cfg(target_os = "openbsd")]
fn main() {
    eprintln!("epitropos-ns-exec: Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicI32, Ordering};

#[cfg(target_os = "linux")]
static CHILD_PID: AtomicI32 = AtomicI32::new(0);

#[cfg(target_os = "linux")]
extern "C" fn forward_signal(sig: libc::c_int) {
    let pid = CHILD_PID.load(Ordering::Acquire);
    if pid > 0 {
        unsafe { libc::kill(pid, sig) };
    }
}

#[cfg(target_os = "linux")]
fn die(msg: &str) -> ! {
    eprintln!("epitropos-ns-exec: {msg}");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn has_cap_sys_admin() -> bool {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    unsafe {
        let mut header = CapHeader {
            version: 0x20080522,
            pid: 0,
        };
        let mut data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        if libc::syscall(libc::SYS_capget, &mut header as *mut _, data.as_mut_ptr()) != 0 {
            return false;
        }
        // CAP_SYS_ADMIN = 21
        data[0].effective & (1 << 21) != 0
    }
}

/// Give up the helper's own capabilities. With `no_new_privs` the shell can
/// never gain any either: the bounding set is emptied and the no-new-privileges
/// flag set, so sudo, su and every other setuid or file-capability program
/// stop working in the session. That is a jump-host policy, not a default: the
/// usual recorded session is privileged work.
#[cfg(target_os = "linux")]
fn drop_all_caps(no_new_privs: bool) {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    let header = CapHeader {
        version: 0x20080522, // _LINUX_CAPABILITY_VERSION_3
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];

    if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } != 0 {
        die(&format!("capset: {}", std::io::Error::last_os_error()));
    }

    if !no_new_privs {
        return;
    }
    for cap in 0..64u64 {
        unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
    }

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        die(&format!(
            "PR_SET_NO_NEW_PRIVS: {}",
            std::io::Error::last_os_error()
        ));
    }
}

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    for arg in args.iter().skip(1) {
        if arg == "--version" || arg == "-V" {
            println!(
                "epitropos-ns-exec {} ({})",
                env!("CARGO_PKG_VERSION"),
                env!("EPITROPOS_GIT_COMMIT")
            );
            std::process::exit(0);
        }
    }
    // The proxy passes the policy on the command line: the helper runs as the
    // recorded user and cannot read the proxy's configuration.
    let no_new_privs = args.get(1).is_some_and(|a| a == "--no-new-privs");
    let args = &args[if no_new_privs { 1 } else { 0 }..];
    if args.len() < 3 {
        die("usage: epitropos-ns-exec [--no-new-privs] <shell-path> <argv0> [args...]");
    }

    let shell_path = &args[1];
    let argv: Vec<CString> = args[2..]
        .iter()
        .map(|a| CString::new(a.as_bytes()).unwrap_or_else(|_| die("null byte in arg")))
        .collect();

    if !has_cap_sys_admin() {
        die("CAP_SYS_ADMIN not present — install with file capabilities");
    }

    // Create new PID and mount namespaces for future children.
    if unsafe { libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS) } < 0 {
        die(&format!("unshare: {}", std::io::Error::last_os_error()));
    }

    let pid = unsafe { libc::fork() };
    match pid {
        -1 => die(&format!("fork: {}", std::io::Error::last_os_error())),
        0 => {
            // Child — PID 1 in new namespace.
            //
            // Make every mount in this namespace private BEFORE touching /proc.
            // systemd sets / to MS_SHARED at boot and CLONE_NEWNS inherits that
            // propagation, so without this the /proc mount below propagates back
            // into the host namespace and shadows the real procfs for every
            // process on the machine. The visible symptom is that unix_chkpwd
            // stops working, so pam_unix's account phase denies every subsequent
            // login host-wide until reboot.
            let root_path = CString::new("/").unwrap();
            if unsafe {
                libc::mount(
                    std::ptr::null(),
                    root_path.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                )
            } < 0
            {
                die(&format!(
                    "make-rprivate /: {}",
                    std::io::Error::last_os_error()
                ));
            }

            // Remount /proc to reflect the new PID namespace.
            let proc_path = CString::new("/proc").unwrap();
            let proc_type = CString::new("proc").unwrap();
            let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
            if unsafe {
                libc::mount(
                    proc_type.as_ptr(),
                    proc_path.as_ptr(),
                    proc_type.as_ptr(),
                    flags,
                    std::ptr::null(),
                )
            } < 0
            {
                die(&format!("mount /proc: {}", std::io::Error::last_os_error()));
            }

            drop_all_caps(no_new_privs);

            let c_shell = CString::new(shell_path.as_bytes())
                .unwrap_or_else(|_| die("null byte in shell path"));
            let argv_ptrs: Vec<*const libc::c_char> = argv
                .iter()
                .map(|a| a.as_ptr())
                .chain(std::iter::once(std::ptr::null()))
                .collect();

            // The Rust runtime ignores it, and that would outlive exec.
            unsafe {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                libc::execv(c_shell.as_ptr(), argv_ptrs.as_ptr());
            }
            die(&format!("execv: {}", std::io::Error::last_os_error()));
        }
        child_pid => {
            // Parent — wait for child, propagate exit status. It never execs
            // anything, so it keeps nothing.
            drop_all_caps(true);

            CHILD_PID.store(child_pid, Ordering::Release);

            let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
            sa.sa_sigaction = forward_signal as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            unsafe {
                libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
                libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
                libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
                libc::sigaction(libc::SIGWINCH, &sa, std::ptr::null_mut());
            }
            let mut status: libc::c_int = 0;
            loop {
                let ret = unsafe { libc::waitpid(child_pid, &mut status, 0) };
                if ret < 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    die(&format!("waitpid: {}", std::io::Error::last_os_error()));
                }
                break;
            }
            if libc::WIFEXITED(status) {
                std::process::exit(libc::WEXITSTATUS(status));
            }
            // Killed by signal — exit with 128 + signal
            if libc::WIFSIGNALED(status) {
                std::process::exit(128 + libc::WTERMSIG(status));
            }
            std::process::exit(1);
        }
    }
}
