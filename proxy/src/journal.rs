//! Structured journald entries for session start/end events.
//!
//! Sends native journal protocol datagrams to /run/systemd/journal/socket
//! with EPITROPOS_* fields for SIEM ingestion. No external crate needed.
//! OpenBSD has no journal: the same fields go to syslog under authpriv, at
//! their PRIORITY.

#[cfg(target_os = "linux")]
fn send_journal_fields(fields: &[(&str, &str)]) {
    use std::os::unix::net::UnixDatagram;
    const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

    let mut payload = String::new();
    for (key, value) in fields {
        payload.push_str(key);
        payload.push('=');
        payload.push_str(value);
        payload.push('\n');
    }

    let Ok(sock) = UnixDatagram::unbound() else {
        return;
    };
    // Best-effort: if the socket isn't available, silently skip.
    let _ = sock.send_to(payload.as_bytes(), JOURNAL_SOCKET);
}

/// `MESSAGE KEY="value" ...`, values Debug-quoted so no field can forge
/// another or break the line.
#[cfg(target_os = "openbsd")]
fn send_journal_fields(fields: &[(&str, &str)]) {
    let mut line = String::new();
    let mut priority = libc::LOG_INFO;
    for (key, value) in fields {
        match *key {
            "MESSAGE" => line.insert_str(0, value),
            "PRIORITY" => priority = value.parse().unwrap_or(priority),
            "SYSLOG_IDENTIFIER" => {}
            _ => line.push_str(&format!(" {key}={value:?}")),
        }
    }
    let Ok(msg) = std::ffi::CString::new(line.replace('\0', "?")) else {
        return;
    };
    // sendsyslog(2): needs no socket, and pledge "stdio" covers it.
    unsafe {
        libc::openlog(c"epitropos".as_ptr(), 0, libc::LOG_AUTHPRIV);
        libc::syslog(libc::LOG_AUTHPRIV | priority, c"%s".as_ptr(), msg.as_ptr());
    }
}

pub fn session_start(
    session_id: &str,
    user: &str,
    host: &str,
    ssh_client: &str,
    audit_session_id: Option<u32>,
) {
    let msg = format!("session started: user={user} host={host}");
    let asid = audit_session_id
        .map(|id| id.to_string())
        .unwrap_or_default();

    let mut fields: Vec<(&str, &str)> = vec![
        ("MESSAGE", &msg),
        ("PRIORITY", "6"),
        ("SYSLOG_IDENTIFIER", "epitropos"),
        ("EPITROPOS_EVENT", "session_start"),
        ("EPITROPOS_SESSION_ID", session_id),
        ("EPITROPOS_USER", user),
        ("EPITROPOS_HOST", host),
    ];

    if !ssh_client.is_empty() {
        fields.push(("EPITROPOS_SSH_CLIENT", ssh_client));
    }
    if !asid.is_empty() {
        fields.push(("EPITROPOS_AUDIT_SESSION", &asid));
    }

    send_journal_fields(&fields);
}

pub fn session_end(
    session_id: &str,
    user: &str,
    host: &str,
    duration_secs: f64,
    exit_code: i32,
    end_reason: &str,
    total_bytes: u64,
) {
    let dur_display = if duration_secs < 60.0 {
        format!("{}s", duration_secs as u64)
    } else if duration_secs < 3600.0 {
        format!(
            "{}m{}s",
            duration_secs as u64 / 60,
            duration_secs as u64 % 60
        )
    } else {
        let h = duration_secs as u64 / 3600;
        let m = (duration_secs as u64 % 3600) / 60;
        format!("{h}h{m}m")
    };

    let msg = format!(
        "session ended: user={user} duration={dur_display} exit_code={exit_code} reason={end_reason}"
    );
    let dur_str = (duration_secs as u64).to_string();
    let exit_str = exit_code.to_string();
    let bytes_str = total_bytes.to_string();

    let fields: Vec<(&str, &str)> = vec![
        ("MESSAGE", &msg),
        ("PRIORITY", "6"),
        ("SYSLOG_IDENTIFIER", "epitropos"),
        ("EPITROPOS_EVENT", "session_end"),
        ("EPITROPOS_SESSION_ID", session_id),
        ("EPITROPOS_USER", user),
        ("EPITROPOS_HOST", host),
        ("EPITROPOS_DURATION", &dur_str),
        ("EPITROPOS_EXIT_CODE", &exit_str),
        ("EPITROPOS_END_REASON", end_reason),
        ("EPITROPOS_BYTES", &bytes_str),
    ];

    send_journal_fields(&fields);
}

/// At warning level: something about this session the operator has to know.
pub fn session_warning(session_id: &str, user: &str, event: &str, msg: &str) {
    send_journal_fields(&[
        ("MESSAGE", msg),
        ("PRIORITY", "4"),
        ("SYSLOG_IDENTIFIER", "epitropos"),
        ("EPITROPOS_EVENT", event),
        ("EPITROPOS_SESSION_ID", session_id),
        ("EPITROPOS_USER", user),
    ]);
}
