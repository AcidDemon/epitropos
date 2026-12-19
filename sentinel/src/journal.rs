//! Match alerts: structured journald fields on Linux, syslog(3) elsewhere.

#![allow(dead_code)]

pub struct MatchEvent<'a> {
    pub rule_id: &'a str,
    pub severity: &'a str,
    pub category: &'a str,
    pub session_id: &'a str,
    pub part: u32,
    pub user: &'a str,
    pub host: &'a str,
    pub t: f64,
    pub matched_text: &'a str,
}

#[cfg(target_os = "linux")]
pub fn emit_match(ev: &MatchEvent) {
    use std::os::unix::net::UnixDatagram;
    const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

    let priority = match ev.severity {
        "critical" => "2",
        "high" => "4",
        _ => "5",
    };
    let msg = format!(
        "sentinel: {} matched in session {} at t={:.3}",
        ev.rule_id, ev.session_id, ev.t
    );
    let part_s = ev.part.to_string();
    let t_s = format!("{:.3}", ev.t);

    let fields: &[(&str, &str)] = &[
        ("MESSAGE", &msg),
        ("PRIORITY", priority),
        ("SYSLOG_IDENTIFIER", "epitropos-sentinel"),
        ("EPITROPOS_SENTINEL_EVENT", "match"),
        ("EPITROPOS_SENTINEL_RULE", ev.rule_id),
        ("EPITROPOS_SENTINEL_SEVERITY", ev.severity),
        ("EPITROPOS_SENTINEL_CATEGORY", ev.category),
        ("EPITROPOS_SENTINEL_SESSION", ev.session_id),
        ("EPITROPOS_SENTINEL_PART", &part_s),
        ("EPITROPOS_SENTINEL_USER", ev.user),
        ("EPITROPOS_SENTINEL_HOST", ev.host),
        ("EPITROPOS_SENTINEL_T", &t_s),
        ("EPITROPOS_SENTINEL_MATCH", ev.matched_text),
    ];

    let mut payload = String::new();
    for (k, v) in fields {
        payload.push_str(k);
        payload.push('=');
        payload.push_str(v);
        payload.push('\n');
    }

    let Ok(sock) = UnixDatagram::unbound() else {
        return;
    };
    let _ = sock.send_to(payload.as_bytes(), JOURNAL_SOCKET);
}

/// syslog(3) on OpenBSD is sendsyslog(2), which pledge("stdio") allows; the
/// journald socket would need "unix". LOG_AUTHPRIV lands in /var/log/secure
/// (0600) and keeps the matched session text out of world-readable
/// /var/log/messages.
#[cfg(not(target_os = "linux"))]
pub fn emit_match(ev: &MatchEvent) {
    let priority = match ev.severity {
        "critical" => libc::LOG_CRIT,
        "high" => libc::LOG_WARNING,
        _ => libc::LOG_NOTICE,
    };
    // {:?} escapes NUL and control characters in the sender-supplied fields.
    let msg = format!(
        "sentinel: {} matched in session {:?} at t={:.3} severity={} category={} part={} user={:?} host={:?} match={:?}",
        ev.rule_id,
        ev.session_id,
        ev.t,
        ev.severity,
        ev.category,
        ev.part,
        ev.user,
        ev.host,
        ev.matched_text
    );
    let Ok(msg) = std::ffi::CString::new(msg) else {
        return;
    };
    unsafe { libc::syslog(libc::LOG_AUTHPRIV | priority, c"%s".as_ptr(), msg.as_ptr()) };
}
