use crate::models::event::NewEvent;
use chrono::{DateTime, Datelike, Duration, FixedOffset, NaiveDate, TimeZone, Utc};
use uuid::Uuid;

pub const SOURCE_NAME: &str = "linux-auth";

/// Ek baar mein itni lines tak padhi jaati hain, baaki chhod di jaati hain.
pub const MAX_LINES: usize = 50_000;

/// Isse lambi line kharab maani jaati hai.
const MAX_LINE_LEN: usize = 2000;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Parser ko jo bahar se chahiye: purane syslog mein saal aur timezone nahi hota.
#[derive(Debug, Clone)]
pub struct ParseContext {
    /// Abhi ka waqt. Isse saal ka andaza lagta hai.
    pub now: DateTime<Utc>,
    /// Log kis timezone mein likha gaya (jaise India ke liye +05:30).
    pub utc_offset: FixedOffset,
    /// Saare events isi asset se jode jaate hain.
    pub asset_id: Option<Uuid>,
}

#[derive(Debug)]
pub enum LineResult {
    /// Line se event bana (aur Part A ki jaanch pass hui).
    Event(NewEvent),
    /// Theek line, par humare kaam ki nahi (jaise CRON ya khaali line).
    Ignored,
    /// Line ka dhaancha ya IP, time wagairah kharab tha.
    Malformed,
}

#[derive(Debug)]
pub struct ParseSummary {
    pub events: Vec<NewEvent>,
    pub ignored: usize,
    pub malformed: usize,
    /// MAX_LINES se zyada lines thi, to baaki padhi nahi gayi.
    pub truncated: bool,
}

struct Header<'a> {
    time: DateTime<Utc>,
    host: &'a str,
    program: &'a str,
    message: &'a str,
}

struct Draft<'a> {
    ip: Option<&'a str>,
    user: Option<&'a str>,
    kind: &'static str,
    severity: &'static str,
    description: String,
}

/// Pehla shabd aur uske baad ka baaki text.
fn next_token(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    match text.find(char::is_whitespace) {
        Some(end) => Some((&text[..end], &text[end..])),
        None => Some((text, "")),
    }
}

fn parse_iso(token: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(token)
        .ok()
        .or_else(|| DateTime::parse_from_str(token, "%Y-%m-%dT%H:%M:%S%.f%z").ok())
        .or_else(|| DateTime::parse_from_str(token, "%Y-%m-%dT%H:%M:%S%z").ok())
        .or_else(|| DateTime::parse_from_str(token, "%Y-%m-%dT%H:%M:%S%.f%:z").ok())
        .map(|time| time.with_timezone(&Utc))
}

/// "Dec  8 10:00:01" jaisa time. Saal `ctx.now` se nikalta hai: agar tarikh `now` se
/// ek din se zyada aage nikle, to pichla saal maana jaata hai.
fn classic_time(month: &str, day: &str, clock: &str, ctx: &ParseContext) -> Option<DateTime<Utc>> {
    let month = MONTHS.iter().position(|name| *name == month)? as u32 + 1;
    let day: u32 = day.parse().ok()?;

    let mut parts = clock.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let minute: u32 = parts.next()?.parse().ok()?;
    let second: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }

    let build = |year: i32| -> Option<DateTime<Utc>> {
        let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, minute, second)?;
        ctx.utc_offset
            .from_local_datetime(&naive)
            .single()
            .map(|time| time.with_timezone(&Utc))
    };

    let local_now = ctx.now.with_timezone(&ctx.utc_offset);
    let this_year = build(local_now.year())?;
    if this_year > ctx.now + Duration::hours(24) {
        build(local_now.year() - 1)
    } else {
        Some(this_year)
    }
}

/// "<time> <host> <program>[pid]: <message>"
fn parse_header<'a>(line: &'a str, ctx: &ParseContext) -> Option<Header<'a>> {
    let (first, rest) = next_token(line)?;

    let (time, rest) = if first.as_bytes()[0].is_ascii_digit() {
        (parse_iso(first)?, rest)
    } else {
        let (day, rest) = next_token(rest)?;
        let (clock, rest) = next_token(rest)?;
        (classic_time(first, day, clock, ctx)?, rest)
    };

    let (host, rest) = next_token(rest)?;
    let (program_token, message) = next_token(rest)?;
    let name = program_token.strip_suffix(':')?;
    let program = name.split('[').next().unwrap_or(name);

    Some(Header {
        time,
        host,
        program,
        message: message.trim(),
    })
}

/// "[invalid user ]<user> from <ip> ..." -> (invalid, user, ip)
fn parse_subject(text: &str) -> Option<(bool, &str, &str)> {
    let (first, rest) = next_token(text)?;

    let (invalid, user, rest) = if first == "invalid" {
        let (word, rest) = next_token(rest)?;
        if word != "user" {
            return None;
        }
        let (name, rest) = next_token(rest)?;
        (true, name, rest)
    } else {
        (false, first, rest)
    };

    let (from, rest) = next_token(rest)?;
    if from != "from" {
        return None;
    }
    let (ip, _) = next_token(rest)?;

    Some((invalid, user, ip))
}

struct Login<'a> {
    method: &'a str,
    invalid_user: bool,
    user: &'a str,
    ip: &'a str,
}

/// "<method> for [invalid user ]<user> from <ip> ..." ("Failed" ya "Accepted" ke baad ka hissa).
fn parse_login(text: &str) -> Option<Login<'_>> {
    let (method, rest) = next_token(text)?;
    let (word, rest) = next_token(rest)?;
    if word != "for" {
        return None;
    }
    let (invalid_user, user, ip) = parse_subject(rest)?;

    Some(Login {
        method,
        invalid_user,
        user,
        ip,
    })
}

fn build(header: &Header<'_>, ctx: &ParseContext, raw: &str, draft: Draft<'_>) -> LineResult {
    let event = NewEvent {
        event_time: header.time,
        source: SOURCE_NAME.to_string(),
        host: Some(header.host.to_string()),
        asset_id: ctx.asset_id,
        source_ip: draft.ip.map(str::to_string),
        destination_ip: None,
        username: draft.user.map(str::to_string),
        event_type: draft.kind.to_string(),
        severity: draft.severity.to_string(),
        description: draft.description,
        raw_event: raw.to_string(),
    };

    // Part A ki jaanch: IP, lambai, control characters wagairah. Fail ho to kharab line.
    match event.validated() {
        Ok(event) => LineResult::Event(event),
        Err(_) => LineResult::Malformed,
    }
}

fn parse_sshd(header: &Header<'_>, ctx: &ParseContext, raw: &str) -> LineResult {
    let message = header.message;

    if let Some(rest) = message.strip_prefix("Failed ") {
        let Some(login) = parse_login(rest) else {
            return LineResult::Malformed;
        };
        let (kind, who) = if login.invalid_user {
            ("invalid_user", "unknown user")
        } else {
            ("auth_failure", "user")
        };
        return build(
            header,
            ctx,
            raw,
            Draft {
                ip: Some(login.ip),
                user: Some(login.user),
                kind,
                severity: "low",
                description: format!(
                    "Failed SSH {} login for {} '{}' from {}",
                    login.method, who, login.user, login.ip
                ),
            },
        );
    }

    if let Some(rest) = message.strip_prefix("Accepted ") {
        let Some(login) = parse_login(rest) else {
            return LineResult::Malformed;
        };
        // Seedha root ka login dhyan dene layak hai.
        let severity = if login.user == "root" { "medium" } else { "info" };
        return build(
            header,
            ctx,
            raw,
            Draft {
                ip: Some(login.ip),
                user: Some(login.user),
                kind: "auth_success",
                severity,
                description: format!(
                    "Successful SSH {} login for '{}' from {}",
                    login.method, login.user, login.ip
                ),
            },
        );
    }

    if let Some(rest) = message.strip_prefix("Invalid user ") {
        let Some((_, user, ip)) = parse_subject(rest) else {
            return LineResult::Malformed;
        };
        return build(
            header,
            ctx,
            raw,
            Draft {
                ip: Some(ip),
                user: Some(user),
                kind: "invalid_user",
                severity: "low",
                description: format!("SSH login attempt for unknown user '{}' from {}", user, ip),
            },
        );
    }

    if let Some(rest) =
        message.strip_prefix("error: maximum authentication attempts exceeded for ")
    {
        let Some((_, user, ip)) = parse_subject(rest) else {
            return LineResult::Malformed;
        };
        return build(
            header,
            ctx,
            raw,
            Draft {
                ip: Some(ip),
                user: Some(user),
                kind: "auth_failure",
                severity: "medium",
                description: format!(
                    "Maximum SSH authentication attempts exceeded for '{}' from {}",
                    user, ip
                ),
            },
        );
    }

    if let Some(rest) = message.strip_prefix("pam_unix(sshd:session): session closed for user ") {
        let Some((user, _)) = next_token(rest) else {
            return LineResult::Malformed;
        };
        return build(
            header,
            ctx,
            raw,
            Draft {
                ip: None,
                user: Some(user),
                kind: "logout",
                severity: "info",
                description: format!("SSH session closed for '{}'", user),
            },
        );
    }

    LineResult::Ignored
}

fn parse_sudo(header: &Header<'_>, ctx: &ParseContext, raw: &str) -> LineResult {
    // "kali : TTY=pts/0 ; PWD=/home/kali ; USER=root ; COMMAND=/usr/bin/ls"
    let Some((user, details)) = header.message.split_once(" : ") else {
        return LineResult::Ignored;
    };
    let user = user.trim();
    if user.is_empty() || user.contains(char::is_whitespace) {
        return LineResult::Ignored;
    }

    if details.contains("incorrect password attempt") {
        return build(
            header,
            ctx,
            raw,
            Draft {
                ip: None,
                user: Some(user),
                kind: "auth_failure",
                severity: "medium",
                description: format!("Incorrect sudo password for '{}'", user),
            },
        );
    }

    let fields = || details.split(';').map(str::trim);
    let target = fields().find_map(|field| field.strip_prefix("USER="));
    let ran_command = fields().any(|field| field.starts_with("COMMAND="));

    match (ran_command, target) {
        (true, Some(target)) => build(
            header,
            ctx,
            raw,
            Draft {
                ip: None,
                user: Some(user),
                kind: "privilege_escalation",
                severity: "info",
                description: format!("'{}' ran a command as '{}' using sudo", user, target),
            },
        ),
        _ => LineResult::Ignored,
    }
}

/// Ek line ko padhta hai.
pub fn parse_line(line: &str, ctx: &ParseContext) -> LineResult {
    let raw = line.trim_end_matches(['\r', '\n']);

    if raw.trim().is_empty() {
        return LineResult::Ignored;
    }
    if raw.chars().count() > MAX_LINE_LEN {
        return LineResult::Malformed;
    }

    let Some(header) = parse_header(raw, ctx) else {
        return LineResult::Malformed;
    };

    if header.program == "sshd" || header.program.starts_with("sshd-") {
        parse_sshd(&header, ctx, raw)
    } else if header.program == "sudo" {
        parse_sudo(&header, ctx, raw)
    } else {
        LineResult::Ignored
    }
}

/// Poori log ko padhta hai, aur ginti deta hai: kitne events, kitni ignored, kitni kharab.
pub fn parse_log(text: &str, ctx: &ParseContext) -> ParseSummary {
    let mut summary = ParseSummary {
        events: Vec::new(),
        ignored: 0,
        malformed: 0,
        truncated: false,
    };

    for (index, line) in text.lines().enumerate() {
        if index >= MAX_LINES {
            summary.truncated = true;
            break;
        }

        match parse_line(line, ctx) {
            LineResult::Event(event) => summary.events.push(event),
            LineResult::Ignored => summary.ignored += 1,
            LineResult::Malformed => summary.malformed += 1,
        }
    }

    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_at(now: DateTime<Utc>) -> ParseContext {
        ParseContext {
            now,
            utc_offset: FixedOffset::east_opt(19_800).unwrap(),
            asset_id: None,
        }
    }

    fn ctx() -> ParseContext {
        ctx_at(Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap())
    }

    fn event(line: &str) -> NewEvent {
        match parse_line(line, &ctx()) {
            LineResult::Event(event) => event,
            other => panic!("expected an event, got {:?} for {:?}", other, line),
        }
    }

    #[test]
    fn failed_password_for_an_existing_user() {
        let line = "Dec  8 10:00:01 kali sshd[1234]: Failed password for root from 192.168.0.111 port 54321 ssh2";

        let e = event(line);

        assert_eq!(e.event_type, "auth_failure");
        assert_eq!(e.severity, "low");
        assert_eq!(e.username.as_deref(), Some("root"));
        assert_eq!(e.source_ip.as_deref(), Some("192.168.0.111"));
        assert_eq!(e.host.as_deref(), Some("kali"));
        assert_eq!(e.source, "linux-auth");
        assert_eq!(e.raw_event, line);
        assert!(e.description.contains("Failed SSH password login"));
        // 10:00:01 local (+05:30) = 04:30:01 UTC.
        assert_eq!(e.event_time, Utc.with_ymd_and_hms(2026, 12, 8, 4, 30, 1).unwrap());
    }

    #[test]
    fn failed_password_for_an_invalid_user() {
        let e = event(
            "Dec  8 10:00:01 kali sshd[1]: Failed password for invalid user admin from 10.0.0.9 port 22 ssh2",
        );

        assert_eq!(e.event_type, "invalid_user");
        assert_eq!(e.username.as_deref(), Some("admin"));
        assert_eq!(e.source_ip.as_deref(), Some("10.0.0.9"));
        assert!(e.description.contains("unknown user"));
    }

    #[test]
    fn invalid_user_line() {
        let e = event("Dec  8 10:00:01 kali sshd[1]: Invalid user oracle from 10.0.0.9 port 40000");

        assert_eq!(e.event_type, "invalid_user");
        assert_eq!(e.username.as_deref(), Some("oracle"));
        assert_eq!(e.source_ip.as_deref(), Some("10.0.0.9"));
    }

    #[test]
    fn accepted_logins_and_root_is_more_serious() {
        let normal = event("Dec  8 10:00:01 kali sshd[1]: Accepted password for kali from 10.0.0.9 port 22 ssh2");
        assert_eq!(normal.event_type, "auth_success");
        assert_eq!(normal.severity, "info");

        let root = event(
            "Dec  8 10:00:01 kali sshd[1]: Accepted publickey for root from 10.0.0.9 port 22 ssh2: RSA SHA256:abc",
        );
        assert_eq!(root.event_type, "auth_success");
        assert_eq!(root.severity, "medium");
        assert_eq!(root.username.as_deref(), Some("root"));
    }

    #[test]
    fn maximum_attempts_exceeded_is_medium() {
        let e = event(
            "Dec  8 10:00:01 kali sshd[1]: error: maximum authentication attempts exceeded for invalid user test from 10.0.0.9 port 22 ssh2 [preauth]",
        );

        assert_eq!(e.event_type, "auth_failure");
        assert_eq!(e.severity, "medium");
        assert_eq!(e.username.as_deref(), Some("test"));
        assert_eq!(e.source_ip.as_deref(), Some("10.0.0.9"));
    }

    #[test]
    fn session_closed_is_a_logout() {
        let e = event("Dec  8 10:00:01 kali sshd[1]: pam_unix(sshd:session): session closed for user kali");

        assert_eq!(e.event_type, "logout");
        assert_eq!(e.severity, "info");
        assert_eq!(e.username.as_deref(), Some("kali"));
        assert_eq!(e.source_ip, None);
    }

    #[test]
    fn sudo_command_is_a_privilege_escalation() {
        let e = event(
            "Dec  8 10:05:00 kali sudo:     kali : TTY=pts/0 ; PWD=/home/kali ; USER=root ; COMMAND=/usr/bin/apt update",
        );

        assert_eq!(e.event_type, "privilege_escalation");
        assert_eq!(e.severity, "info");
        assert_eq!(e.username.as_deref(), Some("kali"));
        assert!(e.description.contains("'root'"));
    }

    #[test]
    fn sudo_wrong_password_is_a_medium_auth_failure() {
        let e = event(
            "Dec  8 10:06:00 kali sudo[999]:     kali : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/kali ; USER=root ; COMMAND=/usr/bin/ls",
        );

        assert_eq!(e.event_type, "auth_failure");
        assert_eq!(e.severity, "medium");
        assert_eq!(e.username.as_deref(), Some("kali"));
    }

    #[test]
    fn newer_openssh_program_name_is_understood() {
        let e = event(
            "Dec  8 10:00:01 kali sshd-session[1234]: Failed password for root from 10.0.0.9 port 1 ssh2",
        );

        assert_eq!(e.event_type, "auth_failure");
    }

    #[test]
    fn iso_timestamps_in_all_common_shapes() {
        let expected = Utc.with_ymd_and_hms(2026, 12, 8, 4, 30, 1).unwrap().timestamp();
        let lines = [
            "2026-12-08T10:00:01+0530 kali sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2",
            "2026-12-08T10:00:01.123456+05:30 kali sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2",
            "2026-12-08T04:30:01Z kali sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2",
        ];

        for line in lines {
            assert_eq!(event(line).event_time.timestamp(), expected, "{}", line);
        }
    }

    #[test]
    fn december_log_read_in_january_uses_the_previous_year() {
        let january = ctx_at(Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap());

        let december = parse_line(
            "Dec 31 23:00:00 kali sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2",
            &january,
        );
        let new_year = parse_line(
            "Jan  1 10:00:00 kali sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2",
            &january,
        );

        match (december, new_year) {
            (LineResult::Event(a), LineResult::Event(b)) => {
                assert_eq!(a.event_time, Utc.with_ymd_and_hms(2025, 12, 31, 17, 30, 0).unwrap());
                assert_eq!(b.event_time, Utc.with_ymd_and_hms(2026, 1, 1, 4, 30, 0).unwrap());
            }
            other => panic!("expected two events, got {:?}", other),
        }
    }

    #[test]
    fn unrelated_lines_are_ignored() {
        let lines = [
            "",
            "   ",
            "Dec  8 10:30:01 kali CRON[1]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
            "Dec  8 10:31:00 kali sshd[1]: Received disconnect from 10.0.0.9 port 22:11: Bye Bye [preauth]",
            "Dec  8 10:00:00 kali sudo[1]: pam_unix(sudo:session): session opened for user root(uid=0) by kali(uid=1000)",
        ];

        for line in lines {
            assert!(
                matches!(parse_line(line, &ctx()), LineResult::Ignored),
                "{:?} should be ignored",
                line
            );
        }
    }

    #[test]
    fn broken_lines_are_malformed() {
        let lines = [
            "complete garbage",
            "Foo  8 10:00:01 kali sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2",
            "Dec 99 10:00:01 kali sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2",
            "Dec  8 10:00:01 kali sshd[1]: Failed password for root from 999.1.1.1 port 22 ssh2",
            "Dec  8 10:00:01 kali sshd[1]: Failed password for root",
        ];

        for line in lines {
            assert!(
                matches!(parse_line(line, &ctx()), LineResult::Malformed),
                "{:?} should be malformed",
                line
            );
        }
    }

    #[test]
    fn overlong_lines_are_malformed() {
        let line = format!(
            "Dec  8 10:00:01 kali sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2 {}",
            "a".repeat(3000)
        );

        assert!(matches!(parse_line(&line, &ctx()), LineResult::Malformed));
    }

    #[test]
    fn control_characters_in_a_username_are_removed() {
        let line = format!(
            "Dec  8 10:00:01 kali sshd[1]: Failed password for ro{}ot from 10.0.0.9 port 22 ssh2",
            '\u{1b}'
        );

        let e = event(&line);

        assert_eq!(e.username.as_deref(), Some("root"));
    }

    #[test]
    fn parse_log_counts_everything_and_sets_the_asset() {
        let asset = Uuid::from_u128(7);
        let mut context = ctx();
        context.asset_id = Some(asset);
        let text = "Dec  8 10:00:01 kali sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2\r\n\
                    Dec  8 10:30:01 kali CRON[1]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)\r\n\
                    complete garbage\r\n";

        let summary = parse_log(text, &context);

        assert_eq!(summary.events.len(), 1);
        assert_eq!(summary.ignored, 1);
        assert_eq!(summary.malformed, 1);
        assert!(!summary.truncated);
        assert_eq!(summary.events[0].asset_id, Some(asset));
        assert_eq!(summary.events[0].raw_event, text.lines().next().unwrap());
    }

    #[test]
    fn too_many_lines_are_cut_off() {
        let text = "\n".repeat(MAX_LINES + 5);

        let summary = parse_log(&text, &ctx());

        assert!(summary.truncated);
        assert_eq!(summary.ignored, MAX_LINES);
    }

    #[test]
    fn parses_the_sample_bruteforce_log() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../sample-data/linux-auth-bruteforce.log"
        );
        let text = std::fs::read_to_string(path)
            .expect("sample-data/linux-auth-bruteforce.log is missing: create it from Part B step 4");
        let context = ctx_at(Utc.with_ymd_and_hms(2026, 12, 9, 0, 0, 0).unwrap());

        let summary = parse_log(&text, &context);
        let count = |kind: &str| summary.events.iter().filter(|e| e.event_type == kind).count();

        assert_eq!(summary.events.len(), 11);
        assert_eq!(summary.ignored, 3);
        assert_eq!(summary.malformed, 0);
        assert_eq!(count("invalid_user"), 2);
        assert_eq!(count("auth_failure"), 6);
        assert_eq!(count("auth_success"), 1);
        assert_eq!(count("privilege_escalation"), 1);
        assert_eq!(count("logout"), 1);

        // Saare hamle ek hi address se aaye.
        assert!(summary
            .events
            .iter()
            .filter(|e| e.event_type == "auth_failure" || e.event_type == "invalid_user")
            .all(|e| e.source_ip.as_deref() == Some("203.0.113.50")));

        // Events file ke kram mein hain, to time peeche nahi jaata.
        assert!(summary.events.windows(2).all(|w| w[0].event_time <= w[1].event_time));
    }
}