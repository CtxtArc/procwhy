//! Explains why a systemd service last stopped, from systemd's own records.

use crate::heuristics::{Confidence, Finding, Severity};
use crate::io::format_bytes;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::HashMap;
use std::process::Command;

// systemd's catalog IDs for the messages it logs when a unit stops
const MSG_PROCESS_EXIT: &str = "98e322203f7a4ed290d09fe03c09fe15";
const MSG_UNIT_FAILED: &str = "d9b373ed55a64feb8242e02dbe79a49c";
const MSG_OOM_KILL: &str = "fe6faa94e7774663a0da52717891d8ef";

const LOG_LINES: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase", tag = "how", content = "code")]
pub enum Exit {
    Exited(i32),
    Killed(i32),
    Dumped(i32),
}

impl Exit {
    /// From journal fields (`exited`) or `systemctl show` (`1`, a CLD_ constant).
    fn parse(kind: &str, status: &str) -> Option<Self> {
        let status = status.parse().ok()?;
        match kind {
            "exited" | "1" => Some(Exit::Exited(status)),
            "killed" | "2" => Some(Exit::Killed(status)),
            "dumped" | "3" => Some(Exit::Dumped(status)),
            _ => None,
        }
    }

    fn describe(self) -> String {
        match self {
            Exit::Exited(code) => format!("exit code {}", code),
            Exit::Killed(signal) => format!("killed by {}", signal_name(signal)),
            Exit::Dumped(signal) => format!("killed by {}, core dumped", signal_name(signal)),
        }
    }
}

/// `MemoryMax` of the unit. An unloaded unit doesn't report its settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemoryLimit {
    Unknown,
    Unlimited,
    Bytes(u64),
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Death {
    /// systemd's verdict, such as `oom-kill`, `exit-code` or `success`.
    pub result: String,
    pub exit: Option<Exit>,
    /// Seconds since the Unix epoch.
    pub when: u64,
    pub oom_killed: bool,
    /// systemd stopped restarting it because it failed too often.
    pub gave_up_restarting: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeathReport {
    pub procwhy_version: &'static str,
    pub unit: String,
    pub user_manager: bool,
    /// systemd's state for the unit now, such as `active` or `failed`.
    pub state: String,
    pub automatic_restarts: u32,
    pub memory_limit_bytes: Option<u64>,
    pub last_stop: Option<Death>,
    pub finding: Option<Finding>,
    pub last_log_lines: Vec<String>,
}

/// Looks for a system service first, then one of the user's own.
pub fn investigate(name: &str) -> Result<DeathReport> {
    if name.starts_with('-') || name.contains(char::is_whitespace) {
        bail!("'{}' is not a valid service name.", name);
    }
    let unit = if name.contains('.') {
        name.to_string()
    } else {
        format!("{}.service", name)
    };

    for user_manager in [false, true] {
        let props = show_unit(&unit, user_manager)?;
        let events = read_events(&unit, user_manager);
        // An unloaded unit can still have a history in the journal
        if props.get("LoadState").is_none_or(|s| s == "not-found") && events.is_empty() {
            continue;
        }
        return Ok(build_report(unit, user_manager, &props, &events));
    }
    bail!(
        "No systemd service named '{}' was found, and the journal has no record of it stopping.",
        unit
    );
}

fn build_report(
    unit: String,
    user_manager: bool,
    props: &HashMap<String, String>,
    events: &[Event],
) -> DeathReport {
    let prop = |name: &str| props.get(name).map(String::as_str).unwrap_or("");
    let last_stop = latest([death_from_props(props), death_from_events(events)]);
    let memory_limit = match prop("MemoryMax") {
        _ if prop("LoadState") != "loaded" => MemoryLimit::Unknown,
        "infinity" => MemoryLimit::Unlimited,
        value => value
            .parse()
            .map_or(MemoryLimit::Unknown, MemoryLimit::Bytes),
    };
    let finding = last_stop
        .as_ref()
        .and_then(|d| explain(d, &unit, user_manager, memory_limit));
    let last_log_lines = match &last_stop {
        Some(death) => read_last_log_lines(&unit, user_manager, death.when),
        None => Vec::new(),
    };
    DeathReport {
        procwhy_version: env!("CARGO_PKG_VERSION"),
        state: prop("ActiveState").to_string(),
        automatic_restarts: prop("NRestarts").parse().unwrap_or(0),
        unit,
        user_manager,
        memory_limit_bytes: match memory_limit {
            MemoryLimit::Bytes(bytes) => Some(bytes),
            _ => None,
        },
        last_stop,
        finding,
        last_log_lines,
    }
}

/// The more recent record. Both cover the same stop unless the journal is
/// unreadable or the service has restarted since, which resets the properties.
fn latest(deaths: [Option<Death>; 2]) -> Option<Death> {
    let [props, events] = deaths;
    match (props, events) {
        (Some(p), Some(e)) if e.when > p.when + 1 => Some(e),
        (Some(p), Some(e)) => Some(Death {
            exit: p.exit.or(e.exit),
            oom_killed: p.oom_killed || (e.oom_killed && e.when + 1 >= p.when),
            // Prefer the cause over "failed too often"
            result: if p.gave_up_restarting {
                e.result
            } else {
                p.result
            },
            ..p
        }),
        (p, e) => p.or(e),
    }
}

fn systemd_command(program: &str, user_manager: bool) -> Command {
    let mut command = Command::new(program);
    if user_manager {
        command.arg("--user");
    }
    command
}

fn show_unit(unit: &str, user_manager: bool) -> Result<HashMap<String, String>> {
    let output = systemd_command("systemctl", user_manager)
        .args(["show", "--timestamp=unix", "-p"])
        .arg("LoadState,ActiveState,Result,ExecMainCode,ExecMainStatus,ExecMainExitTimestamp,NRestarts,MemoryMax")
        .args(["--", unit])
        .output()
        .context("--died needs systemd: could not run systemctl.")?;
    Ok(parse_props(&String::from_utf8_lossy(&output.stdout)))
}

fn parse_props(output: &str) -> HashMap<String, String> {
    output
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn death_from_props(props: &HashMap<String, String>) -> Option<Death> {
    let when = props
        .get("ExecMainExitTimestamp")?
        .strip_prefix('@')?
        .parse()
        .ok()?;
    let result = props.get("Result")?.clone();
    Some(Death {
        exit: Exit::parse(props.get("ExecMainCode")?, props.get("ExecMainStatus")?),
        when,
        oom_killed: result == "oom-kill",
        gave_up_restarting: result == "start-limit-hit",
        result,
    })
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Event {
    message_id: String,
    run: String,
    when: u64,
    exit: Option<Exit>,
    result: Option<String>,
}

/// systemd's stop messages for the unit, newest first.
fn read_events(unit: &str, user_manager: bool) -> Vec<Event> {
    let output = systemd_command("journalctl", user_manager)
        .args([
            "-o",
            "json",
            "--no-pager",
            "-q",
            "-r",
            "-n",
            "20",
            "-u",
            unit,
        ])
        .args(
            [MSG_PROCESS_EXIT, MSG_UNIT_FAILED, MSG_OOM_KILL].map(|id| format!("MESSAGE_ID={id}")),
        )
        .output();
    match output {
        Ok(out) => String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(parse_event)
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn parse_event(line: &str) -> Option<Event> {
    let json: serde_json::Value = serde_json::from_str(line).ok()?;
    let field = |name: &str| json.get(name).and_then(|v| v.as_str());
    let micros: u64 = field("__REALTIME_TIMESTAMP")?.parse().ok()?;
    Some(Event {
        message_id: field("MESSAGE_ID")?.to_string(),
        run: field("USER_INVOCATION_ID")
            .or(field("INVOCATION_ID"))
            .unwrap_or_default()
            .to_string(),
        when: micros / 1_000_000,
        exit: field("EXIT_CODE")
            .zip(field("EXIT_STATUS"))
            .and_then(|(kind, status)| Exit::parse(kind, status)),
        result: field("UNIT_RESULT").map(String::from),
    })
}

/// Combines the messages from the most recent run that has any.
fn death_from_events(events: &[Event]) -> Option<Death> {
    let newest = events.first()?;
    let run: Vec<_> = events.iter().filter(|e| e.run == newest.run).collect();
    let results = || run.iter().filter_map(|e| e.result.as_deref());
    let oom_killed = run.iter().any(|e| e.message_id == MSG_OOM_KILL);
    Some(Death {
        result: results()
            .find(|r| *r != "start-limit-hit")
            .unwrap_or("unknown")
            .to_string(),
        exit: run.iter().find_map(|e| e.exit),
        when: newest.when,
        oom_killed,
        gave_up_restarting: results().any(|r| r == "start-limit-hit"),
    })
}

/// What the service itself last logged before it stopped.
fn read_last_log_lines(unit: &str, user_manager: bool, when: u64) -> Vec<String> {
    let field = if user_manager {
        "_SYSTEMD_USER_UNIT"
    } else {
        "_SYSTEMD_UNIT"
    };
    let output = systemd_command("journalctl", user_manager)
        .args([
            "-o",
            "cat",
            "--no-pager",
            "-q",
            "-n",
            &LOG_LINES.to_string(),
        ])
        .arg(format!("--until=@{}", when + 1))
        .arg(format!("{field}={unit}"))
        .output();
    match output {
        Ok(out) => String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.chars().filter(|c| !c.is_control()).collect())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn signal_name(signal: i32) -> String {
    // Numbers that are the same on every Linux architecture procwhy is built for
    let name = match signal {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        31 => "SIGSYS",
        n => return format!("signal {}", n),
    };
    name.to_string()
}

fn exit_code_meaning(code: i32) -> Option<String> {
    let meaning = match code {
        126 => "the shell could not execute the command (often a missing execute permission)",
        127 => "the shell could not find the command",
        200 => "systemd could not change to the WorkingDirectory",
        203 => {
            "systemd could not execute the program (wrong path, missing execute permission, or a bad #! line)"
        }
        216 => "systemd could not switch to the configured Group",
        217 => "systemd could not switch to the configured User (it may not exist)",
        226 => {
            "systemd could not set up the sandbox or mount namespace (often a path that does not exist)"
        }
        129..=159 => {
            return Some(format!(
                "by shell convention, a command it ran was killed by {}",
                signal_name(code - 128)
            ));
        }
        _ => return None,
    };
    Some(meaning.to_string())
}

/// Turns the record into a diagnosis, or `None` if the service stopped normally.
fn explain(
    death: &Death,
    unit: &str,
    user_manager: bool,
    memory_limit: MemoryLimit,
) -> Option<Finding> {
    let user = if user_manager { " --user" } else { "" };
    let logs = format!("`journalctl{user} -u {unit}`");
    let mut evidence = vec![format!("systemd result: {}", death.result)];
    evidence.extend(
        death
            .exit
            .map(|e| format!("Main process: {}", e.describe())),
    );
    if death.gave_up_restarting {
        evidence.push("systemd stopped restarting it after repeated failures".to_string());
    }

    let crash = match death.exit {
        Some(Exit::Killed(s) | Exit::Dumped(s)) if matches!(s, 4 | 6 | 7 | 8 | 11 | 31) => Some(s),
        _ => None,
    };
    let confirmed = Confidence::Confirmed;

    let (category, confidence, observation, interpretation, recommendation) = if death.oom_killed {
        evidence.push(match memory_limit {
            MemoryLimit::Bytes(limit) => {
                format!("Memory limit (MemoryMax): {}", format_bytes(limit))
            }
            MemoryLimit::Unlimited => "Memory limit (MemoryMax): none".to_string(),
            MemoryLimit::Unknown => "Memory limit (MemoryMax): unknown".to_string(),
        });
        (
            "OOM KILLED",
            confirmed,
            "The kernel's OOM killer killed a process in this service.".to_string(),
            match memory_limit {
                MemoryLimit::Bytes(_) => "The service has a memory limit, so it most likely hit that. The host running out of memory would look the same here.",
                MemoryLimit::Unknown => "Either the service hit its own memory limit, or the host ran out of memory. The unit is no longer loaded, so its limit can't be checked.",
                MemoryLimit::Unlimited => "The service has no memory limit of its own, so the host, a parent slice or a container ran out of memory. The service may not be what used it up.",
            }
            .to_string(),
            "See what was killed and how much memory it used with `journalctl -k -g 'killed process'`. Then reduce memory use or raise the limit.".to_string(),
        )
    } else if death.result == "watchdog" {
        (
            "WATCHDOG TIMEOUT",
            confirmed,
            "systemd killed the service because it stopped sending watchdog signals.".to_string(),
            "The process was still running but did not report in within WatchdogSec. It was probably hung or badly overloaded.".to_string(),
            format!("Look for where it got stuck in {logs}."),
        )
    } else if death.result == "timeout" {
        (
            "TIMED OUT",
            confirmed,
            "systemd stopped the service because it exceeded a time limit.".to_string(),
            "It took too long to start (TimeoutStartSec), to stop (TimeoutStopSec), or reached its allowed run time (RuntimeMaxSec).".to_string(),
            format!("{logs} shows which limit applied."),
        )
    } else if let Some(signal) = crash {
        (
            "CRASHED",
            confirmed,
            format!("The main process crashed with {}.", signal_name(signal)),
            match signal {
                6 => "SIGABRT usually means the program stopped itself after a failed assertion, a fatal runtime error or detected memory corruption.",
                11 | 7 => "The program accessed memory it should not have. This is a bug in the program or one of its native libraries.",
                31 => "The program made a system call that a sandbox blocks, such as SystemCallFilter= in the unit.",
                _ => "The program performed an illegal operation. This is usually a bug, or a binary built for a different CPU.",
            }
            .to_string(),
            format!("Get the stack trace with `coredumpctl info {unit}`, if core dumps are enabled."),
        )
    } else if let Some(Exit::Killed(signal) | Exit::Dumped(signal)) = death.exit
        && death.result != "success"
    {
        (
            "KILLED",
            confirmed,
            format!("The main process was killed by {}.", signal_name(signal)),
            "Another process sent the signal. systemd did not record an OOM kill or a timeout, so it was probably a person, a script or a monitoring tool.".to_string(),
            format!("systemd does not record who sent it. Check {logs} and what else ran at that time."),
        )
    } else if let Some(Exit::Exited(code @ (200 | 203 | 216 | 217 | 226))) = death.exit {
        (
            "FAILED TO START",
            confirmed,
            format!("systemd could not start the program (exit code {}).", code),
            format!(
                "Code {} means {}.",
                code,
                exit_code_meaning(code).unwrap_or_default()
            ),
            format!(
                "Fix the unit file (`systemctl{user} cat {unit}`). {logs} names the exact path or setting."
            ),
        )
    } else if let Some(Exit::Exited(code)) = death.exit
        && death.result != "success"
    {
        (
            "EXITED WITH ERROR",
            confirmed,
            format!("The main process exited by itself with code {}.", code),
            match exit_code_meaning(code) {
                Some(meaning) => format!("Code {} usually means {}.", code, meaning),
                None => "The program chose to stop and report an error. What the code means depends on the program.".to_string(),
            },
            format!("The reason is usually in its last log lines. See more with {logs}."),
        )
    } else if death.result != "success" {
        (
            "FAILED",
            Confidence::Possible,
            format!("systemd marked the service as failed ({}).", death.result),
            "There is no exit code or signal on record for the main process, so the cause can't be narrowed down from here.".to_string(),
            format!("See {logs}."),
        )
    } else {
        return None;
    };

    Some(Finding {
        category,
        severity: Severity::Critical,
        confidence,
        observation,
        evidence,
        interpretation,
        recommendation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn props(when: &str, result: &str, code: &str, status: &str) -> HashMap<String, String> {
        parse_props(&format!(
            "ExecMainExitTimestamp={when}\nResult={result}\nExecMainCode={code}\nExecMainStatus={status}\n"
        ))
    }

    fn event(id: &str, run: &str, when: u64, extra: &str) -> Event {
        parse_event(&format!(
            r#"{{"MESSAGE_ID":"{id}","INVOCATION_ID":"{run}","__REALTIME_TIMESTAMP":"{when}000000"{extra}}}"#
        ))
        .unwrap()
    }

    const EXIT_1: &str = r#","EXIT_CODE":"exited","EXIT_STATUS":"1""#;
    const KILL_9: &str = r#","EXIT_CODE":"killed","EXIT_STATUS":"9""#;

    fn category(result: &str, exit: Option<Exit>) -> Option<&'static str> {
        let death = Death {
            result: result.to_string(),
            exit,
            oom_killed: result == "oom-kill",
            ..Default::default()
        };
        explain(&death, "a.service", false, MemoryLimit::Unknown).map(|f| f.category)
    }

    #[test]
    fn test_categories() {
        for (result, exit, expected) in [
            ("oom-kill", Some(Exit::Killed(9)), Some("OOM KILLED")),
            ("signal", Some(Exit::Killed(9)), Some("KILLED")),
            ("core-dump", Some(Exit::Dumped(11)), Some("CRASHED")),
            ("signal", Some(Exit::Killed(6)), Some("CRASHED")),
            (
                "exit-code",
                Some(Exit::Exited(3)),
                Some("EXITED WITH ERROR"),
            ),
            (
                "exit-code",
                Some(Exit::Exited(203)),
                Some("FAILED TO START"),
            ),
            ("timeout", Some(Exit::Killed(15)), Some("TIMED OUT")),
            ("watchdog", Some(Exit::Dumped(6)), Some("WATCHDOG TIMEOUT")),
            ("resources", None, Some("FAILED")),
            ("success", Some(Exit::Exited(0)), None),
            ("success", Some(Exit::Killed(15)), None),
        ] {
            assert_eq!(category(result, exit), expected, "{result} {exit:?}");
        }
    }

    #[test]
    fn test_exit_code_meanings() {
        assert!(
            exit_code_meaning(203)
                .unwrap()
                .contains("could not execute")
        );
        assert!(exit_code_meaning(137).unwrap().contains("SIGKILL"));
        assert_eq!(exit_code_meaning(3), None);
    }

    #[test]
    fn test_running_service_uses_the_journal() {
        // After a restart, the exit timestamp is empty
        assert_eq!(death_from_props(&props("", "success", "0", "0")), None);
        let events = [
            event(MSG_UNIT_FAILED, "new", 200, r#","UNIT_RESULT":"oom-kill""#),
            event(MSG_PROCESS_EXIT, "new", 200, KILL_9),
            event(MSG_OOM_KILL, "new", 200, ""),
            event(MSG_PROCESS_EXIT, "old", 100, EXIT_1),
        ];
        let death = death_from_events(&events).unwrap();
        assert_eq!(death.exit, Some(Exit::Killed(9)));
        assert!(death.oom_killed);
        assert_eq!((death.when, death.result.as_str()), (200, "oom-kill"));
    }

    #[test]
    fn test_repeated_failures_keep_the_cause() {
        let events = [
            event(
                MSG_UNIT_FAILED,
                "a",
                201,
                r#","UNIT_RESULT":"start-limit-hit""#,
            ),
            event(MSG_UNIT_FAILED, "a", 200, r#","UNIT_RESULT":"exit-code""#),
            event(MSG_PROCESS_EXIT, "a", 200, EXIT_1),
        ];
        let death = latest([
            death_from_props(&props("@200", "start-limit-hit", "1", "1")),
            death_from_events(&events),
        ])
        .unwrap();
        assert_eq!(death.result, "exit-code");
        assert_eq!(death.exit, Some(Exit::Exited(1)));
        assert!(death.gave_up_restarting);
    }

    #[test]
    fn test_clean_stop_beats_an_older_failure() {
        let old_oom = [event(MSG_OOM_KILL, "old", 100, "")];
        let death = latest([
            death_from_props(&props("@500", "success", "1", "0")),
            death_from_events(&old_oom),
        ])
        .unwrap();
        assert_eq!((death.when, death.oom_killed), (500, false));
        assert!(explain(&death, "a.service", false, MemoryLimit::Unknown).is_none());
    }

    #[test]
    fn test_invalid_names_are_rejected() {
        assert!(investigate("--now").is_err());
        assert!(investigate("a b").is_err());
    }
}
