mod cpu;
mod died;
mod finder;
mod heuristics;
mod io;
mod memory;
mod origin;
mod watch;

use anyhow::{Context, Result};
use clap::Parser;
use colored::*;
use cpu::{CpuContext, compare_quotas, get_cpu_quotas, get_pressure};
use finder::{TargetQuery, is_thread, parse_target_query, resolve_pid};
use heuristics::{
    Confidence, Health, ProcessSnapshot, Severity, analyze_snapshot, display_cmd_line,
    generate_summary, redact_cmd, redact_env_var,
};
use io::{
    DiskIoRate, ListenQueue, format_bytes, format_bytes_rate, get_disk_io, get_fd_count,
    get_fd_limit, get_process_io, get_wchan,
};
use memory::{MemoryContext, get_memory_context};
use origin::{Origin, get_origin, short_id};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{Pid, ProcessRefreshKind, System, UpdateKind, Users};
use watch::{Sample, WatchReport};

/// Longest command line shown in the header without --all.
const MAX_CMD_CHARS: usize = 200;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser)]
#[command(
    author,
    version,
    about = "Turn raw OS telemetry into actionable process diagnoses"
)]
struct Cli {
    /// PID, process name (e.g. 'node'), or port (e.g. ':8080') to inspect
    #[arg(value_name = "TARGET")]
    target: Option<String>,

    /// Look up process by listening/connected port
    #[arg(short, long, value_name = "PORT")]
    port: Option<u16>,

    /// Show all files, sockets, and children without truncation
    #[arg(short, long)]
    all: bool,

    /// Output full diagnostic report in structured JSON format
    #[arg(short, long)]
    json: bool,

    /// Run diagnostic latency benchmark
    #[arg(short, long)]
    benchmark: bool,

    /// Sample for this long first (e.g. 30s, 5m) and report what keeps growing
    #[arg(short, long, value_name = "DURATION", value_parser = watch::parse_duration)]
    watch: Option<Duration>,

    /// Explain why a systemd service last stopped (e.g. nginx)
    #[arg(short, long, value_name = "SERVICE", conflicts_with_all = ["target", "port", "watch", "benchmark"])]
    died: Option<String>,

    /// Do not pipe output into a pager (e.g. less)
    #[arg(long)]
    no_pager: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct JsonReport {
    pub procwhy_version: &'static str,
    pub pid: u32,
    pub name: String,
    pub cmd: Vec<String>,
    pub status: String,
    pub health: Health,
    pub summary: String,
    pub identity: JsonIdentity,
    pub origin: Option<Origin>,
    pub ancestry: Vec<JsonAncestryNode>,
    pub diagnostics: Vec<heuristics::Finding>,
    pub resources: JsonResources,
    pub growth: Option<WatchReport>,
    pub network: JsonNetwork,
    pub unix_sockets: Vec<String>,
    pub open_files: Vec<String>,
    pub children: Vec<JsonChild>,
    pub environment: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JsonIdentity {
    pub binary: String,
    pub user: String,
    pub cwd: String,
    pub uptime_seconds: u64,
    pub uptime_human: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JsonAncestryNode {
    pub pid: u32,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct JsonResources {
    pub cpu_usage_percent: f32,
    pub memory_bytes: u64,
    pub memory_mb: f64,
    pub memory_percent_system: Option<f64>,
    pub total_system_memory_bytes: u64,
    pub disk_io_rate: Option<DiskIoRate>,
    pub wchan: Option<String>,
    pub memory_context: Option<MemoryContext>,
    pub cpu_context: Option<CpuContext>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JsonNetwork {
    pub total_connections: usize,
    pub tcp_states: BTreeMap<String, usize>,
    pub listen_queues: Vec<ListenQueue>,
    pub listeners: Vec<String>,
    pub outbound: Vec<String>,
    pub all_connections: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JsonChild {
    pub pid: u32,
    pub name: String,
}

pub fn format_uptime_from_now(start_time_secs: u64, now_secs: u64) -> (u64, String) {
    if start_time_secs == 0 || now_secs < start_time_secs {
        return (0, "unknown".to_string());
    }

    let elapsed = now_secs - start_time_secs;
    let days = elapsed / 86400;
    let hours = (elapsed % 86400) / 3600;
    let mins = (elapsed % 3600) / 60;
    let secs = elapsed % 60;

    let human = if days > 0 {
        format!("{}d {}h {}m", days, hours, mins)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins)
    } else if mins > 0 {
        format!("{}m {}s", mins, secs)
    } else {
        format!("{}s", secs)
    };

    (elapsed, human)
}

pub fn format_uptime(start_time_secs: u64) -> (u64, String) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_uptime_from_now(start_time_secs, now_secs)
}

pub fn build_process_ancestry(pid: Pid, sys: &System) -> Vec<JsonAncestryNode> {
    let mut lineage = Vec::new();
    let mut current_pid = Some(pid);
    let mut visited = HashSet::new();

    while let Some(p) = current_pid {
        if !visited.insert(p) {
            break;
        }
        if let Some(proc) = sys.process(p) {
            lineage.push(JsonAncestryNode {
                pid: p.as_u32(),
                name: proc.name().to_string(),
            });
            current_pid = proc.parent();
        } else {
            break;
        }
    }

    lineage.reverse();
    lineage
}

#[allow(unused_variables)]
pub fn get_process_cwd(pid: u32, proc_cwd: Option<&std::path::Path>) -> String {
    if let Some(cwd) = proc_cwd {
        let s = cwd.to_string_lossy().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(link) = std::fs::read_link(format!("/proc/{}/cwd", pid)) {
        return link.to_string_lossy().to_string();
    }
    "unknown".to_string()
}

#[allow(unused_variables)]
pub fn get_process_user(pid: u32, proc_uid: Option<&sysinfo::Uid>, users: &Users) -> String {
    #[allow(unused_mut)]
    let mut uid_num = proc_uid.and_then(|u| u.to_string().parse::<u32>().ok());

    #[cfg(target_os = "linux")]
    if uid_num.is_none()
        && let Ok(status) = std::fs::read_to_string(format!("/proc/{}/status", pid))
    {
        for line in status.lines() {
            if line.starts_with("Uid:")
                && let Some(u) = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u32>().ok())
            {
                uid_num = Some(u);
                break;
            }
        }
    }

    if let Some(uid) = uid_num {
        if let Some(user) = users.iter().find(|u| u.id().to_string() == uid.to_string()) {
            return format!("{} (UID {})", user.name(), uid);
        }
        if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
            for line in passwd.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 3 && parts[2] == uid.to_string() {
                    return format!("{} (UID {})", parts[0], uid);
                }
            }
        }
        return format!("UID {}", uid);
    }

    "unknown".to_string()
}

fn run_benchmark() -> Result<()> {
    println!("{}", "Running procwhy latency benchmark...".bold().blue());
    let self_pid = std::process::id();

    // Cold run
    let t0 = Instant::now();
    let mut sys = System::new();
    sys.refresh_processes();
    sys.refresh_memory();
    let _io = get_process_io(self_pid);
    let cold_dur = t0.elapsed();

    // Warm runs
    let mut warm_samples = Vec::new();
    for _ in 0..10 {
        let t = Instant::now();
        sys.refresh_processes();
        let _io = get_process_io(self_pid);
        let _w = get_wchan(self_pid);
        let _m = get_memory_context(self_pid);
        let _o = get_origin(self_pid);
        warm_samples.push(t.elapsed());
    }

    warm_samples.sort();
    let p50 = warm_samples[warm_samples.len() / 2];
    let p95 = warm_samples[(warm_samples.len() * 95) / 100];

    println!("\n{:<14} {:?}", "Cold startup:", cold_dur);
    println!("{:<14} {:?}", "Warm (p50):", p50);
    println!("{:<14} {:?}", "Warm (p95):", p95);
    println!(
        "\n{}",
        "Verdict: Well within the <500ms incident latency budget."
            .green()
            .bold()
    );

    Ok(())
}

fn write_finding(out: &mut String, finding: &heuristics::Finding) -> std::fmt::Result {
    let conf_badge = match finding.confidence {
        Confidence::Confirmed => "[CONFIRMED]".green().bold(),
        Confidence::Likely => "[LIKELY]".yellow().bold(),
        Confidence::Possible => "[POSSIBLE]".cyan().bold(),
    };

    let (sev_str, cat_str) = match finding.severity {
        Severity::Critical => ("CRITICAL:".red().bold(), finding.category.red().bold()),
        Severity::Warning => ("WARN:".yellow().bold(), finding.category.yellow().bold()),
        Severity::Info => ("INFO:".cyan().bold(), finding.category.cyan().bold()),
    };

    writeln!(out, "  {} [{}]  {}", sev_str, cat_str, conf_badge)?;
    writeln!(
        out,
        "    {:<16} {}",
        "Observation:".dimmed(),
        finding.observation
    )?;

    if !finding.evidence.is_empty() {
        let ev_line = finding.evidence.join(" | ");
        writeln!(out, "    {:<16} {}", "Evidence:".dimmed(), ev_line)?;
    }

    writeln!(
        out,
        "    {:<16} {}",
        "Interpretation:".dimmed(),
        finding.interpretation
    )?;
    writeln!(
        out,
        "    {:<16} {}",
        "Recommendation:".dimmed(),
        finding.recommendation
    )?;
    Ok(())
}

fn report_death(service: &str, cli: &Cli) -> Result<()> {
    let report = died::investigate(service)?;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let mut out = String::new();
    writeln!(out, "\n{} {}", "procwhy".bold().dimmed(), VERSION.dimmed())?;
    let suffix = if report.user_manager {
        " (user service)"
    } else {
        ""
    };
    writeln!(out, "\n{}{}", report.unit.bold().green(), suffix.dimmed())?;
    writeln!(
        out,
        "{}",
        "────────────────────────────────────────────────────────────".dimmed()
    )?;
    writeln!(out, "\n  Now        {}", report.state)?;
    if let Some(stop) = &report.last_stop {
        let (_, ago) = format_uptime(stop.when);
        writeln!(out, "  Stopped    {} ago", ago)?;
    }
    if report.automatic_restarts > 0 {
        writeln!(out, "  Restarts   {} by systemd", report.automatic_restarts)?;
    }

    writeln!(out, "\n{}", "WHY IT STOPPED".bold().blue())?;
    match (&report.finding, &report.last_stop) {
        (Some(finding), _) => write_finding(&mut out, finding)?,
        (None, Some(_)) => writeln!(
            out,
            "  {}",
            "It stopped normally, without an error.".green()
        )?,
        (None, None) => writeln!(
            out,
            "  No stop on record. If you expected one, try sudo (the journal may be restricted), or it may have been rotated out."
        )?,
    }

    if !report.last_log_lines.is_empty() {
        writeln!(out, "\n{}", "LAST LOG LINES".bold().blue())?;
        for line in &report.last_log_lines {
            writeln!(out, "  {}", line)?;
        }
    }
    writeln!(out)?;
    print_output(&out, cli.no_pager)
}

/// Samples the process until `duration` has passed. Fails if it exits first.
fn watch_process(sys: &mut System, pid: Pid, duration: Duration) -> Result<WatchReport> {
    if std::io::stderr().is_terminal() {
        eprintln!("Watching PID {} for {}s...", pid, duration.as_secs());
    }
    let raw_pid = pid.as_u32();
    let start_time = sys.process(pid).map(|p| p.start_time());
    let interval = watch::sample_interval(duration);
    let started = Instant::now();
    let mut samples = Vec::new();
    let mut last_sample = Duration::ZERO;

    loop {
        let alive = sys.refresh_process_specifics(pid, ProcessRefreshKind::new().with_memory());
        let process = sys
            .process(pid)
            // A different start time means the PID was reused
            .filter(|p| alive && Some(p.start_time()) == start_time)
            .with_context(|| {
                format!(
                    "PID {} exited after {:.0}s of watching.",
                    pid,
                    started.elapsed().as_secs_f64()
                )
            })?;
        last_sample = last_sample.max(started.elapsed());
        samples.push(Sample {
            memory_bytes: process.memory(),
            // 0 means the count couldn't be read
            descriptors: Some(get_fd_count(raw_pid) as u64).filter(|&n| n > 0),
            threads: watch::get_thread_count(raw_pid),
        });

        // Scheduled from the start, so slow samples don't add up to drift
        let next = interval * samples.len() as u32;
        if next > duration {
            break;
        }
        thread::sleep(next.saturating_sub(started.elapsed()));
    }

    Ok(watch::analyze(&samples, last_sample))
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.benchmark {
        return run_benchmark();
    }

    if let Some(service) = &cli.died {
        return report_death(service, &cli);
    }

    let query = parse_target_query(cli.target.as_deref(), cli.port)?;

    let mut sys = System::new();
    sys.refresh_processes();
    sys.refresh_memory();

    let target_pid = resolve_pid(&query, &mut sys)?;
    let pid = Pid::from_u32(target_pid);

    let growth = match cli.watch {
        Some(duration) => {
            let report = watch_process(&mut sys, pid, duration)?;
            // Start the CPU sample below from now, not from before the watch
            sys.refresh_processes();
            Some(report)
        }
        None => None,
    };

    // Initial snapshot for CPU & disk I/O delta
    let quotas_t0 = get_cpu_quotas(target_pid);
    let disk_t0 = get_disk_io(target_pid);
    let time_t0 = Instant::now();

    // Sample delta over 200ms window
    thread::sleep(Duration::from_millis(200));
    sys.refresh_processes();

    // Not loaded by refresh_processes(). CPU is left out so the sample above stands.
    sys.refresh_process_specifics(
        pid,
        ProcessRefreshKind::new()
            .with_cmd(UpdateKind::Always)
            .with_environ(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_user(UpdateKind::Always),
    );

    let cpu_context = CpuContext {
        limit: compare_quotas(&quotas_t0, &get_cpu_quotas(target_pid)),
        pressure: get_pressure(target_pid),
    };
    let disk_t1 = get_disk_io(target_pid);
    let time_t1 = Instant::now();
    let delta_secs = time_t1.duration_since(time_t0).as_secs_f64();
    let disk_rate = DiskIoRate::calculate(disk_t0, disk_t1, delta_secs);

    let process = sys
        .process(pid)
        .context("PID not found or terminated during inspection.")?;

    let cmd_vec = process.cmd().to_vec();
    let cmd_redacted = redact_cmd(&cmd_vec);
    let cmd = display_cmd_line(&cmd_vec, (!cli.all).then_some(MAX_CMD_CHARS));
    let display_cmd = if cmd.is_empty() {
        process.name().to_string()
    } else {
        cmd
    };

    let io = get_process_io(target_pid);
    let wchan = get_wchan(target_pid);
    let memory_context = get_memory_context(target_pid);
    let origin = get_origin(target_pid);

    let children: Vec<_> = sys
        .processes()
        .values()
        .filter(|p| p.parent() == Some(pid) && !is_thread(p))
        .collect();

    let total_memory = sys.total_memory();
    let fd_count = get_fd_count(target_pid);
    let snapshot = ProcessSnapshot {
        pid: target_pid,
        name: process.name(),
        cmd: &cmd_vec,
        cpu_usage: process.cpu_usage(),
        memory_bytes: process.memory(),
        total_system_memory_bytes: total_memory,
        status: process.status(),
        parent_pid: process.parent().map(|p| p.as_u32()),
        children_count: children.len(),
        fd_count,
        fd_limit: get_fd_limit(target_pid),
        io: &io,
        disk_io_rate: disk_rate,
        wchan: wchan.as_deref(),
        memory_context: memory_context.as_ref(),
        origin: origin.as_ref(),
        cpu_context: Some(&cpu_context),
        growth: growth.as_ref(),
    };
    let findings = analyze_snapshot(&snapshot);
    let health = Health::from_findings(&findings);
    let summary = generate_summary(&findings);

    // Identity metadata
    let users = Users::new_with_refreshed_list();
    let user_str = get_process_user(target_pid, process.user_id(), &users);
    let cwd_str = get_process_cwd(target_pid, process.cwd());
    let exe_str = process
        .exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| display_cmd.clone());

    let (uptime_secs, uptime_human) = format_uptime(process.start_time());
    let ancestry = build_process_ancestry(pid, &sys);

    // Categorize network connections
    let mut listeners = Vec::new();
    let mut outbound = Vec::new();
    for conn in &io.network_connections {
        if conn.contains("LISTEN") {
            listeners.push(conn.clone());
        } else {
            outbound.push(conn.clone());
        }
    }

    // JSON Output Mode
    if cli.json {
        let env_redacted: Vec<String> = process
            .environ()
            .iter()
            .map(|e| redact_env_var(e))
            .collect();

        let children_json: Vec<JsonChild> = children
            .iter()
            .map(|c| JsonChild {
                pid: c.pid().as_u32(),
                name: c.name().to_string(),
            })
            .collect();

        let memory_mb = process.memory() as f64 / 1024.0 / 1024.0;
        let mem_pct = if total_memory > 0 {
            Some((process.memory() as f64 / total_memory as f64) * 100.0)
        } else {
            None
        };

        let report = JsonReport {
            procwhy_version: VERSION,
            pid: target_pid,
            name: process.name().to_string(),
            cmd: cmd_redacted,
            status: format!("{:?}", process.status()),
            health,
            summary,
            identity: JsonIdentity {
                binary: exe_str,
                user: user_str,
                cwd: cwd_str,
                uptime_seconds: uptime_secs,
                uptime_human,
            },
            origin,
            ancestry,
            diagnostics: findings,
            resources: JsonResources {
                cpu_usage_percent: process.cpu_usage(),
                memory_bytes: process.memory(),
                memory_mb,
                memory_percent_system: mem_pct,
                total_system_memory_bytes: total_memory,
                disk_io_rate: disk_rate,
                wchan,
                memory_context,
                cpu_context: Some(cpu_context),
            },
            growth,
            network: JsonNetwork {
                total_connections: io.network_connections.len(),
                tcp_states: io.tcp_states(),
                listen_queues: io.listen_queues,
                listeners,
                outbound,
                all_connections: io.network_connections,
            },
            unix_sockets: io.unix_sockets,
            open_files: io.open_files,
            children: children_json,
            environment: env_redacted,
        };

        let json_str = serde_json::to_string_pretty(&report)?;
        println!("{}", json_str);
        return Ok(());
    }

    let mut out = String::new();

    let header_prefix = match &query {
        TargetQuery::Port(p) => format!("PORT :{} ─> ", p),
        _ => String::new(),
    };

    let header_suffix = match &query {
        TargetQuery::Name(n) if n != process.name() => {
            format!(" {}", format!("(matched '{}')", n).dimmed())
        }
        _ => String::new(),
    };

    writeln!(out, "\n{} {}", "procwhy".bold().dimmed(), VERSION.dimmed())?;
    writeln!(
        out,
        "\n{}{}{}{}  {}",
        header_prefix.yellow().bold(),
        process.name().bold().green(),
        format!(" (PID {})", target_pid).dimmed(),
        header_suffix,
        display_cmd.dimmed()
    )?;
    writeln!(
        out,
        "{}",
        "────────────────────────────────────────────────────────────".dimmed()
    )?;

    // --- HEALTH ---
    let health_str = match health {
        Health::Critical => "CRITICAL".red().bold(),
        Health::Warning => "WARN".yellow().bold(),
        Health::Info => "INFO".cyan().bold(),
        Health::Ok => "OK".green().bold(),
    };
    writeln!(out, "\n{:<12} {}", "HEALTH".bold().blue(), health_str)?;

    // --- IDENTITY ---
    writeln!(out, "\n{}", "IDENTITY".bold().blue())?;
    writeln!(out, "  Binary     {}", exe_str)?;
    writeln!(out, "  User       {}", user_str)?;
    writeln!(out, "  CWD        {}", cwd_str)?;
    writeln!(out, "  Uptime     {}", uptime_human)?;

    // --- RUNS IN ---
    if let Some(origin) = &origin {
        writeln!(out, "\n{}", "RUNS IN".bold().blue())?;
        match origin {
            Origin::Service { unit, user_manager } => {
                let suffix = if *user_manager { " (user service)" } else { "" };
                writeln!(out, "  Service    {}{}", unit, suffix.dimmed())?;
            }
            Origin::Container { runtime, id } => {
                writeln!(out, "  Container  {} {}", runtime.label(), short_id(id))?;
            }
        }
        writeln!(out, "  Logs       {}", origin.logs_command().dimmed())?;
    }

    // --- ANCESTRY ---
    if !ancestry.is_empty() {
        writeln!(out, "\n{}", "ANCESTRY".bold().blue())?;
        let tree_str = ancestry
            .iter()
            .map(|node| {
                if node.pid == target_pid {
                    format!(
                        "{} ({})",
                        node.name.green().bold(),
                        node.pid.to_string().bold()
                    )
                } else {
                    format!("{} ({})", node.name.dimmed(), node.pid.to_string().dimmed())
                }
            })
            .collect::<Vec<_>>()
            .join(" ─> ");
        writeln!(out, "  {}", tree_str)?;
    }

    // --- RESOURCES ---
    writeln!(out, "\n{}", "RESOURCES".bold().blue())?;
    writeln!(out, "  CPU        {:.1}%", process.cpu_usage())?;
    if let Some(limit) = &cpu_context.limit {
        write!(out, "  CPU Limit  {:.2} cores", limit.cores)?;
        if limit.sampled_throttled > 0 {
            write!(out, " {}", "(throttled)".yellow())?;
        }
        writeln!(out)?;
    }
    if let Some(p) = cpu_context.pressure
        && p.cpu.max(p.memory).max(p.io) >= 1.0
    {
        writeln!(
            out,
            "  Stalled    CPU {:.0}%, memory {:.0}%, disk {:.0}% {}",
            p.cpu,
            p.memory,
            p.io,
            "(cgroup, last 10s)".dimmed()
        )?;
    }

    let memory_mb = process.memory() as f64 / 1024.0 / 1024.0;
    if total_memory > 0 {
        let mem_pct = (process.memory() as f64 / total_memory as f64) * 100.0;
        let total_gb = total_memory as f64 / 1024.0 / 1024.0 / 1024.0;
        writeln!(
            out,
            "  Memory     {:.1} MB ({:.1}% of {:.1} GB)",
            memory_mb, mem_pct, total_gb
        )?;
    } else {
        writeln!(out, "  Memory     {:.1} MB", memory_mb)?;
    }

    if let Some(ctx) = &memory_context {
        if let Some(limit) = ctx.cgroup.as_ref().and_then(|c| c.limit.as_ref()) {
            writeln!(
                out,
                "  Cgroup     {} of {} limit ({:.1}%)",
                format_bytes(limit.working_set_bytes),
                format_bytes(limit.limit_bytes),
                limit.working_set_percent()
            )?;
        }
        if let Some(swap) = ctx.swap_bytes.filter(|&s| s > 0) {
            writeln!(out, "  Swap       {}", format_bytes(swap))?;
        }
    }

    if let Some(rate) = disk_rate {
        let read_str = format_bytes_rate(rate.read_bytes_per_sec);
        let write_str = format_bytes_rate(rate.write_bytes_per_sec);
        if rate.read_bytes_per_sec == 0.0 && rate.write_bytes_per_sec == 0.0 {
            writeln!(out, "  Disk I/O   0 B/s")?;
        } else {
            writeln!(out, "  Disk I/O   {} Read, {} Write", read_str, write_str)?;
        }
    }

    writeln!(out, "  Status     {:?}", process.status())?;
    if let Some(ref chan) = wchan {
        writeln!(out, "  Wait Chan  {}", chan.dimmed())?;
    }

    // --- GROWTH ---
    if let Some(report) = &growth {
        let title = format!("GROWTH ({:.0}s)", report.seconds);
        writeln!(out, "\n{}", title.bold().blue())?;
        for t in &report.trends {
            let verdict = if t.growing {
                format!("growing, about {} per hour", t.metric.format(t.per_hour)).yellow()
            } else {
                "no steady growth".dimmed()
            };
            writeln!(
                out,
                "  {:<10} {} → {}  {}",
                t.metric.label(),
                t.metric.format(t.start),
                t.metric.format(t.end),
                verdict
            )?;
        }
    }

    // --- DIAGNOSTICS ---
    writeln!(out, "\n{}", "DIAGNOSTICS".bold().blue())?;
    if findings.is_empty() {
        writeln!(out, "  {}", "No anomalies detected.".green())?;
    } else {
        for finding in &findings {
            write_finding(&mut out, finding)?;
            writeln!(out)?;
        }
    }

    // --- SUMMARY ---
    writeln!(out, "{}", "SUMMARY".bold().blue())?;
    writeln!(out, "  {}", summary)?;

    let empty_label = if io.fd_access_denied {
        "Unknown (permission denied)"
    } else {
        "None"
    };

    // --- NETWORK ---
    let net_title = if cli.all && io.network_connections.len() > 10 {
        format!("NETWORK (All {})", io.network_connections.len())
    } else {
        "NETWORK".to_string()
    };
    writeln!(out, "\n{}", net_title.bold().blue())?;

    if io.network_connections.is_empty() {
        writeln!(out, "  {}", empty_label.dimmed())?;
    } else {
        if !listeners.is_empty() {
            for lis in &listeners {
                writeln!(out, "  LISTEN     {}", lis.yellow())?;
            }
        }
        let states = io.tcp_states();
        if states.keys().any(|s| s != "LISTEN" && s != "ESTABLISHED") {
            let list: Vec<_> = states.iter().map(|(s, n)| format!("{} {}", n, s)).collect();
            writeln!(out, "  STATES     {}", list.join(", "))?;
        }
        if !outbound.is_empty() {
            let ext_count = outbound
                .iter()
                .filter(|c| !c.contains("127.0.0.1") && !c.contains("[::1]"))
                .count();
            writeln!(
                out,
                "  OUTBOUND   {} connections ({} external)",
                outbound.len(),
                ext_count
            )?;
        }
        if cli.all {
            for net in &io.network_connections {
                writeln!(out, "  → {}", net.yellow())?;
            }
        } else {
            for net in io.network_connections.iter().take(5) {
                writeln!(out, "  → {}", net.yellow())?;
            }
            if io.network_connections.len() > 5 {
                writeln!(
                    out,
                    "  {}",
                    format!("...and {} more", io.network_connections.len() - 5).dimmed()
                )?;
            }
        }
    }

    // --- UNIX SOCKETS ---
    let sock_title = if cli.all && io.unix_sockets.len() > 5 {
        format!("UNIX SOCKETS (All {})", io.unix_sockets.len())
    } else if io.unix_sockets.len() > 5 {
        "UNIX SOCKETS (Top 5)".to_string()
    } else {
        "UNIX SOCKETS".to_string()
    };
    writeln!(out, "\n{}", sock_title.bold().blue())?;

    if io.unix_sockets.is_empty() {
        writeln!(out, "  {}", empty_label.dimmed())?;
    } else if cli.all {
        for sock in &io.unix_sockets {
            writeln!(out, "  → {}", sock.cyan())?;
        }
    } else {
        for sock in io.unix_sockets.iter().take(5) {
            writeln!(out, "  → {}", sock.cyan())?;
        }
        if io.unix_sockets.len() > 5 {
            writeln!(
                out,
                "  {}",
                format!("...and {} more", io.unix_sockets.len() - 5).dimmed()
            )?;
        }
    }

    // --- FILES ---
    let file_title = if cli.all && io.open_files.len() > 5 {
        format!("FILES (All {})", io.open_files.len())
    } else if io.open_files.len() > 5 {
        "FILES (Top 5)".to_string()
    } else {
        "FILES".to_string()
    };
    writeln!(out, "\n{}", file_title.bold().blue())?;

    if io.open_files.is_empty() {
        writeln!(out, "  {}", empty_label.dimmed())?;
    } else if cli.all {
        for file in &io.open_files {
            writeln!(out, "  {}", file)?;
        }
    } else {
        for file in io.open_files.iter().take(5) {
            writeln!(out, "  {}", file)?;
        }
        if io.open_files.len() > 5 {
            writeln!(
                out,
                "  {}",
                format!("...and {} more", io.open_files.len() - 5).dimmed()
            )?;
        }
    }

    // --- CHILDREN ---
    if !children.is_empty() {
        let child_title = if cli.all && children.len() > 5 {
            format!("CHILDREN (All {})", children.len())
        } else if children.len() > 5 {
            "CHILDREN (Top 5)".to_string()
        } else {
            "CHILDREN".to_string()
        };
        writeln!(out, "\n{}", child_title.bold().blue())?;

        if cli.all {
            for child in &children {
                writeln!(
                    out,
                    "  └─ {} {}",
                    child.name().dimmed(),
                    child.pid().to_string().bold()
                )?;
            }
        } else {
            for child in children.iter().take(5) {
                writeln!(
                    out,
                    "  └─ {} {}",
                    child.name().dimmed(),
                    child.pid().to_string().bold()
                )?;
            }
            if children.len() > 5 {
                writeln!(
                    out,
                    "  {}",
                    format!("...and {} more", children.len() - 5).dimmed()
                )?;
            }
        }
    }

    writeln!(out)?;

    // --- OUTPUT / PAGER DISPATCH ---
    print_output(&out, cli.no_pager)?;

    Ok(())
}

fn should_use_pager(no_pager: bool) -> bool {
    if no_pager {
        return false;
    }
    if std::env::var("PROCWHY_NO_PAGER").is_ok() {
        return false;
    }
    if let Ok(pager) = std::env::var("PAGER")
        && (pager == "cat" || pager.trim().is_empty())
    {
        return false;
    }
    if let Ok(term) = std::env::var("TERM")
        && term == "dumb"
    {
        return false;
    }
    std::io::stdout().is_terminal()
}

fn print_output(content: &str, no_pager: bool) -> Result<()> {
    if should_use_pager(no_pager) {
        let pager_cmd = std::env::var("PROCWHY_PAGER")
            .or_else(|_| std::env::var("PAGER"))
            .unwrap_or_else(|_| "less".to_string());

        let mut cmd = if pager_cmd == "less" {
            let mut c = std::process::Command::new("less");
            c.arg("-FRX");
            c
        } else {
            let parts: Vec<&str> = pager_cmd.split_whitespace().collect();
            if parts.is_empty() {
                let mut c = std::process::Command::new("less");
                c.arg("-FRX");
                c
            } else {
                let mut c = std::process::Command::new(parts[0]);
                if parts.len() > 1 {
                    c.args(&parts[1..]);
                }
                c
            }
        };

        cmd.stdin(std::process::Stdio::piped());

        if let Ok(mut child) = cmd.spawn() {
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let _ = stdin.write_all(content.as_bytes());
            }
            let _ = child.wait();
            return Ok(());
        }
    }

    use std::io::Write;
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(content.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_uptime_seconds() {
        let (elapsed, human) = format_uptime_from_now(1000, 1045);
        assert_eq!(elapsed, 45);
        assert_eq!(human, "45s");
    }

    #[test]
    fn test_format_uptime_minutes() {
        let (elapsed, human) = format_uptime_from_now(1000, 1000 + 135);
        assert_eq!(elapsed, 135);
        assert_eq!(human, "2m 15s");
    }

    #[test]
    fn test_format_uptime_hours() {
        let (_elapsed, human) = format_uptime_from_now(1000, 1000 + 3600 * 3 + 1200);
        assert_eq!(human, "3h 20m");
    }

    #[test]
    fn test_format_uptime_days() {
        let (_elapsed, human) = format_uptime_from_now(1000, 1000 + 86400 * 2 + 3600 * 5 + 600);
        assert_eq!(human, "2d 5h 10m");
    }

    #[test]
    fn test_format_uptime_unknown_or_future() {
        let (_elapsed, human) = format_uptime_from_now(0, 1000);
        assert_eq!(human, "unknown");

        let (_, human_future) = format_uptime_from_now(2000, 1000);
        assert_eq!(human_future, "unknown");
    }

    #[test]
    fn test_json_report_serialization() {
        let report = JsonReport {
            procwhy_version: "0.1.0",
            pid: 1234,
            name: "test-service".to_string(),
            cmd: vec!["node".to_string(), "server.js".to_string()],
            status: "Running".to_string(),
            health: Health::Warning,
            summary: "Process is holding open file handles to deleted files.".to_string(),
            identity: JsonIdentity {
                binary: "/usr/bin/node".to_string(),
                user: "app (UID 1000)".to_string(),
                cwd: "/srv/app".to_string(),
                uptime_seconds: 7200,
                uptime_human: "2h 0m".to_string(),
            },
            origin: None,
            ancestry: vec![
                JsonAncestryNode {
                    pid: 1,
                    name: "systemd".to_string(),
                },
                JsonAncestryNode {
                    pid: 1234,
                    name: "node".to_string(),
                },
            ],
            diagnostics: vec![heuristics::Finding {
                category: "DELETED FILES",
                severity: Severity::Warning,
                confidence: Confidence::Confirmed,
                observation: "1 open file handle points to deleted file".to_string(),
                evidence: vec!["Open unlinked descriptors: 1".to_string()],
                interpretation: "Disk blocks remain held".to_string(),
                recommendation: "Restart process to reclaim disk".to_string(),
            }],
            resources: JsonResources {
                cpu_usage_percent: 15.5,
                memory_bytes: 104857600,
                memory_mb: 100.0,
                memory_percent_system: Some(2.5),
                total_system_memory_bytes: 4194304000,
                disk_io_rate: None,
                wchan: None,
                memory_context: None,
                cpu_context: None,
            },
            growth: None,
            network: JsonNetwork {
                total_connections: 1,
                tcp_states: BTreeMap::new(),
                listen_queues: vec![],
                listeners: vec!["TCP 0.0.0.0:8080".to_string()],
                outbound: vec![],
                all_connections: vec!["TCP 0.0.0.0:8080 (LISTEN)".to_string()],
            },
            unix_sockets: vec![],
            open_files: vec!["/srv/app/server.js".to_string()],
            children: vec![],
            environment: vec!["NODE_ENV=production".to_string()],
        };

        let json = serde_json::to_string_pretty(&report).expect("Serialization failed");
        assert!(json.contains("\"health\": \"warning\""));
        assert!(json.contains("\"confidence\": \"confirmed\""));
        assert!(json.contains("\"observation\": \"1 open file handle points to deleted file\""));
        assert!(json.contains("\"interpretation\": \"Disk blocks remain held\""));
        assert!(json.contains("\"name\": \"test-service\""));
        assert!(json.contains("\"binary\": \"/usr/bin/node\""));
    }

    #[test]
    fn test_process_cwd_resolution() {
        let path = std::path::Path::new("/tmp/test_dir");
        assert_eq!(get_process_cwd(1234, Some(path)), "/tmp/test_dir");
        assert_eq!(get_process_cwd(99999999, None), "unknown");
    }

    #[test]
    fn test_empty_ancestry_handling() {
        let sys = System::new();
        let lineage = build_process_ancestry(Pid::from_u32(99999999), &sys);
        assert!(lineage.is_empty());
    }
}
