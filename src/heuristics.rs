use crate::cpu::CpuContext;
use crate::io::{DiskIoRate, ProcessIo, format_bytes};
use crate::memory::MemoryContext;
use crate::origin::Origin;
use crate::watch::{Metric, WatchReport};
use serde::Serialize;
use sysinfo::ProcessStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Possible,
    Likely,
    Confirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Health {
    Ok,
    Info,
    Warning,
    Critical,
}

impl Health {
    pub fn from_findings(findings: &[Finding]) -> Self {
        if findings.iter().any(|f| f.severity == Severity::Critical) {
            Health::Critical
        } else if findings.iter().any(|f| f.severity == Severity::Warning) {
            Health::Warning
        } else if findings.iter().any(|f| f.severity == Severity::Info) {
            Health::Info
        } else {
            Health::Ok
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub category: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub observation: String,
    pub evidence: Vec<String>,
    pub interpretation: String,
    pub recommendation: String,
}

pub fn generate_summary(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "Operating within normal resource thresholds and operating baseline.".to_string();
    }

    let mut highlights: Vec<&str> = Vec::new();
    for f in findings {
        let label = match f.category {
            "D-STATE HANG" => "stuck in uninterruptible kernel sleep (D-state)",
            "HIGH MEMORY PRESSURE" => "consuming a large portion of host RAM",
            "HIGH RAM" => "consuming significant system RAM",
            "NEAR CGROUP LIMIT" => "running close to its cgroup memory limit",
            "CGROUP OOM KILLS" => "in a cgroup with recorded OOM kills",
            "GROWING MEMORY" => "steadily using more memory",
            "GROWING FD COUNT" => "steadily opening more file descriptors",
            "GROWING THREADS" => "steadily starting more threads",
            "CPU THROTTLED" => "held back by its cgroup CPU limit",
            "CPU STALLS" => "in a cgroup that is waiting for CPU time",
            "MEMORY STALLS" => "in a cgroup that is stalling on memory",
            "DISK STALLS" => "in a cgroup that is stalling on disk I/O",
            "CPU PEGGING" => "consuming unusually high CPU",
            "HIGH DISK I/O" => "generating heavy disk throughput",
            "DELETED FILES" => "holding open file handles to deleted files",
            "PUBLIC LISTENER" => "publicly exposed on a wildcard interface",
            "UNCLOSED SOCKETS" => "leaving disconnected sockets open",
            "LISTEN BACKLOG" => "slow to accept incoming connections",
            "HIGH TCP CONNS" => "holding a high number of external connections",
            "LIMITED VISIBILITY" => "only partly visible without elevated privileges",
            "NEAR FD LIMIT" => "close to running out of file descriptors",
            "HIGH FD COUNT" => "maintaining a large number of open file descriptors",
            "ZOMBIE PROCESS" => "defunct and awaiting reaping by parent",
            "HIGH CHILD COUNT" => "spawning an unusually high number of children",
            "PRIVILEGED PORT" => "bound to a privileged system port (<1024)",
            _ => f.category,
        };
        highlights.push(label);
    }

    highlights.dedup();
    let n = highlights.len();
    match n {
        1 => format!("Process is {}.", highlights[0]),
        2 => format!("Process is {} and {}.", highlights[0], highlights[1]),
        _ => {
            let all_but_last = highlights[..n - 1].join(", ");
            format!("Process is {}, and {}.", all_but_last, highlights[n - 1])
        }
    }
}

pub struct ProcessSnapshot<'a> {
    pub pid: u32,
    pub name: &'a str,
    pub cmd: &'a [String],
    pub cpu_usage: f32,
    pub memory_bytes: u64,
    pub total_system_memory_bytes: u64,
    pub status: ProcessStatus,
    pub parent_pid: Option<u32>,
    pub children_count: usize,
    pub fd_count: usize,
    pub fd_limit: Option<u64>,
    pub io: &'a ProcessIo,
    pub disk_io_rate: Option<DiskIoRate>,
    pub wchan: Option<&'a str>,
    pub memory_context: Option<&'a MemoryContext>,
    pub origin: Option<&'a Origin>,
    pub cpu_context: Option<&'a CpuContext>,
    pub growth: Option<&'a WatchReport>,
}

pub fn analyze_snapshot(snapshot: &ProcessSnapshot) -> Vec<Finding> {
    let mut findings = Vec::new();

    check_zombie_state(snapshot, &mut findings);
    check_visibility(snapshot, &mut findings);
    check_wchan_and_state(snapshot, &mut findings);
    check_cgroup_memory(snapshot, &mut findings);
    check_memory_usage(snapshot, &mut findings);
    check_growth(snapshot, &mut findings);
    check_cpu_usage(snapshot, &mut findings);
    check_cpu_throttling(snapshot, &mut findings);
    check_pressure(snapshot, &mut findings);
    check_disk_io_rate(snapshot, &mut findings);
    check_wildcard_binds(snapshot, &mut findings);
    check_external_tcp_connections(snapshot, &mut findings);
    check_close_wait(snapshot, &mut findings);
    check_listen_queues(snapshot, &mut findings);
    check_deleted_open_files(snapshot, &mut findings);
    check_privileged_ports(snapshot, &mut findings);
    check_high_fd_count(snapshot, &mut findings);
    check_child_processes(snapshot, &mut findings);

    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    findings
}

fn check_wchan_and_state(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let status_str = format!("{:?}", snapshot.status);
    let is_d_state = status_str.contains("Uninterruptible") || status_str.eq_ignore_ascii_case("D");

    if is_d_state {
        let wchan_info = snapshot.wchan.unwrap_or("disk/driver I/O");
        findings.push(Finding {
            category: "D-STATE HANG",
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            observation: format!(
                "Process is in Uninterruptible Sleep (D-state) on kernel wait channel '{}'.",
                wchan_info
            ),
            evidence: vec![
                "Scheduler state: TASK_UNINTERRUPTIBLE (D)".to_string(),
                format!("Kernel wait channel (wchan): {}", wchan_info),
            ],
            interpretation: "Process is blocked in a kernel driver or storage I/O operation. POSIX signals (including SIGKILL / kill -9) are ignored until the kernel I/O request unblocks.".to_string(),
            recommendation: "Inspect storage subsystem, hung NFS mounts, or kernel dmesg logs for storage/driver timeouts.".to_string(),
        });
    }
}

fn check_disk_io_rate(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    if let Some(rate) = snapshot.disk_io_rate {
        let total_bytes_sec = rate.read_bytes_per_sec + rate.write_bytes_per_sec;
        let threshold_mb = 20.0 * 1024.0 * 1024.0; // 20 MB/s

        if total_bytes_sec >= threshold_mb {
            let total_mb_s = total_bytes_sec / (1024.0 * 1024.0);
            let read_mb_s = rate.read_bytes_per_sec / (1024.0 * 1024.0);
            let write_mb_s = rate.write_bytes_per_sec / (1024.0 * 1024.0);

            findings.push(Finding {
                category: "HIGH DISK I/O",
                severity: Severity::Warning,
                confidence: Confidence::Likely,
                observation: format!(
                    "High disk throughput: {:.1} MB/s total ({:.1} MB/s read, {:.1} MB/s write).",
                    total_mb_s, read_mb_s, write_mb_s
                ),
                evidence: vec![
                    format!("Read rate: {:.1} MB/s", read_mb_s),
                    format!("Write rate: {:.1} MB/s", write_mb_s),
                    "Sampling window: 200ms delta".to_string(),
                ],
                interpretation: "Heavy disk read/write bandwidth that may saturate storage queues and degrade system responsiveness.".to_string(),
                recommendation: "Check for unbuffered file logging, large core dumps, or swap thrashing.".to_string(),
            });
        }
    }
}

fn check_child_processes(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    if snapshot.children_count >= 50 {
        findings.push(Finding {
            category: "HIGH CHILD COUNT",
            severity: Severity::Warning,
            confidence: Confidence::Likely,
            observation: format!(
                "Process has spawned {} active child processes/workers (PID {}).",
                snapshot.children_count, snapshot.pid
            ),
            evidence: vec![format!("Direct child process count: {}", snapshot.children_count)],
            interpretation: "Elevated worker count that increases context switching overhead and process table consumption.".to_string(),
            recommendation: "Ensure child processes are properly reaped and pooled to avoid process table exhaustion.".to_string(),
        });
    }
}

/// Adds the exact command to run when we know what manages the process.
fn with_command(advice: &str, label: &str, command: Option<String>) -> String {
    match command {
        Some(command) => format!("{} {}: `{}`.", advice, label, command),
        None => advice.to_string(),
    }
}

fn is_zombie(snapshot: &ProcessSnapshot) -> bool {
    matches!(snapshot.status, ProcessStatus::Zombie | ProcessStatus::Dead)
        || snapshot.name.contains("<defunct>")
        // Only the whole command: `grep '<defunct>'` is not a zombie
        || matches!(snapshot.cmd, [only] if only.ends_with("<defunct>"))
}

/// Without this, a process we can't inspect would be reported as healthy.
fn check_visibility(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    // A zombie has no descriptors left to inspect
    if !snapshot.io.fd_access_denied || is_zombie(snapshot) {
        return;
    }
    findings.push(Finding {
        category: "LIMITED VISIBILITY",
        severity: Severity::Info,
        confidence: Confidence::Confirmed,
        observation: "Permission denied reading this process's file descriptors.".to_string(),
        evidence: vec![format!("/proc/{}/fd: permission denied", snapshot.pid)],
        interpretation: "Open files, sockets, listeners, deleted files, and descriptor usage were not checked. Their absence from this report does not mean there are none.".to_string(),
        recommendation: "Run procwhy again with sudo for a full diagnosis.".to_string(),
    });
}

fn check_zombie_state(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    if is_zombie(snapshot) {
        let parent_info = match snapshot.parent_pid {
            Some(ppid) => format!("parent PID {}", ppid),
            None => "unknown parent".to_string(),
        };
        findings.push(Finding {
            category: "ZOMBIE PROCESS",
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            observation: format!(
                "Defunct process. It has terminated but {} has not reaped its exit status via waitpid().",
                parent_info
            ),
            evidence: vec![
                format!("Scheduler state: {:?}", snapshot.status),
                format!("Parent: {}", parent_info),
            ],
            interpretation: "The process descriptor remains allocated in the kernel process table until reaped by its parent.".to_string(),
            recommendation: format!("Signal {} or restart the parent to reap terminated child processes.", parent_info),
        });
    }
}

/// Working set at or above this share of the cgroup limit is worth a warning.
const CGROUP_LIMIT_WARN_PERCENT: f64 = 90.0;

fn check_cgroup_memory(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let Some(ctx) = snapshot.memory_context else {
        return;
    };
    let Some(cgroup) = &ctx.cgroup else {
        return;
    };

    if let Some(limit) = &cgroup.limit
        && limit.working_set_percent() >= CGROUP_LIMIT_WARN_PERCENT
    {
        let mut evidence = vec![
            format!(
                "Limit: {} (set on {})",
                format_bytes(limit.limit_bytes),
                limit.path
            ),
            format!("Working set: {}", format_bytes(limit.working_set_bytes)),
            format!(
                "Total usage including page cache: {}",
                format_bytes(limit.usage_bytes)
            ),
            format!(
                "This process (RSS): {}",
                format_bytes(snapshot.memory_bytes)
            ),
        ];
        evidence.extend(oom_evidence(ctx));

        findings.push(Finding {
            category: "NEAR CGROUP LIMIT",
            severity: Severity::Warning,
            confidence: Confidence::Likely,
            observation: format!(
                "Cgroup working set is {} of its {} limit ({:.1}%).",
                format_bytes(limit.working_set_bytes),
                format_bytes(limit.limit_bytes),
                limit.working_set_percent()
            ),
            evidence,
            interpretation: "If the cgroup reaches its limit and the kernel cannot reclaim enough memory, it will OOM-kill a process in the cgroup, even if the host has free RAM. Usage is shared by every process in the cgroup, so this process may not be the main consumer.".to_string(),
            recommendation: "Compare this process's RSS with the cgroup total to find the main consumer, then reduce its memory use or raise the limit.".to_string(),
        });
    }

    if let Some(kills) = cgroup.oom_kills.filter(|&k| k > 0) {
        findings.push(Finding {
            category: "CGROUP OOM KILLS",
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            observation: format!(
                "The OOM killer has killed {} process(es) in this process's cgroup.",
                kills
            ),
            evidence: vec![
                format!("Cgroup: {}", cgroup.path),
                format!("oom_kill counter: {}", kills),
            ],
            interpretation: "The counter is cumulative since the cgroup was created. It does not show when the kills happened, which processes were killed, or whether the cgroup limit or host-wide memory exhaustion caused them.".to_string(),
            recommendation: with_command(
                "Check the kernel log for the victims and times (e.g. `journalctl -k -g 'killed process'`).",
                "Service or container logs",
                snapshot.origin.map(Origin::logs_command),
            ),
        });
    }
}

/// Swap and OOM score evidence, for whichever values the OS reported.
fn oom_evidence(ctx: &MemoryContext) -> Vec<String> {
    let mut evidence = Vec::new();
    if let Some(swap) = ctx.swap_bytes {
        evidence.push(format!("Process swap: {}", format_bytes(swap)));
    }
    if let Some(score) = ctx.oom_score {
        evidence.push(match ctx.oom_score_adj {
            Some(-1000) => format!("OOM score: {} (adj -1000, exempt from OOM killer)", score),
            Some(adj) => format!("OOM score: {} (adj {})", score, adj),
            None => format!("OOM score: {}", score),
        });
    }
    evidence
}

/// Everything measured that bears on whether high RSS is an OOM risk.
fn memory_context_evidence(ctx: Option<&MemoryContext>) -> Vec<String> {
    let Some(ctx) = ctx else {
        return vec!["Note: cgroup limits and swap could not be measured.".to_string()];
    };
    let mut evidence = vec![match &ctx.cgroup {
        None => "Cgroup memory limit: unknown".to_string(),
        Some(cgroup) => match &cgroup.limit {
            None => "Cgroup memory limit: none".to_string(),
            Some(limit) => format!(
                "Cgroup memory limit: {} ({:.1}% used)",
                format_bytes(limit.limit_bytes),
                limit.working_set_percent()
            ),
        },
    }];
    evidence.extend(oom_evidence(ctx));
    evidence
}

fn check_memory_usage(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    if snapshot.total_system_memory_bytes == 0 {
        return;
    }

    let mem_pct =
        (snapshot.memory_bytes as f64 / snapshot.total_system_memory_bytes as f64) * 100.0;
    let mem_mb = snapshot.memory_bytes as f64 / 1024.0 / 1024.0;
    let total_gb = snapshot.total_system_memory_bytes as f64 / 1024.0 / 1024.0 / 1024.0;

    if mem_pct >= 50.0 {
        findings.push(Finding {
            category: "HIGH MEMORY PRESSURE",
            severity: Severity::Warning,
            confidence: Confidence::Likely,
            observation: format!(
                "Resident memory is {:.1} MB ({:.1}% of {:.1} GB host RAM).",
                mem_mb, mem_pct, total_gb
            ),
            evidence: [
                format!("Resident memory (RSS): {:.1} MB", mem_mb),
                format!("Host RAM share: {:.1}%", mem_pct),
                format!("Total host RAM: {:.1} GB", total_gb),
            ]
            .into_iter()
            .chain(memory_context_evidence(snapshot.memory_context))
            .collect(),
            interpretation: "RSS accounts for at least half of visible host RAM. Whether this causes an OOM event depends on free swap, cgroup memory limits, kernel overcommit policy, and page-cache reclaim. RSS alone does not establish it.".to_string(),
            recommendation: "Check whether memory is still growing, and how much RAM and swap the host has free, before concluding the process is at OOM risk.".to_string(),
        });
    } else if mem_pct >= 20.0 {
        findings.push(Finding {
            category: "HIGH RAM",
            severity: Severity::Warning,
            confidence: Confidence::Likely,
            observation: format!(
                "Process consumes {:.1} MB ({:.1}% of {:.1} GB host RAM).",
                mem_mb, mem_pct, total_gb
            ),
            evidence: [
                format!("Resident memory (RSS): {:.1} MB", mem_mb),
                format!("Host RAM share: {:.1}%", mem_pct),
            ]
            .into_iter()
            .chain(memory_context_evidence(snapshot.memory_context))
            .collect(),
            interpretation: "Substantial RSS relative to visible host RAM. Actual system pressure depends on other processes, page cache, swap, and cgroup limits.".to_string(),
            recommendation: "Monitor for growth over time.".to_string(),
        });
    }
}

fn check_cpu_usage(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    if snapshot.cpu_usage >= 90.0 {
        findings.push(Finding {
            category: "CPU PEGGING",
            severity: Severity::Warning,
            confidence: Confidence::Likely,
            observation: format!("{:.1}% CPU utilization over the sampling window.", snapshot.cpu_usage),
            evidence: vec![
                format!("CPU utilization: {:.1}%", snapshot.cpu_usage),
                format!("Scheduler state: {:?}", snapshot.status),
                format!("Kernel wait channel: {}", snapshot.wchan.unwrap_or("-")),
                "Sample duration: 200ms".to_string(),
            ],
            interpretation: "Sustained high CPU utilization observed during the sampling window. The process was actively scheduled rather than waiting on I/O or a lock. Root cause — busy-loop, heavy computation, or a spinning lock — cannot be determined from scheduler metrics alone.".to_string(),
            recommendation: "Capture a stack profile (e.g. `perf top -p <pid>` or `pstack <pid>`) to identify the hot code path before drawing conclusions.".to_string(),
        });
    }
}

fn check_growth(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let Some(report) = snapshot.growth else {
        return;
    };
    for trend in report.trends.iter().filter(|t| t.growing) {
        // How much is left before a known limit stops the growth
        let headroom = match trend.metric {
            Metric::Memory => snapshot
                .memory_context
                .and_then(|c| c.cgroup.as_ref()?.limit.as_ref())
                .map(|l| l.limit_bytes.saturating_sub(l.working_set_bytes)),
            Metric::Descriptors => snapshot
                .fd_limit
                .map(|l| l.saturating_sub(snapshot.fd_count as u64)),
            Metric::Threads => None,
        };
        let (category, interpretation, recommendation) = match trend.metric {
            Metric::Memory => (
                "GROWING MEMORY",
                "Memory rose throughout the sampling window. This can be a leak, but caches filling up and a process warming up look the same over a short time.",
                "Watch for longer under steady load (e.g. --watch 10m). If it never levels off, take a heap profile.",
            ),
            Metric::Descriptors => (
                "GROWING FD COUNT",
                "Open descriptors rose throughout the sampling window. Under steady load this usually means files or sockets are not being closed. Rising load looks the same.",
                "Watch for longer under steady load. Use --all to see which files or sockets are piling up.",
            ),
            Metric::Threads => (
                "GROWING THREADS",
                "The thread count rose throughout the sampling window. Threads may be blocked, or started without a limit. Rising load looks the same.",
                "Watch for longer under steady load, then take a thread dump to see what the threads are waiting for.",
            ),
        };
        let mut evidence = vec![
            format!(
                "Rate: about {} per hour",
                trend.metric.format(trend.per_hour)
            ),
            format!("{} samples over {:.0}s", report.samples, report.seconds),
        ];
        if let Some(headroom) = headroom {
            let seconds = headroom as f64 / trend.per_hour * 3600.0;
            evidence.push(format!(
                "At this rate, the limit is reached in about {}",
                format_rough_duration(seconds)
            ));
        }
        findings.push(Finding {
            category,
            severity: Severity::Warning,
            confidence: Confidence::Possible,
            observation: format!(
                "{} grew from {} to {} in {:.0} seconds.",
                trend.metric.label(),
                trend.metric.format(trend.start),
                trend.metric.format(trend.end),
                report.seconds
            ),
            evidence,
            interpretation: interpretation.to_string(),
            recommendation: recommendation.to_string(),
        });
    }
}

fn format_rough_duration(seconds: f64) -> String {
    match seconds {
        s if s < 120.0 => format!("{:.0} seconds", s),
        s if s < 7200.0 => format!("{:.0} minutes", s / 60.0),
        s if s < 172_800.0 => format!("{:.0} hours", s / 3600.0),
        s => format!("{:.0} days", s / 86_400.0),
    }
}

fn check_cpu_throttling(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let Some(limit) = snapshot.cpu_context.and_then(|c| c.limit.as_ref()) else {
        return;
    };
    if limit.sampled_throttled == 0 {
        return;
    }
    let total_percent = limit.total_throttled as f64 / limit.total_periods.max(1) as f64 * 100.0;
    findings.push(Finding {
        category: "CPU THROTTLED",
        severity: Severity::Warning,
        confidence: Confidence::Confirmed,
        observation: format!(
            "The cgroup's limit of {:.2} CPU cores was hit in {} of {} scheduling period(s) during sampling.",
            limit.cores, limit.sampled_throttled, limit.sampled_periods.max(limit.sampled_throttled)
        ),
        evidence: vec![
            format!("CPU limit: {:.2} cores (set on {})", limit.cores, limit.path),
            format!(
                "Since the cgroup was created: throttled in {:.1}% of periods ({} of {})",
                total_percent, limit.total_throttled, limit.total_periods
            ),
            format!("This process: {:.1}% CPU", snapshot.cpu_usage),
        ],
        interpretation: "When the cgroup uses up its CPU allowance, the kernel pauses it until the next period, even if the host has idle CPUs. This adds latency while CPU usage looks moderate. The limit is shared by every process in the cgroup.".to_string(),
        recommendation: "Raise the CPU limit, or reduce the number of threads and the CPU work competing for it.".to_string(),
    });
}

/// Share of the last 10 seconds spent stalled that is worth a warning.
const PRESSURE_WARN_PERCENT: f64 = 20.0;

fn check_pressure(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let Some(pressure) = snapshot.cpu_context.and_then(|c| c.pressure) else {
        return;
    };
    // Throttled tasks count as waiting for CPU: don't report the same cause twice
    let throttled = findings.iter().any(|f| f.category == "CPU THROTTLED");
    let stalls = [
        (
            "CPU STALLS",
            "CPU time",
            if throttled { 0.0 } else { pressure.cpu },
            "Look for other busy processes on the host or in the cgroup, or add CPU capacity.",
        ),
        (
            "MEMORY STALLS",
            "memory",
            pressure.memory,
            "Check for a tight memory limit, swapping, or a host that is low on RAM.",
        ),
        (
            "DISK STALLS",
            "disk I/O",
            pressure.io,
            "Check disk latency and which processes are using the disk (e.g. `iostat -x 1`).",
        ),
    ];
    for (category, resource, percent, recommendation) in stalls {
        if percent < PRESSURE_WARN_PERCENT {
            continue;
        }
        findings.push(Finding {
            category,
            severity: Severity::Warning,
            confidence: Confidence::Likely,
            observation: format!(
                "Tasks in this process's cgroup were stalled waiting for {} for {:.0}% of the last 10 seconds.",
                resource, percent
            ),
            evidence: vec![format!(
                "Pressure (some, avg10): CPU {:.1}%, memory {:.1}%, disk I/O {:.1}%",
                pressure.cpu, pressure.memory, pressure.io
            )],
            interpretation: "At least one task could not run because it was waiting for this resource. The figure covers the whole cgroup, so the stalled task may belong to another process in it.".to_string(),
            recommendation: recommendation.to_string(),
        });
    }
}

fn check_wildcard_binds(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let mut wildcard_listeners = Vec::new();

    for conn in &snapshot.io.network_connections {
        if conn.contains("LISTEN") {
            let is_wildcard = conn.contains("0.0.0.0:")
                || conn.contains("[::]:")
                || conn.contains("*:")
                || conn.contains("TCP *");

            if is_wildcard {
                wildcard_listeners.push(conn.clone());
            }
        }
    }

    if !wildcard_listeners.is_empty() {
        let count = wildcard_listeners.len();
        let sample = wildcard_listeners[0].clone();
        let desc = if count == 1 {
            format!("Process is bound to wildcard interface: {}", sample)
        } else {
            format!(
                "Process is bound to {} wildcard interfaces ({})",
                count, sample
            )
        };

        findings.push(Finding {
            category: "PUBLIC LISTENER",
            severity: Severity::Warning,
            confidence: Confidence::Possible,
            observation: desc,
            evidence: vec![format!("Listener bind: {}", sample)],
            interpretation: "This socket accepts connections on all network interfaces. For many services this is intentional and correct. Whether it represents a risk depends on firewall rules, network topology, and whether the service is meant to be externally reachable.".to_string(),
            recommendation: "Confirm the service is intended to be publicly reachable. If not, bind to 127.0.0.1 or a specific interface instead.".to_string(),
        });
    }
}

fn check_external_tcp_connections(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let mut external_count = 0;

    for conn in &snapshot.io.network_connections {
        if conn.starts_with("TCP") && !conn.contains("LISTEN") {
            let is_local =
                conn.contains("127.0.0.1") || conn.contains("[::1]") || conn.contains("localhost");

            if !is_local && (conn.contains("->") || conn.contains("ESTABLISHED")) {
                external_count += 1;
            }
        }
    }

    if external_count > 10 {
        findings.push(Finding {
            category: "HIGH TCP CONNS",
            severity: Severity::Warning,
            confidence: Confidence::Possible,
            observation: format!(
                "Process has {} active external TCP connections (threshold: 10).",
                external_count
            ),
            evidence: vec![format!("External connection count: {}", external_count)],
            interpretation: "Elevated connection count relative to a baseline of 10. For a connection-pooling service, a proxy, or a load balancer this may be entirely expected. Worth verifying against the service's normal operating range.".to_string(),
            recommendation: "Compare against the service's configured connection pool size. Investigate if connections are accumulating in TIME_WAIT or CLOSE_WAIT state.".to_string(),
        });
    }
}

/// CLOSE_WAIT is normally brief, so this many at once is unusual.
const CLOSE_WAIT_WARN: usize = 10;

fn check_close_wait(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let states = snapshot.io.tcp_states();
    let count = states.get("CLOSE_WAIT").copied().unwrap_or(0);
    if count < CLOSE_WAIT_WARN {
        return;
    }
    findings.push(Finding {
        category: "UNCLOSED SOCKETS",
        severity: Severity::Warning,
        confidence: Confidence::Likely,
        observation: format!("{} TCP connections are in CLOSE_WAIT.", count),
        evidence: states.iter().map(|(s, n)| format!("{}: {}", s, n)).collect(),
        interpretation: "The other side has closed these connections, but this process has not closed its end. They stay open until it does, so this usually means the application is not closing sockets, or is stuck before it gets to them. Each one uses a file descriptor.".to_string(),
        recommendation: "Check that the application closes connections and response bodies on every path, including errors and timeouts. Run again to see whether the count grows.".to_string(),
    });
}

/// With an unknown capacity, this many waiting connections is worth mentioning.
const LISTEN_WAITING_WARN: u32 = 16;

fn check_listen_queues(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    // Report the fullest queue; the others are in the evidence
    let is_high = |q: &&crate::io::ListenQueue| match q.capacity {
        Some(capacity) => q.waiting * 2 >= capacity.max(1),
        None => q.waiting >= LISTEN_WAITING_WARN,
    };
    let queues: Vec<_> = snapshot.io.listen_queues.iter().filter(is_high).collect();
    let is_full = |q: &crate::io::ListenQueue| q.capacity.is_some_and(|c| q.waiting >= c);
    let Some(worst) = queues.iter().max_by_key(|q| (is_full(q), q.waiting)) else {
        return;
    };
    let describe = |q: &crate::io::ListenQueue| match q.capacity {
        Some(capacity) => format!(
            "{}: {} waiting, capacity {}",
            q.address, q.waiting, capacity
        ),
        None => format!("{}: {} waiting, capacity unknown", q.address, q.waiting),
    };
    findings.push(Finding {
        category: "LISTEN BACKLOG",
        severity: Severity::Warning,
        confidence: Confidence::Confirmed,
        observation: format!(
            "{} connection(s) to {} are waiting to be accepted{}.",
            worst.waiting,
            worst.address,
            if is_full(worst) { ", and the queue is full" } else { "" }
        ),
        evidence: queues.iter().map(|q| describe(q)).collect(),
        interpretation: "Clients have connected but the process has not accepted them yet, so they see delays. When the queue is full, new connections are dropped and clients time out. A brief burst can also cause this.".to_string(),
        recommendation: "Check whether the process is blocked or out of workers. If it only falls behind in short bursts, raise its listen backlog (and net.core.somaxconn, which caps it).".to_string(),
    });
}

fn check_deleted_open_files(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let mut deleted_items = snapshot.io.deleted_files.clone();

    if deleted_items.is_empty() {
        for f in &snapshot.io.open_files {
            if f.ends_with(" (deleted)") && !crate::io::is_memory_backed(f) {
                deleted_items.push(crate::io::DeletedFile {
                    path: f.clone(),
                    size_bytes: 0,
                });
            }
        }
    }

    if !deleted_items.is_empty() {
        let count = deleted_items.len();
        let total_bytes: u64 = deleted_items.iter().map(|d| d.size_bytes).sum();
        let largest = deleted_items.iter().max_by_key(|d| d.size_bytes);
        let sample_path = &deleted_items[0].path;

        let obs_text = if total_bytes > 0 {
            format!(
                "{} deleted file(s) held open ({} allocated on disk).",
                count,
                crate::io::format_bytes(total_bytes)
            )
        } else if count == 1 {
            format!("1 deleted file held open ({}).", sample_path)
        } else {
            format!("{} deleted files held open (e.g. {}).", count, sample_path)
        };

        let mut evidence = vec![format!("Deleted files held open: {}", count)];
        if total_bytes > 0 {
            evidence.push(format!(
                "Total disk space held: {}",
                crate::io::format_bytes(total_bytes)
            ));
        }
        if let Some(l) = largest {
            if l.size_bytes > 0 && count > 1 {
                evidence.push(format!(
                    "Largest deleted file: {} ({})",
                    l.path,
                    crate::io::format_bytes(l.size_bytes)
                ));
            } else if l.size_bytes == 0 {
                evidence.push(format!("Sample unlinked path: {}", sample_path));
            }
        } else {
            evidence.push(format!("Sample unlinked path: {}", sample_path));
        }

        findings.push(Finding {
            category: "DELETED FILES",
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            observation: obs_text,
            evidence,
            interpretation: "Filesystem space remains allocated and cannot be reclaimed until those descriptors close.".to_string(),
            recommendation: with_command(
                "Restart or signal the process to release deleted file handles and free disk space.",
                "To restart it",
                snapshot.origin.and_then(Origin::restart_command),
            ),
        });
    }
}

fn check_privileged_ports(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let mut priv_ports = Vec::new();

    for conn in &snapshot.io.network_connections {
        if conn.contains("LISTEN")
            && let Some(port) = extract_port(conn)
            && port < 1024
        {
            priv_ports.push((port, conn.clone()));
        }
    }

    if !priv_ports.is_empty() {
        let sample = &priv_ports[0];
        findings.push(Finding {
            category: "PRIVILEGED PORT",
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            observation: format!(
                "Bound to privileged system port {} ({}).",
                sample.0, sample.1
            ),
            evidence: vec![format!("Privileged port: {}", sample.0)],
            interpretation: "Required CAP_NET_BIND_SERVICE or superuser capabilities at bind time."
                .to_string(),
            recommendation:
                "Ensure least-privilege principles are followed if running as a non-root service."
                    .to_string(),
        });
    }
}

/// Share of the descriptor limit in use that is worth a warning.
const FD_LIMIT_WARN_RATIO: f64 = 0.8;

fn check_high_fd_count(snapshot: &ProcessSnapshot, findings: &mut Vec<Finding>) {
    let total_fds = if snapshot.fd_count > 0 {
        snapshot.fd_count
    } else {
        snapshot.io.open_files.len()
            + snapshot.io.unix_sockets.len()
            + snapshot.io.network_connections.len()
    };

    // Only a measured count is comparable to the limit
    if let Some(limit) = snapshot.fd_limit.filter(|&l| l > 0)
        && snapshot.fd_count as f64 / limit as f64 >= FD_LIMIT_WARN_RATIO
    {
        findings.push(Finding {
            category: "NEAR FD LIMIT",
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            observation: format!(
                "Process has {} of {} allowed file descriptors open ({:.0}%).",
                snapshot.fd_count,
                limit,
                snapshot.fd_count as f64 / limit as f64 * 100.0
            ),
            evidence: vec![
                format!("Total open FDs: {}", snapshot.fd_count),
                format!("Soft limit (RLIMIT_NOFILE): {}", limit),
                format!("Open files: {}", snapshot.io.open_files.len()),
                format!("Sockets: {}", snapshot.io.unix_sockets.len() + snapshot.io.network_connections.len()),
            ],
            interpretation: "At the limit, opening files and accepting connections fails with EMFILE (\"Too many open files\"). This can be a descriptor leak or a limit that is too low for the workload.".to_string(),
            recommendation: "Check whether the count keeps growing. If it does, look for a leak. If it is stable, raise the limit (LimitNOFILE= in systemd, or ulimit -n).".to_string(),
        });
        return;
    }

    // 256 is well above a healthy daemon baseline (stdio + epoll + sockets)
    // but below the common default ulimit of 1024, giving a useful early warning.
    if total_fds >= 256 {
        findings.push(Finding {
            category: "HIGH FD COUNT",
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            observation: format!("Process has {} open file descriptors.", total_fds),
            evidence: vec![
                format!("Total open FDs: {}", total_fds),
                format!("Open files: {}", snapshot.io.open_files.len()),
                format!("Sockets: {}", snapshot.io.unix_sockets.len() + snapshot.io.network_connections.len()),
            ],
            interpretation: "Elevated descriptor usage that may approach default ulimit thresholds on some systems.".to_string(),
            recommendation: "Check file descriptor limits (ulimit -n) to prevent EMFILE exhaustion.".to_string(),
        });
    }
}

fn extract_port(conn: &str) -> Option<u16> {
    if let Some(pos) = conn.rfind(':') {
        let rest = &conn[pos + 1..];
        let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let port = num_str.parse::<u16>().ok()?;
        // Port 0 is not a real bound port — skip to avoid false PRIVILEGED PORT findings
        if port == 0 { None } else { Some(port) }
    } else {
        None
    }
}

pub fn redact_env_var(env_str: &str) -> String {
    let sensitive_keys = [
        "KEY",
        "SECRET",
        "TOKEN",
        "PASS",
        "PASSWORD",
        "AUTH",
        "CREDENTIAL",
        "PRIVATE",
        "APIKEY",
        "DATABASE_URL",
        "CERT",
        "SIGNATURE",
    ];

    if let Some((k, v)) = env_str.split_once('=') {
        // Check for embedded URI credentials: e.g. http://user:pass@host
        if v.contains("://") && v.contains('@') {
            if let Some(at_idx) = v.rfind('@')
                && let Some(colon_idx) = v[..at_idx].rfind(':')
            {
                let proto_end = v.find("://").map(|i| i + 3).unwrap_or(0);
                if colon_idx > proto_end {
                    return format!("{}={}:***{}", k, &v[..colon_idx], &v[at_idx..]);
                }
            }
            return format!("{}=*** [REDACTED]", k);
        }

        let upper_k = k.to_uppercase();
        let is_sensitive = sensitive_keys.iter().any(|&s| upper_k.contains(s));

        if is_sensitive {
            // Preserve well-known token prefixes for identification while masking the secret
            if v.len() > 8 && v.starts_with("sk-") {
                return format!("{}=sk-*** [REDACTED]", k);
            }
            if v.len() > 8 && v.starts_with("ghp_") {
                return format!("{}=ghp_*** [REDACTED]", k);
            }

            return format!("{}=*** [REDACTED]", k);
        }
    }

    env_str.to_string()
}

/// Masks secrets in a command line: `--password=x`, `--token x`, `KEY=x`,
/// `Bearer x`, credentials in URLs, and well-known token formats.
/// Best effort: a secret passed as a bare argument can't be recognised.
pub fn redact_cmd(args: &[String]) -> Vec<String> {
    let mut redact_next = false;
    args.iter()
        .map(|arg| {
            // Shell scripts (`sh -c "..."`) hold several words in one argument
            arg.split_inclusive(char::is_whitespace)
                .map(|piece| {
                    let word = piece.trim_end_matches(char::is_whitespace);
                    redact_word(word, &mut redact_next) + &piece[word.len()..]
                })
                .collect::<String>()
        })
        .collect()
}

/// A masked command line that is safe to print on one line: control characters
/// (newlines, terminal escapes) become spaces, and `max_chars` limits its length.
pub fn display_cmd_line(args: &[String], max_chars: Option<usize>) -> String {
    let line = redact_cmd(args)
        .join(" ")
        .split(|c: char| c.is_control() || c == ' ')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    match max_chars.and_then(|max| line.char_indices().nth(max)) {
        Some((cut, _)) => format!("{}…", &line[..cut]),
        None => line,
    }
}

fn redact_word(word: &str, redact_next: &mut bool) -> String {
    const MASK: &str = "***";
    if word.is_empty() {
        return String::new();
    }
    let follows_secret_flag = std::mem::take(redact_next);

    if matches!(word.to_lowercase().as_str(), "bearer" | "basic") {
        *redact_next = true;
        return word.to_string();
    }
    if follows_secret_flag && !word.starts_with('-') {
        return MASK.to_string();
    }
    if let Some(redacted) = redact_url_credentials(word) {
        return redacted;
    }
    if let Some((key, _)) = word.split_once('=') {
        return if is_secret_name(key) {
            format!("{}={}", key, MASK)
        } else {
            word.to_string()
        };
    }
    if word.starts_with('-') && is_secret_name(word) {
        *redact_next = true;
        return word.to_string();
    }
    for prefix in ["sk-", "ghp_", "github_pat_", "xoxb-"] {
        if word.len() > prefix.len() + 8 && word.starts_with(prefix) {
            return format!("{}{}", prefix, MASK);
        }
    }
    word.to_string()
}

/// Compares whole words, so `--author` and `--keyboard` don't count as secrets.
fn is_secret_name(name: &str) -> bool {
    const SECRET_WORDS: [&str; 12] = [
        "password",
        "passwd",
        "passphrase",
        "pass",
        "secret",
        "token",
        "key",
        "apikey",
        "auth",
        "credential",
        "credentials",
        "pwd",
    ];
    name.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| SECRET_WORDS.contains(&part))
}

/// `scheme://user:pass@host` -> `scheme://user:***@host`
fn redact_url_credentials(word: &str) -> Option<String> {
    let start = word.find("://")? + 3;
    let at = start + word[start..].rfind('@')?;
    let userinfo = &word[start..at];
    match userinfo.find(':') {
        Some(colon) => Some(format!("{}:***{}", &word[..start + colon], &word[at..])),
        // `https://TOKEN@host`, but not `https://host/@user`
        None if !userinfo.contains('/') => Some(format!("{}***{}", &word[..start], &word[at..])),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{CgroupLimit, CgroupMemory};

    fn dummy_snapshot<'a>(io: &'a ProcessIo) -> ProcessSnapshot<'a> {
        ProcessSnapshot {
            pid: 1234,
            name: "test_process",
            cmd: &[],
            cpu_usage: 0.0,
            memory_bytes: 1024 * 1024 * 10,
            total_system_memory_bytes: 1024 * 1024 * 1024 * 16,
            status: ProcessStatus::Run,
            parent_pid: Some(1),
            children_count: 0,
            fd_count: 0,
            fd_limit: None,
            io,
            disk_io_rate: None,
            wchan: None,
            memory_context: None,
            origin: None,
            cpu_context: None,
            growth: None,
        }
    }

    #[test]
    fn test_normal_process_baseline() {
        let io = ProcessIo::default();
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(findings.is_empty());
    }

    #[test]
    fn test_memory_exceeding_50_percent() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.total_system_memory_bytes = 1000;
        snapshot.memory_bytes = 600;

        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings
                .iter()
                .any(|f| f.category == "HIGH MEMORY PRESSURE")
        );
        let f = findings
            .iter()
            .find(|f| f.category == "HIGH MEMORY PRESSURE")
            .unwrap();
        // Warning (not Critical) — RSS/host-RAM alone cannot reliably predict OOM events
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(f.confidence, Confidence::Likely);
    }

    #[test]
    fn test_memory_exceeding_20_percent() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.total_system_memory_bytes = 1000;
        snapshot.memory_bytes = 250;

        let findings = analyze_snapshot(&snapshot);
        assert!(findings.iter().any(|f| f.category == "HIGH RAM"));
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].confidence, Confidence::Likely);
    }

    #[test]
    fn test_uninterruptible_d_state() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.status = ProcessStatus::UninterruptibleDiskSleep;
        snapshot.wchan = Some("io_schedule");

        let findings = analyze_snapshot(&snapshot);
        assert!(findings.iter().any(|f| f.category == "D-STATE HANG"));
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].confidence, Confidence::Confirmed);
    }

    #[test]
    fn test_disk_io_rate_heuristic() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.disk_io_rate = Some(DiskIoRate {
            read_bytes_per_sec: 15.0 * 1024.0 * 1024.0,
            write_bytes_per_sec: 10.0 * 1024.0 * 1024.0,
        });

        let findings = analyze_snapshot(&snapshot);
        assert!(findings.iter().any(|f| f.category == "HIGH DISK I/O"));
    }

    #[test]
    fn test_wildcard_listener() {
        let io = ProcessIo {
            open_files: vec![],
            deleted_files: vec![],
            unix_sockets: vec![],
            network_connections: vec![
                "TCP 0.0.0.0:8080 (LISTEN)".to_string(),
                "TCP 127.0.0.1:3000 (LISTEN)".to_string(),
            ],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);

        assert!(findings.iter().any(|f| f.category == "PUBLIC LISTENER"));
        assert_eq!(findings[0].confidence, Confidence::Possible);
    }

    #[test]
    fn test_more_than_10_external_tcp_connections() {
        let mut conns = Vec::new();
        for i in 1..=12 {
            conns.push(format!(
                "TCP 192.168.1.50:{} -> 93.184.216.{}:443 (ESTABLISHED)",
                50000 + i,
                i
            ));
        }
        let io = ProcessIo {
            open_files: vec![],
            deleted_files: vec![],
            unix_sockets: vec![],
            network_connections: conns,
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);

        assert!(findings.iter().any(|f| f.category == "HIGH TCP CONNS"));
    }

    #[test]
    fn test_zombie_detection() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.status = ProcessStatus::Zombie;

        let findings = analyze_snapshot(&snapshot);
        assert!(findings.iter().any(|f| f.category == "ZOMBIE PROCESS"));
        assert_eq!(findings[0].confidence, Confidence::Confirmed);
    }

    #[test]
    fn test_deleted_files_detection() {
        let io = ProcessIo {
            open_files: vec![
                "/var/log/app.log (deleted)".to_string(),
                "/etc/hosts".to_string(),
            ],
            deleted_files: vec![crate::io::DeletedFile {
                path: "/var/log/app.log (deleted)".to_string(),
                size_bytes: 4 * 1024 * 1024 * 1024, // 4 GB
            }],
            unix_sockets: vec![],
            network_connections: vec![],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);

        assert!(findings.iter().any(|f| f.category == "DELETED FILES"));
        let deleted_finding = findings
            .iter()
            .find(|f| f.category == "DELETED FILES")
            .unwrap();
        assert_eq!(deleted_finding.confidence, Confidence::Confirmed);
        assert!(
            deleted_finding
                .evidence
                .iter()
                .any(|e| e.contains("4.0 GB"))
        );
    }

    #[test]
    fn test_privileged_port_detection() {
        let io = ProcessIo {
            open_files: vec![],
            deleted_files: vec![],
            unix_sockets: vec![],
            network_connections: vec!["TCP 127.0.0.1:80 (LISTEN)".to_string()],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);

        assert!(findings.iter().any(|f| f.category == "PRIVILEGED PORT"));
    }

    #[test]
    fn test_port_zero_is_not_privileged() {
        // Port 0 appears in /proc/net/tcp for unbound sockets — must not trigger PRIVILEGED PORT
        let io = ProcessIo {
            open_files: vec![],
            deleted_files: vec![],
            unix_sockets: vec![],
            network_connections: vec!["TCP 0.0.0.0:0 (LISTEN)".to_string()],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(!findings.iter().any(|f| f.category == "PRIVILEGED PORT"));
        // But it should still flag PUBLIC LISTENER (wildcard bind)
        assert!(findings.iter().any(|f| f.category == "PUBLIC LISTENER"));
    }

    #[test]
    fn test_cpu_pegging_threshold() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.cpu_usage = 95.0;
        let findings = analyze_snapshot(&snapshot);
        assert!(findings.iter().any(|f| f.category == "CPU PEGGING"));
        let f = findings
            .iter()
            .find(|f| f.category == "CPU PEGGING")
            .unwrap();
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(f.confidence, Confidence::Likely);
        // Just below threshold: no finding
        snapshot.cpu_usage = 89.9;
        let findings2 = analyze_snapshot(&snapshot);
        assert!(!findings2.iter().any(|f| f.category == "CPU PEGGING"));
    }

    #[test]
    fn test_high_child_count_threshold() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.children_count = 50;
        let findings = analyze_snapshot(&snapshot);
        assert!(findings.iter().any(|f| f.category == "HIGH CHILD COUNT"));
        // Just below threshold: no finding
        snapshot.children_count = 49;
        let findings2 = analyze_snapshot(&snapshot);
        assert!(!findings2.iter().any(|f| f.category == "HIGH CHILD COUNT"));
    }

    #[test]
    fn test_high_fd_count_threshold() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        // Use fd_count field (real FD count path)
        snapshot.fd_count = 256;
        let findings = analyze_snapshot(&snapshot);
        assert!(findings.iter().any(|f| f.category == "HIGH FD COUNT"));
        // Just below threshold: no finding
        snapshot.fd_count = 255;
        let findings2 = analyze_snapshot(&snapshot);
        assert!(!findings2.iter().any(|f| f.category == "HIGH FD COUNT"));
    }

    #[test]
    fn test_redact_sensitive_environment_variables() {
        assert_eq!(
            redact_env_var("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            "AWS_SECRET_ACCESS_KEY=*** [REDACTED]"
        );
        assert_eq!(
            redact_env_var("DATABASE_URL=postgres://postgres:mypassword@localhost:5432/mydb"),
            "DATABASE_URL=postgres://postgres:***@localhost:5432/mydb"
        );
        assert_eq!(
            redact_env_var("SERVICE_ENDPOINT=http://admin:secret123@api.internal:8080/v1"),
            "SERVICE_ENDPOINT=http://admin:***@api.internal:8080/v1"
        );
        assert_eq!(
            redact_env_var("OPENAI_API_KEY=sk-proj-1234567890"),
            "OPENAI_API_KEY=sk-*** [REDACTED]"
        );
        assert_eq!(
            redact_env_var("PATH=/usr/local/bin:/usr/bin"),
            "PATH=/usr/local/bin:/usr/bin"
        );
    }

    #[test]
    fn test_health_levels_from_findings() {
        assert_eq!(Health::from_findings(&[]), Health::Ok);

        let info_finding = vec![Finding {
            category: "LOCK CONTENTION",
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            observation: "Waiting on futex".to_string(),
            evidence: vec![],
            interpretation: "Thread lock wait".to_string(),
            recommendation: "Inspect deadlock".to_string(),
        }];
        assert_eq!(Health::from_findings(&info_finding), Health::Info);

        let warn_finding = vec![Finding {
            category: "CPU PEGGING",
            severity: Severity::Warning,
            confidence: Confidence::Likely,
            observation: "CPU 95%".to_string(),
            evidence: vec![],
            interpretation: "Busy loop".to_string(),
            recommendation: "Profile stack".to_string(),
        }];
        assert_eq!(Health::from_findings(&warn_finding), Health::Warning);

        let critical_finding = vec![
            Finding {
                category: "CPU PEGGING",
                severity: Severity::Warning,
                confidence: Confidence::Likely,
                observation: "CPU 95%".to_string(),
                evidence: vec![],
                interpretation: "Busy loop".to_string(),
                recommendation: "Profile stack".to_string(),
            },
            Finding {
                category: "D-STATE HANG",
                severity: Severity::Critical,
                confidence: Confidence::Confirmed,
                observation: "Stuck in D-state".to_string(),
                evidence: vec![],
                interpretation: "Kernel I/O hang".to_string(),
                recommendation: "Check storage".to_string(),
            },
        ];
        assert_eq!(Health::from_findings(&critical_finding), Health::Critical);
    }

    #[test]
    fn test_generate_summary_outputs() {
        assert_eq!(
            generate_summary(&[]),
            "Operating within normal resource thresholds and operating baseline."
        );

        let one_finding = vec![Finding {
            category: "DELETED FILES",
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            observation: "Deleted files held".to_string(),
            evidence: vec![],
            interpretation: "Blocks held".to_string(),
            recommendation: "Restart".to_string(),
        }];
        assert_eq!(
            generate_summary(&one_finding),
            "Process is holding open file handles to deleted files."
        );

        let two_findings = vec![
            Finding {
                category: "CPU PEGGING",
                severity: Severity::Warning,
                confidence: Confidence::Likely,
                observation: "CPU 95%".to_string(),
                evidence: vec![],
                interpretation: "Busy loop".to_string(),
                recommendation: "Profile stack".to_string(),
            },
            Finding {
                category: "DELETED FILES",
                severity: Severity::Warning,
                confidence: Confidence::Confirmed,
                observation: "Deleted files held".to_string(),
                evidence: vec![],
                interpretation: "Blocks held".to_string(),
                recommendation: "Restart".to_string(),
            },
        ];
        assert_eq!(
            generate_summary(&two_findings),
            "Process is consuming unusually high CPU and holding open file handles to deleted files."
        );

        // Three findings: tests the N>2 branch with Oxford-comma join
        let make = |cat: &'static str| Finding {
            category: cat,
            severity: Severity::Warning,
            confidence: Confidence::Likely,
            observation: "test".to_string(),
            evidence: vec![],
            interpretation: "test".to_string(),
            recommendation: "test".to_string(),
        };
        let three_findings = vec![make("CPU PEGGING"), make("DELETED FILES"), make("HIGH RAM")];
        assert_eq!(
            generate_summary(&three_findings),
            "Process is consuming unusually high CPU, holding open file handles to deleted files, and consuming significant system RAM."
        );
    }

    #[test]
    fn test_generate_summary_unknown_category_uses_raw_name() {
        let findings = vec![Finding {
            category: "FUTURE RULE",
            severity: Severity::Info,
            confidence: Confidence::Possible,
            observation: String::new(),
            evidence: vec![],
            interpretation: String::new(),
            recommendation: String::new(),
        }];
        assert_eq!(generate_summary(&findings), "Process is FUTURE RULE.");
    }

    // ── Memory — boundary tests ───────────────────────────────────────────

    #[test]
    fn test_memory_just_below_20_percent_is_clean() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.total_system_memory_bytes = 1000;
        snapshot.memory_bytes = 199; // 19.9%
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings
                .iter()
                .any(|f| f.category == "HIGH RAM" || f.category == "HIGH MEMORY PRESSURE"),
            "19.9% RAM must produce no memory finding"
        );
    }

    #[test]
    fn test_memory_exactly_20_percent_fires_high_ram_not_oom() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.total_system_memory_bytes = 1000;
        snapshot.memory_bytes = 200; // exactly 20%
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "HIGH RAM"),
            "20% RAM must trigger HIGH RAM"
        );
        // HIGH RAM and HIGH MEMORY PRESSURE are mutually exclusive branches
        assert!(
            !findings
                .iter()
                .any(|f| f.category == "HIGH MEMORY PRESSURE"),
            "20% must NOT trigger HIGH MEMORY PRESSURE (that requires >= 50%)"
        );
    }

    #[test]
    fn test_memory_exactly_50_percent_fires_oom_not_high_ram() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.total_system_memory_bytes = 1000;
        snapshot.memory_bytes = 500; // exactly 50%
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings
                .iter()
                .any(|f| f.category == "HIGH MEMORY PRESSURE"),
            "50% RAM must trigger HIGH MEMORY PRESSURE"
        );
        assert!(
            !findings.iter().any(|f| f.category == "HIGH RAM"),
            "HIGH MEMORY PRESSURE and HIGH RAM must be mutually exclusive"
        );
    }

    #[test]
    fn test_memory_zero_total_does_not_panic_or_fire() {
        // Guard clause: total_system_memory_bytes == 0 must not divide by zero
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.total_system_memory_bytes = 0;
        snapshot.memory_bytes = 1024;
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings
                .iter()
                .any(|f| f.category == "HIGH RAM" || f.category == "HIGH MEMORY PRESSURE"),
            "Zero total memory must produce no memory findings"
        );
    }

    // ── CPU pegging — boundary tests ──────────────────────────────────────

    #[test]
    fn test_cpu_just_below_90_is_clean() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.cpu_usage = 89.99;
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings.iter().any(|f| f.category == "CPU PEGGING"),
            "89.99% CPU must not trigger CPU PEGGING"
        );
    }

    #[test]
    fn test_cpu_at_exactly_90_fires() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.cpu_usage = 90.0;
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "CPU PEGGING"),
            "Exactly 90% CPU must trigger CPU PEGGING"
        );
    }

    #[test]
    fn test_cpu_pegging_evidence_contains_wchan() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.cpu_usage = 99.0;
        snapshot.wchan = Some("do_sys_poll");
        let findings = analyze_snapshot(&snapshot);
        let f = findings
            .iter()
            .find(|f| f.category == "CPU PEGGING")
            .unwrap();
        assert!(
            f.evidence.iter().any(|e| e.contains("do_sys_poll")),
            "CPU PEGGING evidence must include the active wchan"
        );
    }

    // ── D-state hang ──────────────────────────────────────────────────────

    #[test]
    fn test_d_state_without_wchan_uses_fallback_text() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.status = ProcessStatus::UninterruptibleDiskSleep;
        snapshot.wchan = None;
        let findings = analyze_snapshot(&snapshot);
        let f = findings
            .iter()
            .find(|f| f.category == "D-STATE HANG")
            .unwrap();
        assert!(
            f.observation.contains("disk/driver I/O"),
            "D-state without wchan must use fallback text 'disk/driver I/O'"
        );
    }

    #[test]
    fn test_idle_daemon_on_futex_produces_no_findings() {
        // LOCK CONTENTION was removed — sleeping on futex with 0% CPU is normal behaviour
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.status = ProcessStatus::Sleep;
        snapshot.cpu_usage = 0.0;
        snapshot.wchan = Some("futex_do_wait");
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.is_empty(),
            "Idle daemon sleeping on futex must produce zero findings"
        );
    }

    // ── Zombie — all three detection paths ────────────────────────────────

    #[test]
    fn test_zombie_via_defunct_name() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.name = "<defunct>";
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "ZOMBIE PROCESS"),
            "Name '<defunct>' must trigger ZOMBIE PROCESS"
        );
    }

    #[test]
    fn test_zombie_via_defunct_in_cmd() {
        let io = ProcessIo::default();
        let cmd = vec!["<defunct>".to_string()];
        let mut snapshot = dummy_snapshot(&io);
        snapshot.cmd = &cmd;
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "ZOMBIE PROCESS"),
            "Cmd containing '<defunct>' must trigger ZOMBIE PROCESS"
        );
    }

    #[test]
    fn test_zombie_recommendation_names_parent_pid() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.status = ProcessStatus::Zombie;
        snapshot.parent_pid = Some(42);
        let findings = analyze_snapshot(&snapshot);
        let f = findings
            .iter()
            .find(|f| f.category == "ZOMBIE PROCESS")
            .unwrap();
        assert!(
            f.recommendation.contains("42"),
            "Zombie recommendation must reference the parent PID"
        );
    }

    #[test]
    fn test_zombie_recommendation_handles_no_parent() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.status = ProcessStatus::Zombie;
        snapshot.parent_pid = None;
        let findings = analyze_snapshot(&snapshot);
        let f = findings
            .iter()
            .find(|f| f.category == "ZOMBIE PROCESS")
            .unwrap();
        assert!(
            f.recommendation.contains("unknown parent"),
            "Zombie with no parent must say 'unknown parent'"
        );
    }

    // ── Disk I/O — boundary tests ─────────────────────────────────────────

    #[test]
    fn test_disk_io_just_below_20mb_is_clean() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.disk_io_rate = Some(DiskIoRate {
            read_bytes_per_sec: 10.0 * 1024.0 * 1024.0,
            write_bytes_per_sec: 9.99 * 1024.0 * 1024.0, // 19.99 MB/s total
        });
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings.iter().any(|f| f.category == "HIGH DISK I/O"),
            "19.99 MB/s must not trigger HIGH DISK I/O"
        );
    }

    #[test]
    fn test_disk_io_exactly_20mb_fires() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.disk_io_rate = Some(DiskIoRate {
            read_bytes_per_sec: 20.0 * 1024.0 * 1024.0,
            write_bytes_per_sec: 0.0,
        });
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "HIGH DISK I/O"),
            "Exactly 20 MB/s must trigger HIGH DISK I/O"
        );
    }

    #[test]
    fn test_disk_io_none_is_clean() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.disk_io_rate = None;
        let findings = analyze_snapshot(&snapshot);
        assert!(!findings.iter().any(|f| f.category == "HIGH DISK I/O"));
    }

    // ── Wildcard listener — all bind patterns ──────────────────────────────

    #[test]
    fn test_loopback_listener_not_flagged_as_public() {
        let io = ProcessIo {
            network_connections: vec!["TCP 127.0.0.1:8080 (LISTEN)".to_string()],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings.iter().any(|f| f.category == "PUBLIC LISTENER"),
            "127.0.0.1:8080 must NOT be flagged as PUBLIC LISTENER"
        );
    }

    #[test]
    fn test_ipv6_loopback_not_flagged_as_public() {
        let io = ProcessIo {
            network_connections: vec!["TCP [::1]:9000 (LISTEN)".to_string()],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings.iter().any(|f| f.category == "PUBLIC LISTENER"),
            "[::1] loopback must NOT be PUBLIC LISTENER"
        );
    }

    #[test]
    fn test_ipv6_wildcard_flagged_as_public() {
        let io = ProcessIo {
            network_connections: vec!["TCP [::]:443 (LISTEN)".to_string()],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "PUBLIC LISTENER"),
            "[::]:443 wildcard must be PUBLIC LISTENER"
        );
    }

    #[test]
    fn test_star_colon_wildcard_flagged_as_public() {
        let io = ProcessIo {
            network_connections: vec!["TCP *:3000 (LISTEN)".to_string()],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "PUBLIC LISTENER"),
            "TCP *:3000 must be PUBLIC LISTENER"
        );
    }

    #[test]
    fn test_multiple_wildcard_binds_produce_one_finding_with_count() {
        let io = ProcessIo {
            network_connections: vec![
                "TCP 0.0.0.0:80 (LISTEN)".to_string(),
                "TCP 0.0.0.0:443 (LISTEN)".to_string(),
            ],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        let count = findings
            .iter()
            .filter(|f| f.category == "PUBLIC LISTENER")
            .count();
        assert_eq!(
            count, 1,
            "Multiple wildcard binds must produce exactly one PUBLIC LISTENER finding"
        );
        let f = findings
            .iter()
            .find(|f| f.category == "PUBLIC LISTENER")
            .unwrap();
        assert!(
            f.observation.contains("2"),
            "Observation must mention the count when > 1"
        );
    }

    #[test]
    fn test_established_conn_does_not_trigger_public_listener() {
        let io = ProcessIo {
            network_connections: vec!["TCP 0.0.0.0:12345 -> 1.2.3.4:443 (ESTABLISHED)".to_string()],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings.iter().any(|f| f.category == "PUBLIC LISTENER"),
            "ESTABLISHED connections must not trigger PUBLIC LISTENER"
        );
    }

    // ── External TCP connections ───────────────────────────────────────────

    #[test]
    fn test_exactly_10_external_conns_not_flagged() {
        // Threshold is > 10, so 10 must NOT fire
        let conns: Vec<String> = (1u16..=10)
            .map(|i| format!("TCP 10.0.0.1:5{i:04} -> 1.2.3.{i}:443 (ESTABLISHED)"))
            .collect();
        let io = ProcessIo {
            network_connections: conns,
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings.iter().any(|f| f.category == "HIGH TCP CONNS"),
            "Exactly 10 external connections must NOT trigger HIGH TCP CONNS"
        );
    }

    #[test]
    fn test_11_external_conns_fires() {
        let conns: Vec<String> = (1u16..=11)
            .map(|i| format!("TCP 10.0.0.1:5{i:04} -> 1.2.3.{i}:443 (ESTABLISHED)"))
            .collect();
        let io = ProcessIo {
            network_connections: conns,
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "HIGH TCP CONNS"),
            "11 external connections must trigger HIGH TCP CONNS"
        );
    }

    #[test]
    fn test_loopback_conns_not_counted_as_external() {
        let conns: Vec<String> = (1u16..=15)
            .map(|i| format!("TCP 127.0.0.1:5{i:04} -> 127.0.0.1:8080 (ESTABLISHED)"))
            .collect();
        let io = ProcessIo {
            network_connections: conns,
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings.iter().any(|f| f.category == "HIGH TCP CONNS"),
            "Loopback connections must not count toward HIGH TCP CONNS"
        );
    }

    #[test]
    fn test_listen_sockets_not_counted_as_external() {
        let conns: Vec<String> = (1u16..=15)
            .map(|i| format!("TCP 0.0.0.0:{i} (LISTEN)"))
            .collect();
        let io = ProcessIo {
            network_connections: conns,
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings.iter().any(|f| f.category == "HIGH TCP CONNS"),
            "LISTEN sockets must not count as external connections"
        );
    }

    // ── Deleted files ─────────────────────────────────────────────────────

    #[test]
    fn test_deleted_files_detected_via_open_files_fallback() {
        let io = ProcessIo {
            open_files: vec![
                "/var/log/app.log (deleted)".to_string(),
                "/etc/config.conf".to_string(),
            ],
            deleted_files: vec![], // empty — relies on fallback scan of open_files
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "DELETED FILES"),
            "open_files fallback must detect '(deleted)' strings"
        );
    }

    #[test]
    fn test_regular_files_not_flagged_as_deleted() {
        let io = ProcessIo {
            open_files: vec!["/var/log/app.log".to_string(), "/etc/hosts".to_string()],
            deleted_files: vec![],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert!(
            !findings.iter().any(|f| f.category == "DELETED FILES"),
            "Regular open files must not trigger DELETED FILES"
        );
    }

    #[test]
    fn test_deleted_files_reports_size_when_known() {
        let io = ProcessIo {
            open_files: vec!["/var/log/app.log (deleted)".to_string()],
            deleted_files: vec![crate::io::DeletedFile {
                path: "/var/log/app.log (deleted)".to_string(),
                size_bytes: 512 * 1024 * 1024, // 512 MB
            }],
            ..Default::default()
        };
        let snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        let f = findings
            .iter()
            .find(|f| f.category == "DELETED FILES")
            .unwrap();
        let all_text = format!("{} {}", f.observation, f.evidence.join(" "));
        assert!(
            all_text.contains("512.0 MB"),
            "Finding must report the deleted file size"
        );
    }

    // ── Privileged ports ──────────────────────────────────────────────────

    #[test]
    fn test_port_1023_is_privileged() {
        let io = ProcessIo {
            network_connections: vec!["TCP 127.0.0.1:1023 (LISTEN)".to_string()],
            ..Default::default()
        };
        let findings = analyze_snapshot(&dummy_snapshot(&io));
        assert!(
            findings.iter().any(|f| f.category == "PRIVILEGED PORT"),
            "Port 1023 must be PRIVILEGED PORT"
        );
    }

    #[test]
    fn test_port_1024_not_privileged() {
        let io = ProcessIo {
            network_connections: vec!["TCP 127.0.0.1:1024 (LISTEN)".to_string()],
            ..Default::default()
        };
        let findings = analyze_snapshot(&dummy_snapshot(&io));
        assert!(
            !findings.iter().any(|f| f.category == "PRIVILEGED PORT"),
            "Port 1024 must NOT be PRIVILEGED PORT (threshold is < 1024)"
        );
    }

    #[test]
    fn test_outbound_to_well_known_port_not_privileged() {
        let io = ProcessIo {
            network_connections: vec![
                "TCP 192.168.1.5:54321 -> 8.8.8.8:80 (ESTABLISHED)".to_string(),
            ],
            ..Default::default()
        };
        let findings = analyze_snapshot(&dummy_snapshot(&io));
        assert!(
            !findings.iter().any(|f| f.category == "PRIVILEGED PORT"),
            "Connecting TO port 80 must not trigger PRIVILEGED PORT (only LISTEN matters)"
        );
    }

    // ── High FD count ─────────────────────────────────────────────────────

    #[test]
    fn test_fd_count_field_beats_io_sum() {
        let io = ProcessIo {
            open_files: vec!["a".to_string(), "b".to_string()],
            unix_sockets: vec!["c".to_string()],
            ..Default::default()
        };
        let mut snapshot = dummy_snapshot(&io);
        snapshot.fd_count = 300; // real count (300) dominates io-sum (3)
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "HIGH FD COUNT"),
            "fd_count=300 must trigger HIGH FD COUNT even when io-sum is 3"
        );
        let f = findings
            .iter()
            .find(|f| f.category == "HIGH FD COUNT")
            .unwrap();
        assert!(
            f.observation.contains("300"),
            "Observation must use real fd_count=300"
        );
    }

    #[test]
    fn test_fd_count_zero_uses_io_sum_fallback() {
        let sockets: Vec<String> = (0..260).map(|i| format!("s{}", i)).collect();
        let io = ProcessIo {
            unix_sockets: sockets,
            ..Default::default()
        };
        let mut snapshot = dummy_snapshot(&io);
        snapshot.fd_count = 0; // signals "not measured"
        let findings = analyze_snapshot(&snapshot);
        assert!(
            findings.iter().any(|f| f.category == "HIGH FD COUNT"),
            "fd_count=0 with 260 unix_sockets must use io-sum fallback and trigger HIGH FD COUNT"
        );
    }

    // ── Findings severity sort order ──────────────────────────────────────

    #[test]
    fn test_findings_sorted_critical_before_warning_before_info() {
        let io = ProcessIo {
            network_connections: vec!["TCP 127.0.0.1:22 (LISTEN)".to_string()],
            ..Default::default()
        };
        let mut snapshot = dummy_snapshot(&io);
        // D-STATE = Critical, CPU PEGGING = Warning, PRIVILEGED PORT = Info
        snapshot.status = ProcessStatus::UninterruptibleDiskSleep;
        snapshot.cpu_usage = 99.0;
        let findings = analyze_snapshot(&snapshot);
        for w in findings.windows(2) {
            assert!(
                w[0].severity >= w[1].severity,
                "Severity must be non-ascending: {:?} before {:?}",
                w[0].severity,
                w[1].severity
            );
        }
    }

    // ── Credential redaction ──────────────────────────────────────────────

    #[test]
    fn test_redact_bearer_auth_header() {
        let result = redact_env_var("AUTHORIZATION=Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig");
        assert!(
            result.contains("*** [REDACTED]"),
            "Bearer token must be redacted: {}",
            result
        );
    }

    #[test]
    fn test_redact_github_token_keeps_prefix() {
        let result = redact_env_var("GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz012345");
        assert!(
            result.starts_with("GITHUB_TOKEN=ghp_*** [REDACTED]"),
            "ghp_ prefix must be preserved: {}",
            result
        );
    }

    #[test]
    fn test_redact_openai_key_keeps_sk_prefix() {
        let result = redact_env_var("OPENAI_API_KEY=sk-projXYZ1234567890");
        assert!(
            result.starts_with("OPENAI_API_KEY=sk-*** [REDACTED]"),
            "sk- prefix must be preserved: {}",
            result
        );
    }

    #[test]
    fn test_redact_safe_env_vars_pass_through_unchanged() {
        for var in &[
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "HOME=/home/alice",
            "TERM=xterm-256color",
            "LANG=en_US.UTF-8",
            "SHELL=/bin/bash",
        ] {
            assert_eq!(
                redact_env_var(var),
                *var,
                "Safe env var must not be modified: {}",
                var
            );
        }
    }

    #[test]
    fn test_redact_no_equals_sign_passes_through() {
        assert_eq!(redact_env_var("NOSEPARATOR"), "NOSEPARATOR");
    }

    #[test]
    fn test_redact_uri_without_credentials_unchanged() {
        let result = redact_env_var("BASE_URL=https://api.example.com/v1");
        assert_eq!(
            result, "BASE_URL=https://api.example.com/v1",
            "URI without credentials must not be mangled"
        );
    }

    #[test]
    fn test_redact_tls_cert_key() {
        let result = redact_env_var("TLS_CERT_KEY=-----BEGIN RSA PRIVATE KEY-----");
        assert!(
            result.contains("*** [REDACTED]"),
            "TLS_CERT_KEY must be redacted: {}",
            result
        );
    }

    // ── Health::from_findings — all four levels ───────────────────────────

    #[test]
    fn test_health_ok_with_no_findings() {
        assert_eq!(Health::from_findings(&[]), Health::Ok);
    }

    #[test]
    fn test_health_critical_dominates_warning_and_info() {
        let make = |sev: Severity| Finding {
            category: "X",
            severity: sev,
            confidence: Confidence::Confirmed,
            observation: String::new(),
            evidence: vec![],
            interpretation: String::new(),
            recommendation: String::new(),
        };
        let findings = vec![
            make(Severity::Warning),
            make(Severity::Critical),
            make(Severity::Info),
        ];
        assert_eq!(Health::from_findings(&findings), Health::Critical);
    }

    #[test]
    fn test_health_info_when_only_info_findings() {
        let findings = vec![Finding {
            category: "PRIVILEGED PORT",
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            observation: String::new(),
            evidence: vec![],
            interpretation: String::new(),
            recommendation: String::new(),
        }];
        assert_eq!(Health::from_findings(&findings), Health::Info);
    }

    // ── Cgroup memory ─────────────────────────────────────────────────────

    fn cgroup_context(working_set: u64, limit: Option<u64>, oom_kills: u64) -> MemoryContext {
        MemoryContext {
            swap_bytes: Some(2048),
            oom_score: Some(700),
            oom_score_adj: Some(0),
            cgroup: Some(CgroupMemory {
                path: "/app".to_string(),
                limit: limit.map(|limit_bytes| CgroupLimit {
                    path: "/app".to_string(),
                    limit_bytes,
                    usage_bytes: working_set,
                    working_set_bytes: working_set,
                }),
                oom_kills: Some(oom_kills),
            }),
        }
    }

    #[test]
    fn test_near_cgroup_limit_fires_when_host_ram_share_is_tiny() {
        const MB: u64 = 1024 * 1024;
        let io = ProcessIo::default();
        let ctx = cgroup_context(480 * MB, Some(512 * MB), 0);
        let mut snapshot = dummy_snapshot(&io);
        snapshot.memory_bytes = 480 * MB;
        snapshot.total_system_memory_bytes = 64 * 1024 * MB;
        snapshot.memory_context = Some(&ctx);

        let findings = analyze_snapshot(&snapshot);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, "NEAR CGROUP LIMIT");
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].confidence, Confidence::Likely);
        assert!(findings[0].observation.contains("93.8%"));
        assert!(
            findings[0]
                .evidence
                .contains(&"OOM score: 700 (adj 0)".to_string())
        );
    }

    #[test]
    fn test_cgroup_limit_boundary() {
        let io = ProcessIo::default();
        for (working_set, fires) in [(899, false), (900, true)] {
            let ctx = cgroup_context(working_set, Some(1000), 0);
            let mut snapshot = dummy_snapshot(&io);
            snapshot.memory_context = Some(&ctx);
            assert_eq!(
                !analyze_snapshot(&snapshot).is_empty(),
                fires,
                "{working_set}/1000"
            );
        }
    }

    #[test]
    fn test_cgroup_oom_kills_fire_without_a_limit() {
        let io = ProcessIo::default();
        let ctx = cgroup_context(0, None, 3);
        let mut snapshot = dummy_snapshot(&io);
        snapshot.memory_context = Some(&ctx);
        let findings = analyze_snapshot(&snapshot);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, "CGROUP OOM KILLS");
        assert_eq!(findings[0].confidence, Confidence::Confirmed);
        assert_eq!(
            generate_summary(&findings),
            "Process is in a cgroup with recorded OOM kills."
        );
    }

    #[test]
    fn test_high_memory_evidence_separates_unlimited_from_unknown() {
        let evidence = |ctx: Option<&MemoryContext>| {
            let io = ProcessIo::default();
            let mut snapshot = dummy_snapshot(&io);
            snapshot.total_system_memory_bytes = 1000;
            snapshot.memory_bytes = 600;
            snapshot.memory_context = ctx;
            analyze_snapshot(&snapshot)[0].evidence.join(" | ")
        };
        assert!(evidence(Some(&cgroup_context(0, None, 0))).contains("Cgroup memory limit: none"));
        assert!(evidence(Some(&MemoryContext::default())).contains("Cgroup memory limit: unknown"));
        assert!(evidence(None).contains("could not be measured"));
    }

    // ── Command line redaction ────────────────────────────────────────────

    fn redact_line(args: &[&str]) -> String {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        redact_cmd(&args).join(" ")
    }

    #[test]
    fn test_redact_cmd_masks_secrets() {
        for (args, expected) in [
            (vec!["app", "--password=hunter2"], "app --password=***"),
            (
                vec!["app", "--api-key", "abc", "run"],
                "app --api-key *** run",
            ),
            (
                vec!["sh", "-c", "DB_PASSWORD=x ./run --token abc"],
                "sh -c DB_PASSWORD=*** ./run --token ***",
            ),
            (
                vec!["psql", "postgres://u:p@db/x?ssl=1"],
                "psql postgres://u:***@db/x?ssl=1",
            ),
            (
                vec!["git", "clone", "https://tok@github.com/a"],
                "git clone https://***@github.com/a",
            ),
            (
                vec!["curl", "-H", "Authorization: Bearer abc.def"],
                "curl -H Authorization: Bearer ***",
            ),
            (vec!["x", "ghp_0123456789abcdef"], "x ghp_***"),
        ] {
            assert_eq!(redact_line(&args), expected);
        }
    }

    #[test]
    fn test_redact_cmd_leaves_ordinary_arguments_alone() {
        for args in [
            vec!["node", "/srv/api/server.js", "--port", "8080"],
            vec!["git", "log", "--author", "sam", "--keyboard=us"],
            vec!["open", "https://example.com/@user"],
            vec!["app", "--token", "--verbose"],
        ] {
            assert_eq!(redact_line(&args), args.join(" "));
        }
    }

    // ── Visibility and descriptor limits ──────────────────────────────────

    #[test]
    fn test_unreadable_descriptors_are_not_reported_as_healthy() {
        let io = ProcessIo {
            fd_access_denied: true,
            ..Default::default()
        };
        let mut snapshot = dummy_snapshot(&io);
        let findings = analyze_snapshot(&snapshot);
        assert_eq!(findings[0].category, "LIMITED VISIBILITY");
        assert_eq!(Health::from_findings(&findings), Health::Info);

        snapshot.status = ProcessStatus::Zombie;
        let findings = analyze_snapshot(&snapshot);
        assert!(!findings.iter().any(|f| f.category == "LIMITED VISIBILITY"));
    }

    #[test]
    fn test_searching_for_defunct_is_not_a_zombie() {
        let io = ProcessIo::default();
        let cmd = vec!["grep".to_string(), "<defunct>".to_string()];
        let mut snapshot = dummy_snapshot(&io);
        snapshot.cmd = &cmd;
        assert!(analyze_snapshot(&snapshot).is_empty());
    }

    #[test]
    fn test_fd_limit_boundary_and_precedence() {
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        for (count, limit, expected) in [
            (79, 100, None),
            (80, 100, Some("NEAR FD LIMIT")),
            (900, 1024, Some("NEAR FD LIMIT")), // replaces HIGH FD COUNT
            (900, 65536, Some("HIGH FD COUNT")),
        ] {
            snapshot.fd_count = count;
            snapshot.fd_limit = Some(limit);
            let findings = analyze_snapshot(&snapshot);
            assert!(findings.len() <= 1);
            assert_eq!(
                findings.first().map(|f| f.category),
                expected,
                "{count}/{limit}"
            );
        }
    }

    #[test]
    fn test_memfd_is_not_a_deleted_file() {
        let io = ProcessIo {
            open_files: vec!["/memfd:demo (deleted)".to_string()],
            ..Default::default()
        };
        assert!(analyze_snapshot(&dummy_snapshot(&io)).is_empty());
    }

    #[test]
    fn test_recommendation_names_the_service_when_known() {
        let io = ProcessIo {
            open_files: vec!["/var/log/app.log (deleted)".to_string()],
            ..Default::default()
        };
        let origin = Origin::Service {
            unit: "nginx.service".to_string(),
            user_manager: false,
        };
        let mut snapshot = dummy_snapshot(&io);
        assert!(!analyze_snapshot(&snapshot)[0].recommendation.contains('`'));
        snapshot.origin = Some(&origin);
        assert!(
            analyze_snapshot(&snapshot)[0]
                .recommendation
                .ends_with("To restart it: `systemctl restart nginx.service`.")
        );
    }

    #[test]
    fn test_display_cmd_line_is_one_safe_line() {
        let args: Vec<String> = ["sh", "-c", "a\n\tb \u{1b}[31mé --token\nabc123"]
            .iter()
            .map(|a| a.to_string())
            .collect();
        assert_eq!(display_cmd_line(&args, None), "sh -c a b [31mé --token ***");
        assert_eq!(display_cmd_line(&args, Some(7)), "sh -c a…");
        assert_eq!(redact_cmd(&args)[2], "a\n\tb \u{1b}[31mé --token\n***");
    }

    #[test]
    fn test_close_wait_boundary() {
        for (count, fires) in [(9, false), (10, true)] {
            let io = ProcessIo {
                network_connections: (0..count)
                    .map(|i| format!("TCP 127.0.0.1:80 -> 127.0.0.1:{} (CLOSE_WAIT)", 4000 + i))
                    .collect(),
                ..Default::default()
            };
            let findings = analyze_snapshot(&dummy_snapshot(&io));
            assert_eq!(
                findings.iter().any(|f| f.category == "UNCLOSED SOCKETS"),
                fires
            );
        }
    }

    #[test]
    fn test_listen_queue_thresholds() {
        for (waiting, capacity, expected) in [
            (1, Some(128), None),
            (64, Some(128), Some(false)),
            (5, Some(4), Some(true)),
            (15, None, None),
            (16, None, Some(false)),
        ] {
            let io = ProcessIo {
                listen_queues: vec![crate::io::ListenQueue {
                    address: "0.0.0.0:80".to_string(),
                    waiting,
                    capacity,
                }],
                ..Default::default()
            };
            let findings = analyze_snapshot(&dummy_snapshot(&io));
            let full = findings
                .first()
                .map(|f| f.observation.contains("queue is full"));
            assert_eq!(full, expected, "{waiting}/{capacity:?}");
        }
    }

    fn cpu_context(throttled: u64, cpu: f64, io: f64) -> CpuContext {
        CpuContext {
            limit: Some(crate::cpu::CpuLimit {
                path: "/app".to_string(),
                cores: 0.5,
                sampled_periods: 2,
                sampled_throttled: throttled,
                total_periods: 100,
                total_throttled: 40,
            }),
            pressure: Some(crate::cpu::Pressure {
                cpu,
                memory: 0.0,
                io,
            }),
        }
    }

    #[test]
    fn test_cpu_throttling_and_pressure() {
        let io = ProcessIo::default();
        for (throttled, cpu, disk, expected) in [
            (0, 19.9, 0.0, vec![]),
            (0, 20.0, 0.0, vec!["CPU STALLS"]),
            (0, 0.0, 60.0, vec!["DISK STALLS"]),
            // Throttling explains the CPU stall
            (1, 90.0, 0.0, vec!["CPU THROTTLED"]),
            (1, 90.0, 30.0, vec!["CPU THROTTLED", "DISK STALLS"]),
        ] {
            let ctx = cpu_context(throttled, cpu, disk);
            let mut snapshot = dummy_snapshot(&io);
            snapshot.cpu_context = Some(&ctx);
            let findings = analyze_snapshot(&snapshot);
            let categories: Vec<_> = findings.iter().map(|f| f.category).collect();
            assert_eq!(categories, expected);
        }
    }

    #[test]
    fn test_growth_findings_estimate_time_to_the_limit() {
        let trend = |metric, growing| crate::watch::Trend {
            metric,
            start: 100.0,
            end: 200.0,
            per_hour: 1200.0,
            growing,
        };
        let report = WatchReport {
            seconds: 30.0,
            samples: 30,
            trends: vec![
                trend(Metric::Descriptors, true),
                trend(Metric::Threads, false),
            ],
        };
        let io = ProcessIo::default();
        let mut snapshot = dummy_snapshot(&io);
        snapshot.fd_count = 200;
        snapshot.fd_limit = Some(1000);
        snapshot.growth = Some(&report);
        let findings = analyze_snapshot(&snapshot);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, "GROWING FD COUNT");
        assert_eq!(findings[0].confidence, Confidence::Possible);
        // 800 left at 1200 per hour
        assert!(
            findings[0]
                .evidence
                .iter()
                .any(|e| e.ends_with("about 40 minutes"))
        );
    }
}
