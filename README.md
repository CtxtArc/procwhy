<p align="center">
  <img src="assets/icon.svg" width="96" height="96" alt="procwhy logo">
</p>

# procwhy

**Surfaces what the OS can measure. You decide what it means.**

<p align="center">
  <img src="https://img.shields.io/badge/Release-v1.2.0-blue" alt="Release">
  <img src="https://img.shields.io/badge/Status-Active-brightgreen" alt="Status">
  <img src="https://img.shields.io/badge/Tests-156_passing-brightgreen" alt="Tests">
  <img src="https://img.shields.io/badge/Latency-14ms_warm-brightgreen" alt="Latency">
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="License">
  <img src="https://img.shields.io/badge/Platform-Linux_%7C_macOS-lightgrey" alt="Platform">
  <img src="https://img.shields.io/badge/Language-Rust-orange" alt="Language">
</p>

`procwhy` is an opinionated process diagnostic CLI for incident response. It interrogates `/proc`, socket tables, and open file descriptors, evaluates heuristic rules, and reports what it finds — with explicit confidence levels — in **~14ms warm**.

Instead of dumping raw counters, `procwhy` gives you structured findings: what the OS measured, why it is operationally interesting, and a concrete next step. It does not pretend to know the root cause. That judgment belongs to the operator.

<p align="center">
  <img src="assets/demo.svg" alt="procwhy terminal demo" width="100%">
</p>

## Why procwhy?

`ps`, `top`, `lsof`, and `ss` each show one slice of the picture.
`procwhy` brings those slices together and tells you what questions to ask next.

## 5 Incidents procwhy Can Diagnose in Seconds

### 1. "Disk is 100% full but `du` shows nothing"

You delete log files. `df` still says full. `du` shows nothing. The space is gone but the disk won't release it.

**What's happening:** a running process still holds an open file descriptor to the deleted file. The kernel keeps the blocks allocated until that descriptor closes.

```bash
$ procwhy nginx

HEALTH  WARN

WARN: [DELETED FILES]  [CONFIRMED]
  Observation:    3 deleted file(s) held open (11.2 GB allocated on disk).
  Evidence:       Deleted files held open: 3
                  Total disk space held: 11.2 GB
                  Largest deleted file: /var/log/nginx/access.log (8.7 GB)
  Interpretation: Filesystem space remains allocated and cannot be reclaimed
                  until those descriptors close.
  Recommendation: Restart or signal the process to release deleted file handles
                  and free disk space. To restart it:
                  `systemctl restart nginx.service`.
```

**Diagnosis: 4 seconds.** `nginx -s reopen` or a graceful restart frees 11 GB instantly.

---

### 2. "`kill -9` does nothing — the process is unkillable"

The process hangs. You escalate to `kill -9`. Nothing. The process is still there minutes later.

**What's happening:** the process is in D-state — `TASK_UNINTERRUPTIBLE` — blocked inside a kernel driver waiting for I/O that will never come back. The kernel defers all signals, including `SIGKILL`, until the blocking syscall returns.

```bash
$ procwhy worker

HEALTH  CRITICAL

CRITICAL: [D-STATE HANG]  [CONFIRMED]
  Observation:    Process is in Uninterruptible Sleep (D-state) on kernel
                  wait channel 'nfs_wait_client'.
  Evidence:       Scheduler state: TASK_UNINTERRUPTIBLE (D)
                  Kernel wait channel (wchan): nfs_wait_client
  Interpretation: Process is blocked inside a kernel driver or storage I/O
                  operation. POSIX signals (including SIGKILL) are deferred
                  until the kernel I/O request unblocks.
  Recommendation: Inspect storage subsystem, hung NFS mounts, or kernel
                  dmesg logs for storage/driver timeouts.
```

**Diagnosis: 4 seconds.** Stop looking at the process — look at the NFS mount.

---

### 3. "Something is using port 8080 and my deployment is failing"

Your deploy fails with `EADDRINUSE`. You have no idea what is holding the port.

```bash
$ procwhy :8080

PORT :8080 ─> node (PID 4812)  node /srv/api/server.js

HEALTH  WARN

WARN: [PUBLIC LISTENER]  [POSSIBLE]
  Observation:    Process is bound to wildcard interface: TCP 0.0.0.0:8080 (LISTEN)
  Evidence:       Listener bind: TCP 0.0.0.0:8080 (LISTEN)
  Interpretation: This socket accepts connections on all network interfaces.
                  For many services this is intentional and correct. Whether it
                  represents a risk depends on firewall rules and network topology.
  Recommendation: Confirm the service is intended to be publicly reachable.
                  If not, bind to 127.0.0.1 or a specific interface instead.
```

**Diagnosis: 4 seconds.** Port owned by `node` PID 4812 — a previous deploy left a process running.

---

### 4. "We have zombie processes piling up"

`ps aux` shows dozens of `<defunct>` processes. They can't be killed. Over time they exhaust your PID table.

**What's happening:** the parent process is not calling `waitpid()` to reap terminated children. Until it does, the kernel keeps the process descriptor alive.

```bash
$ procwhy 7341

HEALTH  CRITICAL

CRITICAL: [ZOMBIE PROCESS]  [CONFIRMED]
  Observation:    Defunct process. It has terminated but parent PID 7302 has not
                  reaped its exit status via waitpid().
  Evidence:       Scheduler state: Zombie
                  Parent: parent PID 7302
  Interpretation: The process descriptor remains allocated in the kernel process
                  table until reaped by its parent.
  Recommendation: Signal parent PID 7302 or restart the parent to reap
                  terminated child processes.
```

**Diagnosis: 4 seconds.** The parent (PID 7302) has a bug — it spawns children but never reaps them. Fix the parent, not the zombies.

---

### 5. "The service keeps getting OOM-killed, but the host has plenty of free RAM"

Your container restarts under load. `free -h` shows tens of gigabytes available. Nothing looks wrong on the host.

**What's happening:** the service has its own cgroup memory limit. When the cgroup hits it, the kernel kills a process inside, no matter how much RAM the host has free.

```bash
$ procwhy myservice

HEALTH  WARN

WARN: [NEAR CGROUP LIMIT]  [LIKELY]
  Observation:    Cgroup working set is 480.0 MB of its 512.0 MB limit (93.8%).
  Evidence:       Limit: 512.0 MB (set on /system.slice/myservice.service)
                  Working set: 480.0 MB
                  Total usage including page cache: 495.0 MB
                  This process (RSS): 471.2 MB
                  Process swap: 0 B
                  OOM score: 668 (adj 0)
  Interpretation: If the cgroup reaches its limit and the kernel cannot reclaim
                  enough memory, it will OOM-kill a process in the cgroup, even
                  if the host has free RAM. Usage is shared by every process in
                  the cgroup, so this process may not be the main consumer.
  Recommendation: Compare this process's RSS with the cgroup total to find the
                  main consumer, then reduce its memory use or raise the limit.

WARN: [CGROUP OOM KILLS]  [CONFIRMED]
  Observation:    The OOM killer has killed 3 process(es) in this process's cgroup.
  Evidence:       Cgroup: /system.slice/myservice.service
                  oom_kill counter: 3
  Interpretation: The counter is cumulative since the cgroup was created. It does
                  not show when the kills happened, which processes were killed, or
                  whether the cgroup limit or host-wide memory exhaustion caused them.
  Recommendation: Check the kernel log for the victims and times
                  (e.g. `journalctl -k -g 'killed process'`).
```

**Diagnosis: 4 seconds.** The limit is the problem, not the host. This process holds nearly all of the cgroup's memory, so fix its usage or raise the limit.

`procwhy` inspects running processes. If the service restarted in a new cgroup, the kill counter starts again from zero, so use the kernel log for past kills.

---

## The Diagnostic Engine

Trust is the entire product. `procwhy` grounds every finding in a strict 4-part architecture:

1. **Observation**: Something directly measured from the OS.
2. **Evidence**: The concrete metrics and state that triggered the rule.
3. **Interpretation**: What the evidence most likely indicates — stated without overclaiming.
4. **Recommendation**: A practical next step for the operator.

### Confidence Model

Every finding carries an explicit confidence level. These are ordinal, not probabilistic — `procwhy` does not invent Bayesian scores.

| Level | Semantics |
|-------|-----------|
| **`[CONFIRMED]`** | Directly verifiable OS state. The kernel reports this unambiguously (e.g. zombie status, D-state, unlinked file descriptor still holding disk). |
| **`[LIKELY]`** | Strong inference supported by telemetry, but with acknowledged caveats (e.g. high RSS relative to host RAM — actual OOM risk also depends on free swap and overcommit policy). |
| **`[POSSIBLE]`** | Operationally interesting observation that requires operator judgment. Many `[POSSIBLE]` findings describe normal, intentional behaviour (e.g. a service bound to `0.0.0.0` is often correct). The tool surfaces the observation; you decide whether it is a problem. |

```text
DIAGNOSTICS
  WARN: [DELETED FILES]  [CONFIRMED]
    Observation:    5 deleted file(s) held open (4.2 GB allocated on disk).
    Evidence:       Deleted files held open: 5 | Total disk space held: 4.2 GB | Largest: /var/log/app.log (4.2 GB)
    Interpretation: Filesystem space remains allocated and cannot be reclaimed until those descriptors close.
    Recommendation: Restart or signal the process to release deleted file handles and free disk space.

  WARN: [CPU PEGGING]    [LIKELY]
    Observation:    97.8% CPU utilization over the sampling window.
    Evidence:       CPU: 97.8% | Scheduler state: Running | wchan: - | Sample duration: 200ms
    Interpretation: Sustained high CPU utilization observed during the sampling window. The process was
                    actively scheduled rather than waiting on I/O or a lock. Root cause cannot be
                    determined from scheduler metrics alone.
    Recommendation: Capture a stack profile (e.g. `perf top -p <pid>`) to identify the hot code path
                    before drawing conclusions.
```

## What Manages the Process

On Linux, `procwhy` shows which systemd service or container a process runs in, and the command that shows its logs:

```text
RUNS IN
  Service    nginx.service
  Logs       journalctl -u nginx.service
```

It recognises system and user services, Docker, Podman, and Kubernetes containers (containerd and CRI-O). Recommendations name the exact command where one applies, such as `systemctl restart nginx.service`. Run `procwhy` on the host: from inside a container, the container's own ID isn't visible.

## Finding Leaks Over Time

A single snapshot can't show a leak. `--watch` samples the process for a while and reports what keeps growing:

```text
$ procwhy --watch 5m myservice

GROWTH (300s)
  Memory     412.0 MB → 437.5 MB  growing, about 305.0 MB per hour
  Open FDs   48 → 48  no steady growth
  Threads    12 → 12  no steady growth
```

If the growth is heading for a known limit, the finding also says roughly how long that will take. One-off jumps and values that go up and down are not reported. Growth findings are always `[POSSIBLE]`, because a cache filling up looks like a leak over a short time.

## Why Did My Service Die?

`procwhy` normally needs a running process. `--died` explains why a systemd service last stopped, even if it has restarted since:

```text
$ procwhy --died myservice

  Now        active
  Stopped    3h 12m ago
  Restarts   1 by systemd

WHY IT STOPPED
  CRITICAL: [OOM KILLED]  [CONFIRMED]
    Observation:     The kernel's OOM killer killed a process in this service.
    Evidence:        systemd result: oom-kill | Main process: killed by SIGKILL | Memory limit (MemoryMax): 512.0 MB

LAST LOG LINES
  loading dataset
```

It tells apart OOM kills, crashes, signals sent by something else, error exits, timeouts, watchdog timeouts, and programs that never started. System services may need `sudo` to read the journal. The log lines are shown as the service wrote them, so check them for secrets before sharing.

## Supported Diagnostic Rules

| Rule | Confidence | What it measures |
|------|-----------|-----------------|
| **Deleted File Leaks** | `[CONFIRMED]` | Unlinked files still held open by descriptors, with exact bytes that cannot be freed until the process releases them |
| **D-State Hang** | `[CONFIRMED]` | Process in `TASK_UNINTERRUPTIBLE` state; signals including `SIGKILL` are deferred until the kernel I/O unblocks |
| **Zombie Process** | `[CONFIRMED]` | Terminated child not yet reaped by its parent via `waitpid()` |
| **Privileged Port** | `[CONFIRMED]` | Process bound to a reserved port below 1024 at listen time |
| **CPU Pegging** | `[LIKELY]` | >90% CPU utilization over a 200ms sampling window; root cause requires a stack profile |
| **High Memory Pressure** | `[LIKELY]` | RSS exceeds 50% of visible host RAM — note: reports the cgroup limit, process swap, and OOM score as evidence on Linux; actual OOM risk also depends on free swap, overcommit policy, and page-cache reclaim |
| **Near Cgroup Limit** | `[LIKELY]` | Working set (usage minus inactive file cache) at 90% or more of the tightest memory limit on the process's cgroup or its ancestors (Linux, cgroup v1 and v2) |
| **Cgroup OOM Kills** | `[CONFIRMED]` | The kernel's OOM kill counter for the process's cgroup is above zero (Linux) |
| **High RAM** | `[LIKELY]` | RSS between 20–50% of visible host RAM |
| **Disk Thrashing** | `[LIKELY]` | >20 MB/s I/O throughput delta over a 200ms window (charge bytes, not physical bandwidth) |
| **Public Listener** | `[POSSIBLE]` | Socket bound to `0.0.0.0` or `[::]` — often intentional; operator judgment required |
| **High TCP Connections** | `[POSSIBLE]` | >10 external TCP connections — normal for proxies and pooling services |
| **Near FD Limit** | `[CONFIRMED]` | Open descriptors at 80% or more of the process's own soft limit (Linux) |
| **Unclosed Sockets** | `[LIKELY]` | 10 or more TCP connections in `CLOSE_WAIT`: the other side has closed, this process has not |
| **Listen Backlog** | `[CONFIRMED]` | Connections waiting to be accepted fill at least half of a listener's queue (Linux) |
| **CPU Throttled** | `[CONFIRMED]` | The cgroup's CPU limit, or an ancestor's, was hit during sampling (Linux, cgroup v2) |
| **CPU / Memory / Disk Stalls** | `[LIKELY]` | Tasks in the cgroup spent at least 20% of the last 10 seconds waiting for the resource (Linux, cgroup v2) |
| **Growing Memory / FDs / Threads** | `[POSSIBLE]` | Steady growth during `--watch` |
| **Limited Visibility** | `[CONFIRMED]` | The process's descriptors can't be read without elevated privileges, so files and sockets were not checked (Linux) |
| **Credential Masking** | — | Masks API tokens, bearer keys, and passwords in environment variables and command lines. Best effort: a secret passed as a bare argument can't be recognised |

## Usage

```bash
# Inspect by PID
procwhy 1234

# Inspect the process listening on a port
procwhy :8080
procwhy --port 3000

# Inspect by process name
procwhy node
procwhy firefox

# Watch for leaks for five minutes
procwhy --watch 5m node

# Explain why a systemd service last stopped
procwhy --died nginx

# Run latency benchmark
procwhy --benchmark

# Output structured JSON for automation or jq
procwhy --json :8080
procwhy --json 1234 | jq '.diagnostics'

# Show all items without truncation
procwhy -a 1234
procwhy --all node

# Disable automatic pager
procwhy --no-pager 1234
```

### Performance

`procwhy` is built to be fast enough to run interactively during active incidents:

```bash
$ procwhy --benchmark
Running procwhy latency benchmark...

Cold startup: 63.6ms
Warm (p50):   14.2ms
Warm (p95):   20.9ms
```

Typical warm execution completes in ~14ms; designed for <500ms interactive incident diagnostics.

### JSON Automation

Use `--json` to integrate `procwhy` into monitoring agents, alerting pipelines, or incident automation:

```json
{
  "procwhy_version": "1.2.0",
  "pid": 4812,
  "name": "node",
  "health": "warning",
  "summary": "Process is consuming unusually high CPU and holding open file handles to deleted files.",
  "identity": {
    "binary": "/usr/bin/node",
    "user": "app (UID 1000)",
    "cwd": "/srv/api",
    "uptime_seconds": 13320,
    "uptime_human": "3h 42m"
  },
  "origin": {
    "kind": "service",
    "unit": "api.service",
    "user_manager": false
  },
  "diagnostics": [
    {
      "category": "DELETED FILES",
      "severity": "warning",
      "confidence": "confirmed",
      "observation": "5 deleted file(s) held open (4.2 GB allocated on disk).",
      "evidence": [
        "Deleted files held open: 5",
        "Total disk space held: 4.2 GB",
        "Largest deleted file: /var/log/app.log (4.2 GB)"
      ],
      "interpretation": "Filesystem space remains allocated and cannot be reclaimed until those descriptors close.",
      "recommendation": "Restart or signal the process to release deleted file handles and free disk space. To restart it: `systemctl restart api.service`."
    }
  ]
}
```

## Installation

### Download a Binary

Pick the file for your system:

| System | File |
|---|---|
| Linux, Intel/AMD | `procwhy-x86_64-unknown-linux-gnu.tar.gz` |
| Linux, ARM | `procwhy-aarch64-unknown-linux-gnu.tar.gz` |
| macOS, Apple silicon | `procwhy-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `procwhy-x86_64-apple-darwin.tar.gz` |

Then download the latest release and install it:

```bash
FILE=procwhy-x86_64-unknown-linux-gnu.tar.gz
curl -fsSL "https://github.com/CtxtArc/procwhy/releases/latest/download/$FILE" | tar -xz
sudo mkdir -p /usr/local/bin
sudo install -m 755 procwhy /usr/local/bin/procwhy
```

On Linux, the binaries need a recent enough glibc:

- **Intel/AMD:** glibc 2.34 or newer (Ubuntu 22.04, Debian 12, RHEL 9). Below 2.39 it prints a harmless `GLIBC_2.39 not found` warning.
- **ARM:** glibc 2.39 or newer (Ubuntu 24.04, Debian 13).

On older systems, build from source.

### Build from Source

Needs Rust 1.88 or newer.

```bash
# Clone the repository
git clone https://github.com/CtxtArc/procwhy.git
cd procwhy

# Install the binary locally
cargo install --path .
```

Or build the release binary directly:
```bash
cargo build --release
# Binary available at target/release/procwhy
```

## License

[MIT](LICENSE)
