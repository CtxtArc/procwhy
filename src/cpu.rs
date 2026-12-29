//! CPU limits and stalls of a process's cgroup. Linux with cgroup v2 only;
//! elsewhere everything reads as unknown.

use serde::Serialize;
#[cfg(any(target_os = "linux", test))]
use std::{fs, path::Path};

/// Throttling counters of one cgroup that has a CPU limit.
#[derive(Debug, Clone, PartialEq)]
pub struct CpuQuota {
    pub path: String,
    pub cores: f64,
    pub periods: u64,
    pub throttled_periods: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CpuLimit {
    /// The cgroup that sets the limit: the process's own or one of its ancestors.
    pub path: String,
    pub cores: f64,
    /// Scheduling periods during sampling, and how many hit the limit.
    pub sampled_periods: u64,
    pub sampled_throttled: u64,
    /// The same since the cgroup was created.
    pub total_periods: u64,
    pub total_throttled: u64,
}

/// Percentage of the last 10 seconds in which at least one task in the cgroup
/// was stalled waiting for the resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Pressure {
    pub cpu: f64,
    pub memory: f64,
    pub io: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CpuContext {
    pub limit: Option<CpuLimit>,
    pub pressure: Option<Pressure>,
}

/// Compares two samples and picks the limit that throttled the most.
pub fn compare_quotas(before: &[CpuQuota], after: &[CpuQuota]) -> Option<CpuLimit> {
    after
        .iter()
        .map(|end| {
            let start = before.iter().find(|q| q.path == end.path).unwrap_or(end);
            CpuLimit {
                path: end.path.clone(),
                cores: end.cores,
                sampled_periods: end.periods.saturating_sub(start.periods),
                sampled_throttled: end
                    .throttled_periods
                    .saturating_sub(start.throttled_periods),
                total_periods: end.periods,
                total_throttled: end.throttled_periods,
            }
        })
        .max_by(|a, b| {
            a.sampled_throttled
                .cmp(&b.sampled_throttled)
                .then(b.cores.total_cmp(&a.cores))
        })
}

#[cfg(target_os = "linux")]
pub fn get_cpu_quotas(pid: u32) -> Vec<CpuQuota> {
    with_cgroup(pid, read_quotas).unwrap_or_default()
}

#[cfg(target_os = "linux")]
pub fn get_pressure(pid: u32) -> Option<Pressure> {
    with_cgroup(pid, |root, path| read_pressure(&root.join(path)))?
}

#[cfg(not(target_os = "linux"))]
pub fn get_cpu_quotas(_pid: u32) -> Vec<CpuQuota> {
    Vec::new()
}

#[cfg(not(target_os = "linux"))]
pub fn get_pressure(_pid: u32) -> Option<Pressure> {
    None
}

#[cfg(target_os = "linux")]
fn with_cgroup<T>(pid: u32, read: impl Fn(&Path, &str) -> T) -> Option<T> {
    let content = fs::read_to_string(format!("/proc/{}/cgroup", pid)).ok()?;
    let path = content.lines().find_map(|l| l.strip_prefix("0::/"))?;
    // ".." means the cgroup is outside our namespace
    if path.split('/').any(|part| part == "..") {
        return None;
    }
    Some(read(Path::new("/sys/fs/cgroup"), path))
}

#[cfg(any(target_os = "linux", test))]
fn read_quotas(root: &Path, path: &str) -> Vec<CpuQuota> {
    root.join(path)
        .ancestors()
        .take_while(|dir| dir.starts_with(root))
        .filter_map(|dir| {
            let cores = parse_cpu_max(&fs::read_to_string(dir.join("cpu.max")).ok()?)?;
            let stat = fs::read_to_string(dir.join("cpu.stat")).ok()?;
            let field = |name: &str| {
                stat.lines()
                    .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
                    .and_then(|v| v.trim().parse().ok())
            };
            Some(CpuQuota {
                path: format!("/{}", dir.strip_prefix(root).ok()?.display()),
                cores,
                periods: field("nr_periods")?,
                throttled_periods: field("nr_throttled")?,
            })
        })
        .collect()
}

/// `20000 100000` is 0.2 cores; `max 100000` is unlimited.
#[cfg(any(target_os = "linux", test))]
fn parse_cpu_max(content: &str) -> Option<f64> {
    let (quota, period) = content.trim().split_once(' ')?;
    let (quota, period): (f64, f64) = (quota.parse().ok()?, period.parse().ok()?);
    (period > 0.0).then_some(quota / period)
}

#[cfg(any(target_os = "linux", test))]
fn read_pressure(dir: &Path) -> Option<Pressure> {
    let read = |name: &str| parse_pressure(&fs::read_to_string(dir.join(name)).ok()?);
    Some(Pressure {
        cpu: read("cpu.pressure")?,
        memory: read("memory.pressure")?,
        io: read("io.pressure")?,
    })
}

/// Takes avg10 from `some avg10=3.98 avg60=0.71 avg300=0.15 total=547906`.
#[cfg(any(target_os = "linux", test))]
fn parse_pressure(content: &str) -> Option<f64> {
    let some = content.lines().find_map(|l| l.strip_prefix("some "))?;
    let avg10 = some
        .split_whitespace()
        .find_map(|f| f.strip_prefix("avg10="))?;
    avg10.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cpu_max() {
        assert_eq!(parse_cpu_max("20000 100000\n"), Some(0.2));
        assert_eq!(parse_cpu_max("max 100000\n"), None);
        assert_eq!(parse_cpu_max(""), None);
    }

    #[test]
    fn test_parse_pressure() {
        let content = "some avg10=3.98 avg60=0.71 avg300=0.15 total=5\nfull avg10=1.00 avg60=0 avg300=0 total=1\n";
        assert_eq!(parse_pressure(content), Some(3.98));
        assert_eq!(parse_pressure("full avg10=1.00\n"), None);
    }

    #[test]
    fn test_read_pressure_needs_all_files() {
        let dir = std::env::temp_dir().join(format!("procwhy-psi-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cpu.pressure"), "some avg10=1.50 total=1\n").unwrap();
        fs::write(dir.join("memory.pressure"), "some avg10=0.00 total=1\n").unwrap();
        let incomplete = read_pressure(&dir);
        fs::write(dir.join("io.pressure"), "some avg10=20.00 total=1\n").unwrap();
        let complete = read_pressure(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(incomplete, None);
        assert_eq!(
            complete,
            Some(Pressure {
                cpu: 1.5,
                memory: 0.0,
                io: 20.0
            })
        );
    }

    #[test]
    fn test_read_quotas_includes_ancestors_with_limits() {
        let root = std::env::temp_dir().join(format!("procwhy-cpu-{}", std::process::id()));
        let app = root.join("pod/app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("cpu.max"), "max 100000\n").unwrap();
        fs::write(app.join("cpu.stat"), "nr_periods 0\nnr_throttled 0\n").unwrap();
        fs::write(root.join("pod/cpu.max"), "150000 100000\n").unwrap();
        fs::write(
            root.join("pod/cpu.stat"),
            "usage_usec 5\nnr_periods 10\nnr_throttled 4\nthrottled_usec 9\n",
        )
        .unwrap();
        let quotas = read_quotas(&root, "pod/app");
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(quotas, vec![quota("/pod", 1.5, 10, 4)]);
    }

    fn quota(path: &str, cores: f64, periods: u64, throttled_periods: u64) -> CpuQuota {
        CpuQuota {
            path: path.to_string(),
            cores,
            periods,
            throttled_periods,
        }
    }

    #[test]
    fn test_compare_quotas_picks_the_one_that_throttled() {
        let before = [quota("/a", 0.5, 100, 50), quota("/b", 2.0, 100, 0)];
        let after = [quota("/a", 0.5, 102, 50), quota("/b", 2.0, 102, 2)];
        let limit = compare_quotas(&before, &after).unwrap();
        assert_eq!(limit.path, "/b");
        assert_eq!((limit.sampled_periods, limit.sampled_throttled), (2, 2));
        assert_eq!(limit.total_periods, 102);

        // Nothing throttled: the tightest limit
        assert_eq!(compare_quotas(&before, &before).unwrap().path, "/a");
        assert_eq!(compare_quotas(&[], &[]), None);
    }
}
