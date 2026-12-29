//! Memory limits and OOM signals beyond plain RSS: cgroup limits, swap, and the
//! kernel's OOM score. Linux only; other platforms report `None`.

use serde::Serialize;
#[cfg(any(target_os = "linux", test))]
use std::{fs, path::Path};

/// cgroup v1 reports "no limit" as a huge page-aligned number rather than "max".
#[cfg(any(target_os = "linux", test))]
const V1_UNLIMITED_THRESHOLD: u64 = 1 << 60;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MemoryContext {
    pub swap_bytes: Option<u64>,
    pub oom_score: Option<i32>,
    pub oom_score_adj: Option<i32>,
    pub cgroup: Option<CgroupMemory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CgroupMemory {
    /// The cgroup the process belongs to.
    pub path: String,
    /// The most constrained limit on the process, or `None` if unlimited.
    pub limit: Option<CgroupLimit>,
    /// Processes in this cgroup killed by the OOM killer since it was created.
    pub oom_kills: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CgroupLimit {
    /// The cgroup that sets the limit: the process's own or one of its ancestors.
    pub path: String,
    pub limit_bytes: u64,
    /// Total charged memory, including page cache.
    pub usage_bytes: u64,
    /// Usage minus inactive file cache, which the kernel can reclaim easily.
    pub working_set_bytes: u64,
}

impl CgroupLimit {
    pub fn working_set_percent(&self) -> f64 {
        if self.limit_bytes == 0 {
            return 0.0;
        }
        self.working_set_bytes as f64 / self.limit_bytes as f64 * 100.0
    }
}

#[cfg(target_os = "linux")]
pub fn get_memory_context(pid: u32) -> Option<MemoryContext> {
    let proc_dir = format!("/proc/{}", pid);
    let status = fs::read_to_string(format!("{}/status", proc_dir)).ok()?;
    let read_score = |name: &str| read_number::<i32>(&Path::new(&proc_dir).join(name));

    Some(MemoryContext {
        swap_bytes: parse_vm_swap(&status),
        oom_score: read_score("oom_score"),
        oom_score_adj: read_score("oom_score_adj"),
        cgroup: fs::read_to_string(format!("{}/cgroup", proc_dir))
            .ok()
            .and_then(|content| read_cgroup_memory(&content, Path::new("/sys/fs/cgroup"))),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn get_memory_context(_pid: u32) -> Option<MemoryContext> {
    None
}

#[cfg(any(target_os = "linux", test))]
fn read_number<T: std::str::FromStr>(path: &Path) -> Option<T> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Parses `VmSwap:   123 kB` from `/proc/[pid]/status`.
#[cfg(any(target_os = "linux", test))]
fn parse_vm_swap(status: &str) -> Option<u64> {
    let value = status.lines().find_map(|l| l.strip_prefix("VmSwap:"))?;
    let kb: u64 = value.split_whitespace().next()?.parse().ok()?;
    kb.checked_mul(1024)
}

/// Looks up `key value` lines, as used by memory.stat and memory.events.
#[cfg(any(target_os = "linux", test))]
fn parse_keyed(content: &str, key: &str) -> Option<u64> {
    content.lines().find_map(|line| {
        let (k, v) = line.split_once(' ')?;
        (k == key).then(|| v.trim().parse().ok())?
    })
}

#[cfg(any(target_os = "linux", test))]
struct CgroupFiles {
    limit: &'static str,
    usage: &'static str,
    inactive_file_key: &'static str,
    events: &'static str,
}

#[cfg(any(target_os = "linux", test))]
const V1_FILES: CgroupFiles = CgroupFiles {
    limit: "memory.limit_in_bytes",
    usage: "memory.usage_in_bytes",
    inactive_file_key: "total_inactive_file",
    events: "memory.oom_control",
};

#[cfg(any(target_os = "linux", test))]
const V2_FILES: CgroupFiles = CgroupFiles {
    limit: "memory.max",
    usage: "memory.current",
    inactive_file_key: "inactive_file",
    events: "memory.events",
};

/// Resolves the memory cgroup from the contents of `/proc/[pid]/cgroup`.
#[cfg(any(target_os = "linux", test))]
fn read_cgroup_memory(proc_cgroup: &str, mount: &Path) -> Option<CgroupMemory> {
    let mut v1_path = None;
    let mut v2_path = None;
    for line in proc_cgroup.lines() {
        let mut fields = line.splitn(3, ':');
        let (Some(id), Some(controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if controllers.split(',').any(|c| c == "memory") {
            v1_path = Some(path);
        } else if id == "0" && controllers.is_empty() {
            v2_path = Some(path);
        }
    }

    // On hybrid systems the memory controller lives in the v1 hierarchy.
    let (path, root, files) = match (v1_path, v2_path) {
        (Some(p), _) => (p, mount.join("memory"), &V1_FILES),
        (None, Some(p)) => (p, mount.to_path_buf(), &V2_FILES),
        (None, None) => return None,
    };

    // A path with ".." is outside our cgroup namespace, so we can't read it.
    if path.split('/').any(|part| part == "..") {
        return None;
    }

    let leaf = root.join(path.trim_start_matches('/'));

    // Limits apply hierarchically: any ancestor's limit can trigger an OOM kill.
    // Inside a container the limit is often on the mount root itself.
    let limit = leaf
        .ancestors()
        .take_while(|dir| dir.starts_with(&root))
        .filter_map(|dir| read_limit(dir, &root, files))
        .max_by(|a, b| a.working_set_percent().total_cmp(&b.working_set_percent()));

    // Without the process's own directory, "no limit" would only be a guess.
    if limit.is_none() && !leaf.is_dir() {
        return None;
    }

    let oom_kills = fs::read_to_string(leaf.join(files.events))
        .ok()
        .and_then(|events| parse_keyed(&events, "oom_kill"));

    Some(CgroupMemory {
        path: path.to_string(),
        limit,
        oom_kills,
    })
}

#[cfg(any(target_os = "linux", test))]
fn read_limit(dir: &Path, root: &Path, files: &CgroupFiles) -> Option<CgroupLimit> {
    // v2 writes "max" when unlimited, which fails to parse and yields None.
    let limit_bytes = read_number::<u64>(&dir.join(files.limit))
        .filter(|&l| l > 0 && l < V1_UNLIMITED_THRESHOLD)?;
    let usage_bytes = read_number::<u64>(&dir.join(files.usage))?;
    let inactive_file = fs::read_to_string(dir.join("memory.stat"))
        .ok()
        .and_then(|stat| parse_keyed(&stat, files.inactive_file_key))
        .unwrap_or(0);

    let relative = dir.strip_prefix(root).unwrap_or(dir);
    Some(CgroupLimit {
        path: format!("/{}", relative.display()),
        limit_bytes,
        usage_bytes,
        working_set_bytes: usage_bytes.saturating_sub(inactive_file),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A fake cgroup mount that is removed on drop.
    struct FakeCgroup(PathBuf);

    impl FakeCgroup {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("procwhy-test-{}-{}", std::process::id(), name));
            fs::create_dir_all(&dir).unwrap();
            FakeCgroup(dir)
        }

        fn write(&self, path: &str, content: &str) {
            let file = self.0.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, content).unwrap();
        }
    }

    impl Drop for FakeCgroup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_parse_vm_swap() {
        assert_eq!(
            parse_vm_swap("VmRSS:\t  10 kB\nVmSwap:\t  2048 kB\n"),
            Some(2048 * 1024)
        );
        // Kernel threads have no VmSwap line
        assert_eq!(parse_vm_swap("Name:\tkthreadd\n"), None);
    }

    #[test]
    fn test_parse_keyed_matches_whole_key() {
        let events = "low 0\noom 7\noom_kill 3\noom_group_kill 1\n";
        assert_eq!(parse_keyed(events, "oom_kill"), Some(3));
        assert_eq!(parse_keyed(events, "missing"), None);
    }

    #[test]
    fn test_v2_limit_excludes_inactive_file_cache() {
        let cg = FakeCgroup::new("v2");
        cg.write("app/memory.max", "1000\n");
        cg.write("app/memory.current", "900\n");
        cg.write("app/memory.stat", "anon 500\ninactive_file 300\n");
        cg.write("app/memory.events", "oom 2\noom_kill 2\n");

        let mem = read_cgroup_memory("0::/app\n", &cg.0).unwrap();
        assert_eq!(mem.path, "/app");
        assert_eq!(mem.oom_kills, Some(2));
        let limit = mem.limit.unwrap();
        assert_eq!(limit.usage_bytes, 900);
        assert_eq!(limit.working_set_bytes, 600);
        assert_eq!(limit.working_set_percent(), 60.0);
    }

    #[test]
    fn test_v2_unlimited() {
        let cg = FakeCgroup::new("v2-unlimited");
        cg.write("app/memory.max", "max\n");
        cg.write("app/memory.current", "900\n");
        let mem = read_cgroup_memory("0::/app\n", &cg.0).unwrap();
        assert_eq!(mem.limit, None);
    }

    #[test]
    fn test_most_constrained_ancestor_wins() {
        let cg = FakeCgroup::new("ancestor");
        cg.write("pod/memory.max", "1000");
        cg.write("pod/memory.current", "950");
        cg.write("pod/app/memory.max", "800");
        cg.write("pod/app/memory.current", "100");
        let limit = read_cgroup_memory("0::/pod/app\n", &cg.0)
            .unwrap()
            .limit
            .unwrap();
        assert_eq!(limit.path, "/pod");
        assert_eq!(limit.limit_bytes, 1000);
    }

    #[test]
    fn test_limit_on_mount_root_inside_container() {
        let cg = FakeCgroup::new("container");
        cg.write("memory.max", "1000");
        cg.write("memory.current", "500");
        let limit = read_cgroup_memory("0::/\n", &cg.0).unwrap().limit.unwrap();
        assert_eq!(limit.path, "/");
    }

    #[test]
    fn test_v1_takes_precedence_on_hybrid_and_detects_unlimited() {
        let cg = FakeCgroup::new("v1");
        cg.write("memory/memory.limit_in_bytes", "9223372036854771712");
        cg.write("memory/memory.usage_in_bytes", "900");
        cg.write("memory/app/memory.limit_in_bytes", "1000");
        cg.write("memory/app/memory.usage_in_bytes", "700");
        cg.write("memory/app/memory.stat", "total_inactive_file 200\n");
        cg.write(
            "memory/app/memory.oom_control",
            "oom_kill_disable 0\nunder_oom 0\noom_kill 4\n",
        );
        let mem =
            read_cgroup_memory("5:cpu,cpuacct:/other\n4:memory:/app\n0::/init\n", &cg.0).unwrap();
        assert_eq!(mem.oom_kills, Some(4));
        let limit = mem.limit.unwrap();
        assert_eq!(limit.path, "/app");
        assert_eq!(limit.working_set_bytes, 500);
    }

    #[test]
    fn test_unreadable_cgroups_are_unknown_not_unlimited() {
        let cg = FakeCgroup::new("unknown");
        assert_eq!(read_cgroup_memory("0::/gone\n", &cg.0), None);
        assert_eq!(read_cgroup_memory("0::/../sibling\n", &cg.0), None);
        assert_eq!(read_cgroup_memory("", &cg.0), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_live_memory_context() {
        let ctx = get_memory_context(std::process::id()).unwrap();
        assert!(ctx.oom_score.is_some());
        assert!(ctx.swap_bytes.is_some());
        assert_eq!(get_memory_context(99999999), None);
    }
}
