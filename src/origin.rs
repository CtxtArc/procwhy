//! What manages a process: a systemd service or a container, read from its
//! cgroup path. Linux only; other platforms report `None`.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    Docker,
    Podman,
    Containerd,
    #[serde(rename = "cri-o")]
    CriO,
    /// A Kubernetes container whose runtime the cgroup path doesn't name.
    Kubernetes,
}

impl Runtime {
    pub fn label(self) -> &'static str {
        match self {
            Runtime::Docker => "docker",
            Runtime::Podman => "podman",
            Runtime::Containerd => "containerd",
            Runtime::CriO => "cri-o",
            Runtime::Kubernetes => "kubernetes",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Origin {
    Service {
        unit: String,
        /// Runs under a user's own systemd instance (`systemctl --user`).
        user_manager: bool,
    },
    Container {
        runtime: Runtime,
        id: String,
    },
}

impl Origin {
    /// The command that shows this service's or container's logs.
    pub fn logs_command(&self) -> String {
        match self {
            Origin::Service { unit, user_manager } => {
                format!("journalctl{} -u {}", user_flag(*user_manager), quote(unit))
            }
            Origin::Container { runtime, id } => {
                format!("{} logs {}", container_cli(*runtime), short_id(id))
            }
        }
    }

    /// The command that restarts it, or `None` where an orchestrator is in charge.
    pub fn restart_command(&self) -> Option<String> {
        match self {
            Origin::Service { unit, user_manager } => Some(format!(
                "systemctl{} restart {}",
                user_flag(*user_manager),
                quote(unit)
            )),
            Origin::Container {
                runtime: runtime @ (Runtime::Docker | Runtime::Podman),
                id,
            } => Some(format!(
                "{} restart {}",
                container_cli(*runtime),
                short_id(id)
            )),
            Origin::Container { .. } => None,
        }
    }
}

pub fn short_id(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

fn container_cli(runtime: Runtime) -> &'static str {
    match runtime {
        Runtime::Docker => "docker",
        Runtime::Podman => "podman",
        Runtime::Containerd | Runtime::CriO | Runtime::Kubernetes => "crictl",
    }
}

fn user_flag(user_manager: bool) -> &'static str {
    if user_manager { " --user" } else { "" }
}

/// systemd escapes characters in unit names as `\x2d`, which a shell would eat.
fn quote(unit: &str) -> String {
    if unit.contains('\\') {
        format!("'{}'", unit)
    } else {
        unit.to_string()
    }
}

#[cfg(target_os = "linux")]
pub fn get_origin(pid: u32) -> Option<Origin> {
    parse_origin(&std::fs::read_to_string(format!("/proc/{}/cgroup", pid)).ok()?)
}

#[cfg(not(target_os = "linux"))]
pub fn get_origin(_pid: u32) -> Option<Origin> {
    None
}

/// Reads the contents of `/proc/[pid]/cgroup`. A container wins over a service:
/// rootless containers sit below the user's own `user@1000.service`.
#[cfg(any(target_os = "linux", test))]
fn parse_origin(proc_cgroup: &str) -> Option<Origin> {
    let paths = || {
        proc_cgroup
            .lines()
            .filter_map(|line| line.splitn(3, ':').nth(2))
    };
    paths()
        .find_map(find_container)
        .or_else(|| paths().find_map(find_service))
}

#[cfg(any(target_os = "linux", test))]
fn find_container(path: &str) -> Option<Origin> {
    let segments: Vec<&str> = path.split('/').collect();
    // Innermost first, for containers running inside containers
    (0..segments.len()).rev().find_map(|i| {
        let name = segments[i].strip_suffix(".scope").unwrap_or(segments[i]);
        let (prefix, id) = name.rsplit_once('-').unwrap_or(("", name));
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let runtime = match prefix {
            "docker" => Runtime::Docker,
            "libpod" => Runtime::Podman,
            "cri-containerd" => Runtime::Containerd,
            "crio" => Runtime::CriO,
            // cgroupfs driver: the bare ID, identified by its parent
            "" if i > 0 && segments[i - 1] == "docker" => Runtime::Docker,
            "" if segments[..i].iter().any(|s| s.starts_with("kubepods")) => Runtime::Kubernetes,
            _ => return None,
        };
        Some(Origin::Container {
            runtime,
            id: id.to_string(),
        })
    })
}

#[cfg(any(target_os = "linux", test))]
fn find_service(path: &str) -> Option<Origin> {
    let segments: Vec<&str> = path.split('/').collect();
    let is_manager = |s: &str| s.starts_with("user@") && s.ends_with(".service");
    let index = segments.iter().rposition(|s| s.ends_with(".service"))?;
    // Only the user manager itself: a desktop app or scope, not a service
    if is_manager(segments[index]) {
        return None;
    }
    Some(Origin::Service {
        unit: segments[index].to_string(),
        user_manager: segments[..index].iter().any(|s| is_manager(s)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "3f2a9c1b7e043f2a9c1b7e043f2a9c1b7e043f2a9c1b7e043f2a9c1b7e04abcd";

    fn service(unit: &str, user_manager: bool) -> Option<Origin> {
        Some(Origin::Service {
            unit: unit.to_string(),
            user_manager,
        })
    }

    fn container(runtime: Runtime) -> Option<Origin> {
        Some(Origin::Container {
            runtime,
            id: ID.to_string(),
        })
    }

    #[test]
    fn test_services() {
        for (path, expected) in [
            (
                "/system.slice/nginx.service",
                service("nginx.service", false),
            ),
            (
                "/system.slice/systemd-udevd.service/udev",
                service("systemd-udevd.service", false),
            ),
            (
                "/system.slice/system-ly.slice/ly@tty1.service",
                service("ly@tty1.service", false),
            ),
            (
                "/user.slice/user-1000.slice/user@1000.service/session.slice/pipewire.service",
                service("pipewire.service", true),
            ),
        ] {
            assert_eq!(parse_origin(&format!("0::{path}\n")), expected, "{path}");
        }
    }

    #[test]
    fn test_unmanaged_processes() {
        for path in [
            "/",
            "/init.scope",
            "/user.slice/user-1000.slice/session-c1.scope",
            "/user.slice/user-1000.slice/user@1000.service/init.scope",
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-12.scope",
        ] {
            assert_eq!(parse_origin(&format!("0::{path}\n")), None, "{path}");
        }
        assert_eq!(parse_origin(""), None);
    }

    #[test]
    fn test_containers() {
        for (path, runtime) in [
            (format!("/system.slice/docker-{ID}.scope"), Runtime::Docker),
            (format!("/docker/{ID}"), Runtime::Docker),
            (
                format!("/docker/{ID}/system.slice/nginx.service"),
                Runtime::Docker,
            ),
            (
                format!("/machine.slice/libpod-{ID}.scope/container"),
                Runtime::Podman,
            ),
            (
                format!(
                    "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{ID}.scope"
                ),
                Runtime::Podman,
            ),
            (
                format!("/kubepods.slice/kubepods-pod1.slice/cri-containerd-{ID}.scope"),
                Runtime::Containerd,
            ),
            (format!("/kubepods.slice/crio-{ID}.scope"), Runtime::CriO),
            (
                format!("/kubepods/burstable/pod1/{ID}"),
                Runtime::Kubernetes,
            ),
        ] {
            assert_eq!(
                parse_origin(&format!("0::{path}\n")),
                container(runtime),
                "{path}"
            );
        }
    }

    #[test]
    fn test_container_monitor_and_unknown_hashes_are_not_containers() {
        assert_eq!(
            parse_origin(&format!("0::/machine.slice/libpod-conmon-{ID}.scope\n")),
            None
        );
        assert_eq!(parse_origin(&format!("0::/builds/{ID}\n")), None);
    }

    #[test]
    fn test_cgroup_v1_lines() {
        let content = format!("4:memory:/docker/{ID}\n1:name=systemd:/docker/{ID}\n0::/\n");
        assert_eq!(parse_origin(&content), container(Runtime::Docker));
    }

    #[test]
    fn test_commands() {
        let docker = container(Runtime::Docker).unwrap();
        assert_eq!(docker.logs_command(), "docker logs 3f2a9c1b7e04");
        assert_eq!(
            docker.restart_command().unwrap(),
            "docker restart 3f2a9c1b7e04"
        );

        let kube = container(Runtime::Containerd).unwrap();
        assert_eq!(kube.logs_command(), "crictl logs 3f2a9c1b7e04");
        assert_eq!(kube.restart_command(), None);

        let user = service(r"my\x2dapp.service", true).unwrap();
        assert_eq!(
            user.logs_command(),
            r"journalctl --user -u 'my\x2dapp.service'"
        );
        assert_eq!(
            user.restart_command().unwrap(),
            r"systemctl --user restart 'my\x2dapp.service'"
        );
    }
}
