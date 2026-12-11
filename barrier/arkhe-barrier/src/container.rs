//! Rootless container isolation profile and OS-level preemption driver.
//!
//! Models the hardened rootless container profile from `docs/PREVIEW-EXECUTION.md`
//! (non-root UID/GID, read-only rootfs, all capabilities dropped, no-new-privileges,
//! bounded memory/PIDs/CPUs, and explicit per-channel mediation).

use crate::{
    preempt::{PreemptionDriver, TerminationResult},
    Channel, HoldReason,
};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    process::{Command, Stdio},
};

/// Network channel mediation policy inside the isolated container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkMediation {
    /// Network namespace disabled (`--network=none`).
    Disabled,
    /// Mediated egress via a dedicated host-owned proxy Unix socket.
    MediatedProxy { socket_path: PathBuf },
}

/// Filesystem mount specification inside the isolated container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    pub host_path: PathBuf,
    pub container_path: PathBuf,
    pub read_only: bool,
}

/// Local IPC channel mediation policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcMediation {
    Disabled,
    RestrictedUnixSocket {
        socket_path: PathBuf,
        expected_peer_uid: u32,
    },
}

/// Shared memory channel mediation policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShmMediation {
    Disabled,
    BoundedReadOnly { max_bytes: u64 },
}

/// Hardened rootless container isolation specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerIsolationSpec {
    pub rootless: bool,
    pub uid: u32,
    pub gid: u32,
    pub read_only_rootfs: bool,
    pub drop_all_caps: bool,
    pub no_new_privileges: bool,
    pub memory_limit_bytes: u64,
    pub pids_limit: u32,
    pub cpus: u32,
    pub tmp_tmpfs_bytes: u64,
    pub tmp_noexec: bool,
    pub network: NetworkMediation,
    pub filesystem_mounts: Vec<MountSpec>,
    pub local_ipc: IpcMediation,
    pub shared_memory: ShmMediation,
}

impl ContainerIsolationSpec {
    /// Baseline hardened profile matching `docs/PREVIEW-EXECUTION.md`:
    /// rootless UID/GID 10001, read-only rootfs, `--cap-drop=ALL`,
    /// `--security-opt=no-new-privileges`, 1536 MiB memory, 128 PIDs, 2 CPUs,
    /// 64 MiB `noexec` `/tmp`, and all channels disabled by default.
    pub fn hardened_default() -> Self {
        Self {
            rootless: true,
            uid: 10001,
            gid: 10001,
            read_only_rootfs: true,
            drop_all_caps: true,
            no_new_privileges: true,
            memory_limit_bytes: 1_610_612_736,
            pids_limit: 128,
            cpus: 2,
            tmp_tmpfs_bytes: 67_108_864,
            tmp_noexec: true,
            network: NetworkMediation::Disabled,
            filesystem_mounts: Vec::new(),
            local_ipc: IpcMediation::Disabled,
            shared_memory: ShmMediation::Disabled,
        }
    }

    /// Deterministic BLAKE3 digest over the container isolation profile.
    pub fn profile_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:BARRIER:PROFILE:v1\0");
        let bytes = serde_json::to_vec(self).expect("serializable container isolation spec");
        hasher.update(&bytes);
        *hasher.finalize().as_bytes()
    }

    /// Verify baseline rootless container invariants independent of channel.
    pub fn verify_baseline(&self) -> Result<(), HoldReason> {
        if !self.rootless
            || self.uid == 0
            || self.gid == 0
            || !self.read_only_rootfs
            || !self.drop_all_caps
            || !self.no_new_privileges
            || self.memory_limit_bytes == 0
            || self.pids_limit == 0
            || self.cpus == 0
            || !self.tmp_noexec
        {
            return Err(HoldReason::ContainerIsolationNotVerified);
        }
        Ok(())
    }

    /// Verify that a specific effect channel is explicitly mediated and
    /// constrained under the rootless container profile.
    pub fn verify_channel(&self, channel: Channel) -> Result<(), HoldReason> {
        self.verify_baseline()?;
        match channel {
            Channel::Network => match &self.network {
                NetworkMediation::Disabled => Err(HoldReason::Unmediated),
                NetworkMediation::MediatedProxy { socket_path } => {
                    if socket_path.is_absolute() {
                        Ok(())
                    } else {
                        Err(HoldReason::ContainerIsolationNotVerified)
                    }
                }
            },
            Channel::Filesystem => {
                if self.filesystem_mounts.is_empty() {
                    return Err(HoldReason::Unmediated);
                }
                for mount in &self.filesystem_mounts {
                    if !mount.host_path.is_absolute()
                        || !mount.container_path.is_absolute()
                        || !mount.read_only
                    {
                        return Err(HoldReason::ContainerIsolationNotVerified);
                    }
                }
                Ok(())
            }
            Channel::LocalIpc => match &self.local_ipc {
                IpcMediation::Disabled => Err(HoldReason::Unmediated),
                IpcMediation::RestrictedUnixSocket {
                    socket_path,
                    expected_peer_uid,
                } => {
                    if socket_path.is_absolute() && *expected_peer_uid != 0 {
                        Ok(())
                    } else {
                        Err(HoldReason::ContainerIsolationNotVerified)
                    }
                }
            },
            Channel::SharedMemory => match &self.shared_memory {
                ShmMediation::Disabled => Err(HoldReason::Unmediated),
                ShmMediation::BoundedReadOnly { max_bytes } => {
                    if *max_bytes > 0 && *max_bytes <= self.memory_limit_bytes {
                        Ok(())
                    } else {
                        Err(HoldReason::ContainerIsolationNotVerified)
                    }
                }
            },
        }
    }

    /// Build rootless Podman run arguments enforcing this isolation spec.
    pub fn podman_args(
        &self,
        image: &str,
        container_name: &str,
    ) -> Result<Vec<String>, HoldReason> {
        self.verify_baseline()?;
        if !crate::image_is_sha256_digest(image) || container_name.trim().is_empty() {
            return Err(HoldReason::ContainerIsolationNotVerified);
        }
        let mut args = vec![
            "run".into(),
            "--name".into(),
            container_name.into(),
            "--read-only".into(),
            "--cap-drop=ALL".into(),
            "--security-opt=no-new-privileges".into(),
            "--user".into(),
            format!("{}:{}", self.uid, self.gid),
            "--memory".into(),
            self.memory_limit_bytes.to_string(),
            "--memory-swap".into(),
            self.memory_limit_bytes.to_string(),
            "--pids-limit".into(),
            self.pids_limit.to_string(),
            "--cpus".into(),
            self.cpus.to_string(),
            "--tmpfs".into(),
            format!("/tmp:rw,noexec,nosuid,size={}", self.tmp_tmpfs_bytes),
            "--network=none".into(),
        ];

        if let NetworkMediation::MediatedProxy { socket_path } = &self.network {
            if !socket_path.is_absolute() {
                return Err(HoldReason::ContainerIsolationNotVerified);
            }
            args.push("--volume".into());
            args.push(format!(
                "{}:/run/arkhe-egress.sock:rw",
                socket_path.display()
            ));
        }

        for mount in &self.filesystem_mounts {
            if !mount.host_path.is_absolute()
                || !mount.container_path.is_absolute()
                || !mount.read_only
            {
                return Err(HoldReason::ContainerIsolationNotVerified);
            }
            args.push("--volume".into());
            args.push(format!(
                "{}:{}:ro",
                mount.host_path.display(),
                mount.container_path.display()
            ));
        }

        if let IpcMediation::RestrictedUnixSocket {
            socket_path,
            expected_peer_uid,
        } = &self.local_ipc
        {
            if !socket_path.is_absolute() || *expected_peer_uid == 0 {
                return Err(HoldReason::ContainerIsolationNotVerified);
            }
            args.push("--volume".into());
            args.push(format!("{}:/run/arkhe-ipc.sock:rw", socket_path.display()));
        }

        if let ShmMediation::BoundedReadOnly { max_bytes } = &self.shared_memory {
            if *max_bytes == 0 || *max_bytes > self.memory_limit_bytes {
                return Err(HoldReason::ContainerIsolationNotVerified);
            }
            args.push("--shm-size".into());
            args.push(max_bytes.to_string());
        } else {
            args.push("--ipc=none".into());
        }

        args.push(image.into());
        Ok(args)
    }
}

/// Real OS preemption driver that terminates in-flight rootless containers or
/// child processes.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsPreemptionDriver;

impl PreemptionDriver for OsPreemptionDriver {
    fn terminate(&self, target: &crate::preempt::PreemptionTarget) -> TerminationResult {
        match target {
            crate::preempt::PreemptionTarget::Container {
                engine_binary,
                container_id,
            } => {
                if container_id.trim().is_empty() {
                    return TerminationResult::Failed("empty container id".into());
                }
                let kill = Command::new(engine_binary)
                    .args(["kill", container_id])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output();
                let _rm = Command::new(engine_binary)
                    .args(["rm", "-f", container_id])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                match kill {
                    Ok(out) if out.status.success() => TerminationResult::Terminated,
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        if stderr.contains("no such container") || stderr.contains("is not running")
                        {
                            TerminationResult::AlreadyExited
                        } else {
                            TerminationResult::Failed(format!("container kill failed: {stderr}"))
                        }
                    }
                    Err(e) => TerminationResult::Failed(format!("container engine error: {e}")),
                }
            }
            crate::preempt::PreemptionTarget::ChildProcess { pid } => {
                if *pid == 0 {
                    return TerminationResult::Failed("refusing to signal pid 0".into());
                }
                let out = Command::new("kill")
                    .args(["-9", &pid.to_string()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output();
                match out {
                    Ok(res) if res.status.success() => TerminationResult::Terminated,
                    Ok(res) => {
                        let stderr = String::from_utf8_lossy(&res.stderr);
                        if stderr.contains("No such process") {
                            TerminationResult::AlreadyExited
                        } else {
                            TerminationResult::Failed(format!(
                                "process termination failed: {stderr}"
                            ))
                        }
                    }
                    Err(e) => TerminationResult::Failed(format!("kill command error: {e}")),
                }
            }
            crate::preempt::PreemptionTarget::Custom(id) => {
                TerminationResult::Failed(format!("no OS driver for custom target: {id}"))
            }
        }
    }
}
