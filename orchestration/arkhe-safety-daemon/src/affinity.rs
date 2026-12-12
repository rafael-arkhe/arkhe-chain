//! CPU core isolation via Linux `sched_setaffinity`, `sched_getaffinity`, and `isolcpus` parsing (CG-1).

use std::collections::BTreeSet;

/// Query the set of CPU cores currently allowed for this process/thread via `sched_getaffinity`.
#[cfg(target_os = "linux")]
pub fn available_cpus() -> Result<Vec<usize>, String> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        let rc = libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set);
        if rc != 0 {
            return Err(format!(
                "sched_getaffinity failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut cpus = Vec::new();
        for cpu in 0..libc::CPU_SETSIZE as usize {
            if libc::CPU_ISSET(cpu, &set) {
                cpus.push(cpu);
            }
        }
        Ok(cpus)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn available_cpus() -> Result<Vec<usize>, String> {
    Ok(vec![0])
}

/// Pin the current OS thread exclusively to `core` using `sched_setaffinity`,
/// then verify via `sched_getaffinity` that no other core is in the mask.
#[cfg(target_os = "linux")]
pub fn pin_current_thread_to_cpu(core: usize) -> Result<usize, String> {
    if core >= libc::CPU_SETSIZE as usize {
        return Err(format!("cpu core {core} exceeds CPU_SETSIZE"));
    }
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(core, &mut set);
        let rc = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        if rc != 0 {
            return Err(format!(
                "sched_setaffinity(core={core}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    let observed = available_cpus()?;
    if observed != vec![core] {
        return Err(format!(
            "cpu affinity verification failed: expected [{core}], observed {observed:?}"
        ));
    }
    Ok(core)
}

#[cfg(not(target_os = "linux"))]
pub fn pin_current_thread_to_cpu(core: usize) -> Result<usize, String> {
    Ok(core)
}

/// Return the physical/logical CPU core currently executing this thread (`sched_getcpu`).
#[cfg(target_os = "linux")]
pub fn current_cpu() -> Option<usize> {
    let cpu = unsafe { libc::sched_getcpu() };
    if cpu >= 0 {
        Some(cpu as usize)
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub fn current_cpu() -> Option<usize> {
    Some(0)
}

/// Parse Linux kernel `isolcpus=...` parameter from `/proc/cmdline` text.
/// Supports flags (`nohz,domain,2-3`), single cores (`3`), comma lists (`1,3`), and ranges (`2-5`).
pub fn parse_isolcpus_cmdline(cmdline: &str) -> Vec<usize> {
    let mut cores = BTreeSet::new();
    for token in cmdline.split_whitespace() {
        let Some(spec) = token.strip_prefix("isolcpus=") else {
            continue;
        };
        for part in spec.split(',') {
            if let Some((start_s, end_s)) = part.split_once('-') {
                if let (Ok(start), Ok(end)) = (start_s.parse::<usize>(), end_s.parse::<usize>()) {
                    if start <= end {
                        for c in start..=end {
                            cores.insert(c);
                        }
                    }
                }
            } else if let Ok(c) = part.parse::<usize>() {
                cores.insert(c);
            }
        }
    }
    cores.into_iter().collect()
}

/// Read isolated CPU cores configured in `/proc/cmdline`, if accessible.
pub fn read_system_isolcpus() -> Vec<usize> {
    std::fs::read_to_string("/proc/cmdline")
        .map(|s| parse_isolcpus_cmdline(&s))
        .unwrap_or_default()
}

/// Verify fail-closed that the safety daemon CPU set is non-empty and strictly disjoint
/// from Arkhe/WBC CPU sets (`CG-1`).
pub fn verify_disjoint_cpu_sets(
    safety_cpus: &[usize],
    untrusted_cpus: &[usize],
) -> Result<(), String> {
    if safety_cpus.is_empty() {
        return Err("safety_cpu_set_empty".into());
    }
    for cpu in safety_cpus {
        if untrusted_cpus.contains(cpu) {
            return Err(format!(
                "cpu_isolation_violation: core {cpu} shared between safety daemon and Arkhe/WBC"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_isolcpus_ranges_and_flags() {
        let cmdline = "BOOT_IMAGE=/vmlinuz root=/dev/sda1 isolcpus=nohz,domain,2-3,7 quiet";
        assert_eq!(parse_isolcpus_cmdline(cmdline), vec![2, 3, 7]);
    }

    #[test]
    fn rejects_overlapping_cpu_sets() {
        assert!(verify_disjoint_cpu_sets(&[0], &[1, 2, 3]).is_ok());
        assert!(verify_disjoint_cpu_sets(&[0], &[0, 1]).is_err());
        assert!(verify_disjoint_cpu_sets(&[], &[1]).is_err());
    }
}
