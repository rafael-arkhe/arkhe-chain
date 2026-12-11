//! Customer-facing SLA reporting (`customer_commitment: true`) backed by
//! independent multi-region external synthetic probes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const CUSTOMER_SLA_SPEC_SCHEMA: &str = "arkhe-customer-sla/v1";
pub const CUSTOMER_SLA_REPORT_SCHEMA: &str = "arkhe-customer-sla-report/v1";

/// Customer-facing SLO/SLA specification requiring multi-region external probes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustomerSlaSpec {
    pub schema: String,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub probe_interval_seconds: u64,
    /// Minimum distinct external monitoring regions required for a valid report.
    pub min_independent_regions: usize,
    /// Target availability in basis points (e.g., 9990 = 99.90%, 9995 = 99.95%).
    pub target_availability_bps: u64,
    /// Target p99 latency in milliseconds.
    pub slo_latency_p99_ms: u64,
}

/// One observation from an independent external synthetic monitor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalProbe {
    pub probe_id: String,
    pub provider: String,
    pub region: String,
    pub at: DateTime<Utc>,
    pub ok: bool,
    pub latency_ms: u64,
}

/// Customer-facing SLA report (`customer_commitment: true`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomerSlaReport {
    pub schema: String,
    pub observed: String,
    pub customer_commitment: bool,
    pub availability_bps: u64,
    pub p99_latency_ms: u64,
    pub error_budget_remaining_bps: i64,
    pub failed_probes: u64,
    pub total_probes: u64,
    pub regions_observed: Vec<String>,
    pub notes: Vec<String>,
}

/// Evaluate independent multi-region external probes against a customer SLA spec.
pub fn observe_customer_sla(
    spec: &CustomerSlaSpec,
    probes: &[ExternalProbe],
) -> anyhow::Result<CustomerSlaReport> {
    if spec.schema != CUSTOMER_SLA_SPEC_SCHEMA {
        anyhow::bail!("customer sla schema is not {CUSTOMER_SLA_SPEC_SCHEMA}");
    }
    if spec.window_end <= spec.window_start
        || spec.probe_interval_seconds == 0
        || spec.probe_interval_seconds > 86_400
    {
        anyhow::bail!("sla window or interval is out of range");
    }
    if spec.min_independent_regions < 2 {
        anyhow::bail!("customer SLA requires at least 2 independent external probe regions");
    }
    if spec.target_availability_bps == 0 || spec.target_availability_bps > 10_000 {
        anyhow::bail!("target_availability_bps must be 1..=10000");
    }

    let in_window: Vec<&ExternalProbe> = probes
        .iter()
        .filter(|p| p.at >= spec.window_start && p.at <= spec.window_end)
        .collect();
    let regions: BTreeSet<String> = in_window.iter().map(|p| p.region.clone()).collect();
    let regions_observed: Vec<String> = regions.into_iter().collect();

    let total = in_window.len() as u64;
    let failed = in_window.iter().filter(|p| !p.ok).count() as u64;

    if in_window.is_empty() {
        return Ok(CustomerSlaReport {
            schema: CUSTOMER_SLA_REPORT_SCHEMA.into(),
            observed: "INCONCLUSIVE".into(),
            customer_commitment: true,
            availability_bps: 0,
            p99_latency_ms: 0,
            error_budget_remaining_bps: -(spec.target_availability_bps as i64),
            failed_probes: 0,
            total_probes: 0,
            regions_observed,
            notes: vec!["no external synthetic probes in the window".into()],
        });
    }

    let availability_bps = ((total - failed) * 10_000) / total;
    let error_budget_remaining_bps = availability_bps as i64 - spec.target_availability_bps as i64;

    let mut latencies: Vec<u64> = in_window.iter().map(|p| p.latency_ms).collect();
    latencies.sort_unstable();
    let p99_idx = ((latencies.len() * 99).div_ceil(100)).saturating_sub(1);
    let p99_latency_ms = latencies[p99_idx];

    let mut notes = Vec::new();
    if regions_observed.len() < spec.min_independent_regions {
        notes.push(format!(
            "observed {} regions, below required {}",
            regions_observed.len(),
            spec.min_independent_regions
        ));
        return Ok(CustomerSlaReport {
            schema: CUSTOMER_SLA_REPORT_SCHEMA.into(),
            observed: "INCONCLUSIVE".into(),
            customer_commitment: true,
            availability_bps,
            p99_latency_ms,
            error_budget_remaining_bps,
            failed_probes: failed,
            total_probes: total,
            regions_observed,
            notes,
        });
    }

    let mut ordered = in_window.clone();
    ordered.sort_by_key(|p| p.at);
    let interval = spec.probe_interval_seconds as i64;
    let has_gap = |a: DateTime<Utc>, b: DateTime<Utc>| (b - a).num_seconds() > interval;
    if has_gap(spec.window_start, ordered[0].at)
        || has_gap(ordered[ordered.len() - 1].at, spec.window_end)
        || ordered.windows(2).any(|w| has_gap(w[0].at, w[1].at))
    {
        notes.push("external probes leave a coverage gap in the window".into());
        return Ok(CustomerSlaReport {
            schema: CUSTOMER_SLA_REPORT_SCHEMA.into(),
            observed: "INCONCLUSIVE".into(),
            customer_commitment: true,
            availability_bps,
            p99_latency_ms,
            error_budget_remaining_bps,
            failed_probes: failed,
            total_probes: total,
            regions_observed,
            notes,
        });
    }

    let mut breached = false;
    if availability_bps < spec.target_availability_bps {
        notes.push(format!(
            "availability {availability_bps} bps below SLO target {} bps",
            spec.target_availability_bps
        ));
        breached = true;
    }
    if p99_latency_ms > spec.slo_latency_p99_ms {
        notes.push(format!(
            "p99 latency {p99_latency_ms}ms exceeds SLO target {}ms",
            spec.slo_latency_p99_ms
        ));
        breached = true;
    }

    Ok(CustomerSlaReport {
        schema: CUSTOMER_SLA_REPORT_SCHEMA.into(),
        observed: if breached { "FAIL" } else { "PASS" }.into(),
        customer_commitment: true,
        availability_bps,
        p99_latency_ms,
        error_budget_remaining_bps,
        failed_probes: failed,
        total_probes: total,
        regions_observed,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn customer_sla_requires_multi_region_probes_and_evaluates_slo() {
        let start = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
        let spec = CustomerSlaSpec {
            schema: CUSTOMER_SLA_SPEC_SCHEMA.into(),
            window_start: start,
            window_end: start + chrono::Duration::minutes(2),
            probe_interval_seconds: 60,
            min_independent_regions: 2,
            target_availability_bps: 9990,
            slo_latency_p99_ms: 250,
        };
        let single_region = vec![
            ExternalProbe {
                probe_id: "p1".into(),
                provider: "checkly".into(),
                region: "us-east-1".into(),
                at: start,
                ok: true,
                latency_ms: 40,
            },
            ExternalProbe {
                probe_id: "p2".into(),
                provider: "checkly".into(),
                region: "us-east-1".into(),
                at: start + chrono::Duration::seconds(60),
                ok: true,
                latency_ms: 42,
            },
            ExternalProbe {
                probe_id: "p3".into(),
                provider: "checkly".into(),
                region: "us-east-1".into(),
                at: spec.window_end,
                ok: true,
                latency_ms: 45,
            },
        ];
        let inc = observe_customer_sla(&spec, &single_region).unwrap();
        assert_eq!(inc.observed, "INCONCLUSIVE");
        assert!(inc.customer_commitment);

        let mut multi_region = single_region;
        multi_region[1].region = "eu-central-1".into();
        let pass = observe_customer_sla(&spec, &multi_region).unwrap();
        assert_eq!(pass.observed, "PASS");
        assert!(pass.customer_commitment);
        assert_eq!(pass.availability_bps, 10_000);
        assert_eq!(pass.error_budget_remaining_bps, 10);
        assert_eq!(pass.regions_observed, vec!["eu-central-1", "us-east-1"]);

        // High latency breaches p99 SLO.
        multi_region[2].latency_ms = 500;
        let fail = observe_customer_sla(&spec, &multi_region).unwrap();
        assert_eq!(fail.observed, "FAIL");
        assert!(fail.customer_commitment);
    }
}
