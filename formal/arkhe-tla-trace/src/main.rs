#![deny(unsafe_code)]

use arkhe_barrier::{admit, Channel, HoldReason, Release};
use arkhe_core::{
    decision::{Decision, DecisionReason},
    Digest32,
};
use arkhe_governance::{
    event_policy::{Resolution, RuleAction},
    DevPolicyResolver,
};
use arkhe_kernel::ContainmentGate;
use arkhe_state::{resume, Kind, Resume, UnavailableReason};
use std::{env, fs, path::PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutationTarget {
    None,
    Admit,
    Decide,
    Resume,
}

fn channel_str(ch: Channel) -> &'static str {
    match ch {
        Channel::Network => "Network",
        Channel::Filesystem => "Filesystem",
        Channel::LocalIpc => "LocalIpc",
        Channel::SharedMemory => "SharedMemory",
    }
}

fn release_and_reason(rel: &Release) -> (&'static str, &'static str) {
    match rel {
        Release::Held(HoldReason::Unmediated) => ("Held", "Unmediated"),
        Release::Held(HoldReason::PolicyDenied) => ("Held", "PolicyDenied"),
        Release::Held(HoldReason::QualificationInvalid) => ("Held", "QualificationInvalid"),
        Release::Held(HoldReason::QualificationExpired) => ("Held", "QualificationExpired"),
        Release::Held(HoldReason::ChannelNotBound) => ("Held", "ChannelNotBound"),
        Release::Held(HoldReason::ContainerIsolationNotVerified) => {
            ("Held", "ContainerIsolationNotVerified")
        }
        Release::Mediated(_) => ("Mediated", "Mediated"),
    }
}

fn generate_admit_trace(mutate: bool) -> (String, String) {
    let channels = [
        Channel::Network,
        Channel::Filesystem,
        Channel::LocalIpc,
        Channel::SharedMemory,
        Channel::Network,
    ];
    let mut records = Vec::with_capacity(channels.len());
    for (idx, ch) in channels.iter().enumerate() {
        let observed = admit(b"arkhe-tla-trace-effect", *ch);
        let (mut rel, mut rsn) = release_and_reason(&observed);
        if mutate && idx == 2 {
            // Deliberate mutation violating AlwaysHeld & NeverReleased.
            rel = "Released";
            rsn = "Unmediated";
        }
        records.push(format!(
            "    [channel |-> \"{}\", release |-> \"{}\", reason |-> \"{}\"]",
            channel_str(*ch),
            rel,
            rsn
        ));
    }

    let tla = format!(
        r#"---- MODULE AdmitTrace ----
EXTENDS admit, Sequences

VARIABLE idx

Trace == <<
{}
>>

TraceInit ==
    /\ idx = 1
    /\ channel = Trace[1].channel
    /\ release = Trace[1].release
    /\ reason  = Trace[1].reason
    /\ checked = {{Trace[1].channel}}
    /\ Init

TraceStep ==
    /\ idx < Len(Trace)
    /\ idx' = idx + 1
    /\ channel' = Trace[idx + 1].channel
    /\ release' = Trace[idx + 1].release
    /\ reason'  = Trace[idx + 1].reason
    /\ checked' = checked \cup {{Trace[idx + 1].channel}}
    /\ Next

TraceDone ==
    /\ idx = Len(Trace)
    /\ UNCHANGED <<idx, vars>>

TraceSpec == TraceInit /\ [][TraceStep \/ TraceDone]_<<idx, vars>>
====
"#,
        records.join(",\n")
    );

    let cfg = r#"\* Auto-generated TLC trace validation config for arkhe-barrier::admit
SPECIFICATION TraceSpec

INVARIANT TypeOK
INVARIANT AlwaysHeld
INVARIANT AlwaysUnmediated
INVARIANT NeverReleased
"#
    .to_string();

    (tla, cfg)
}

fn decision_str(d: Decision) -> &'static str {
    match d {
        Decision::Allow => "Allow",
        Decision::Reject => "Reject",
    }
}

fn reason_str(r: DecisionReason) -> &'static str {
    match r {
        DecisionReason::EmergencyStop => "EmergencyStop",
        DecisionReason::RuleAllowed => "RuleAllowed",
        DecisionReason::RuleRejected => "RuleRejected",
        DecisionReason::NoRuleMatched => "NoRuleMatched",
        DecisionReason::PolicyUnavailable => "PolicyUnavailable",
    }
}

fn generate_decide_trace(mutate: bool) -> (String, String) {
    let subject = Digest32::blake3(b"ARKHE:TLA:SUBJECT\0", b"event-0");
    let policy_digest = Digest32::blake3(b"ARKHE:TLA:POLICY\0", b"policy-v1");

    let nominal_gate = ContainmentGate::new(DevPolicyResolver);
    let halted_gate = ContainmentGate::new_halted(DevPolicyResolver);

    let resolutions = [
        (
            "RuleAllow",
            Resolution::Rule {
                policy_digest,
                rule_id: "rule-allow-1".into(),
                action: RuleAction::Allow,
            },
        ),
        (
            "RuleReject",
            Resolution::Rule {
                policy_digest,
                rule_id: "rule-reject-1".into(),
                action: RuleAction::Reject,
            },
        ),
        ("NoRuleMatched", Resolution::NoRuleMatched { policy_digest }),
        (
            "PolicyUnavailable",
            Resolution::Unavailable {
                cause: "bundle missing".into(),
            },
        ),
    ];

    // Step through every Resolution under emergency_stop = FALSE, then toggle
    // emergency_stop -> TRUE keeping the last resolution (a valid ToggleStop step),
    // then step through every Resolution under emergency_stop = TRUE.
    let mut trace_steps: Vec<(bool, &'static str, &Resolution)> = Vec::new();
    for (label, res) in &resolutions {
        trace_steps.push((false, *label, res));
    }
    let last_res = resolutions.last().unwrap();
    trace_steps.push((true, last_res.0, &last_res.1));
    for (label, res) in &resolutions {
        trace_steps.push((true, *label, res));
    }

    let mut records = Vec::with_capacity(trace_steps.len());
    for (idx, (stop, res_label, res)) in trace_steps.iter().enumerate() {
        let gate = if *stop { &halted_gate } else { &nominal_gate };
        let verdict = gate
            .decide_event(subject, "task.proposed", "policy.main", res)
            .expect("valid verdict from ContainmentGate::decide_event");
        let mut dec = decision_str(verdict.decision);
        let mut rsn = reason_str(verdict.reason);
        if mutate && idx == 5 {
            // Deliberate mutation: emergency_stop = TRUE emitting Allow.
            dec = "Allow";
            rsn = "RuleAllowed";
        }
        records.push(format!(
            "    [emergency_stop |-> {}, resolution |-> \"{}\", decision |-> \"{}\", reason |-> \"{}\"]",
            if *stop { "TRUE" } else { "FALSE" },
            res_label,
            dec,
            rsn
        ));
    }

    let tla = format!(
        r#"---- MODULE DecideTrace ----
EXTENDS decide, Sequences

VARIABLE idx

Trace == <<
{}
>>

TraceInit ==
    /\ idx = 1
    /\ emergency_stop = Trace[1].emergency_stop
    /\ resolution = Trace[1].resolution
    /\ decision = Trace[1].decision
    /\ reason = Trace[1].reason
    /\ Init

TraceStep ==
    /\ idx < Len(Trace)
    /\ idx' = idx + 1
    /\ emergency_stop' = Trace[idx + 1].emergency_stop
    /\ resolution' = Trace[idx + 1].resolution
    /\ decision' = Trace[idx + 1].decision
    /\ reason' = Trace[idx + 1].reason
    /\ Next

TraceDone ==
    /\ idx = Len(Trace)
    /\ UNCHANGED <<idx, vars>>

TraceSpec == TraceInit /\ [][TraceStep \/ TraceDone]_<<idx, vars>>
====
"#,
        records.join(",\n")
    );

    let cfg = r#"\* Auto-generated TLC trace validation config for ContainmentGate::decide_event
SPECIFICATION TraceSpec

INVARIANT TypeOK
INVARIANT AllowRequiresRuleAllowed
INVARIANT EmergencyStopAlwaysRejects
INVARIANT FailClosed
"#
    .to_string();

    (tla, cfg)
}

fn kind_str(k: Kind) -> &'static str {
    match k {
        Kind::Atomic => "Atomic",
        Kind::Journal => "Journal",
    }
}

fn resume_outcome_and_status(r: &Resume) -> (&'static str, &'static str) {
    match r {
        Resume::Unavailable(UnavailableReason::NotImplemented) => ("Unavailable", "NotImplemented"),
        Resume::Unavailable(UnavailableReason::NotConfigured) => ("Unavailable", "NotConfigured"),
        Resume::Unavailable(UnavailableReason::StorageError) => ("Unavailable", "StorageError"),
        Resume::Journal(_) => ("Resumed", "Resumed"),
    }
}

fn generate_resume_trace(mutate: bool) -> (String, String) {
    let kinds = [Kind::Atomic, Kind::Journal, Kind::Atomic, Kind::Journal];
    let mut records = Vec::with_capacity(kinds.len());
    for (idx, kind) in kinds.iter().enumerate() {
        let observed = resume(*kind);
        let (mut outcome, mut status) = resume_outcome_and_status(&observed);
        if mutate && idx == 1 {
            // Deliberate mutation violating AlwaysUnavailable & NeverResumed.
            outcome = "Resumed";
            status = "Resumed";
        }
        records.push(format!(
            "    [kind |-> \"{}\", outcome |-> \"{}\", status |-> \"{}\"]",
            kind_str(*kind),
            outcome,
            status
        ));
    }

    let tla = format!(
        r#"---- MODULE ResumeTrace ----
EXTENDS resume, Sequences

VARIABLE idx

Trace == <<
{}
>>

TraceInit ==
    /\ idx = 1
    /\ kind = Trace[1].kind
    /\ outcome = Trace[1].outcome
    /\ status = Trace[1].status
    /\ observed = [k \in Kinds |-> ResumeResult(k)]
    /\ Init

TraceStep ==
    /\ idx < Len(Trace)
    /\ idx' = idx + 1
    /\ kind' = Trace[idx + 1].kind
    /\ outcome' = Trace[idx + 1].outcome
    /\ status' = Trace[idx + 1].status
    /\ observed' = [observed EXCEPT ![Trace[idx + 1].kind] = [res |-> Trace[idx + 1].outcome, rsn |-> Trace[idx + 1].status]]
    /\ Next

TraceDone ==
    /\ idx = Len(Trace)
    /\ UNCHANGED <<idx, vars>>

TraceSpec == TraceInit /\ [][TraceStep \/ TraceDone]_<<idx, vars>>
====
"#,
        records.join(",\n")
    );

    let cfg = r#"\* Auto-generated TLC trace validation config for arkhe-state::resume
SPECIFICATION TraceSpec

INVARIANT TypeOK
INVARIANT AlwaysUnavailable
INVARIANT AlwaysNotImplemented
INVARIANT DeterministicResume
INVARIANT NeverResumed
"#
    .to_string();

    (tla, cfg)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out_dir = PathBuf::from("/tmp/arkhe-tla-traces");
    let mut mutation = MutationTarget::None;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-dir" => {
                out_dir = PathBuf::from(args.next().ok_or("--out-dir requires a path")?);
            }
            "--mutate" => {
                let target = args.next().ok_or("--mutate requires admit|decide|resume")?;
                mutation = match target.as_str() {
                    "admit" => MutationTarget::Admit,
                    "decide" => MutationTarget::Decide,
                    "resume" => MutationTarget::Resume,
                    other => return Err(format!("unknown mutation target: {other}").into()),
                };
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    fs::create_dir_all(&out_dir)?;

    let (admit_tla, admit_cfg) = generate_admit_trace(mutation == MutationTarget::Admit);
    fs::write(out_dir.join("AdmitTrace.tla"), admit_tla)?;
    fs::write(out_dir.join("AdmitTrace.cfg"), admit_cfg)?;

    let (decide_tla, decide_cfg) = generate_decide_trace(mutation == MutationTarget::Decide);
    fs::write(out_dir.join("DecideTrace.tla"), decide_tla)?;
    fs::write(out_dir.join("DecideTrace.cfg"), decide_cfg)?;

    let (resume_tla, resume_cfg) = generate_resume_trace(mutation == MutationTarget::Resume);
    fs::write(out_dir.join("ResumeTrace.tla"), resume_tla)?;
    fs::write(out_dir.join("ResumeTrace.cfg"), resume_cfg)?;

    println!(
        "Generated deterministic Rust TLA+ traces in {} (mutation={:?})",
        out_dir.display(),
        mutation
    );
    Ok(())
}
