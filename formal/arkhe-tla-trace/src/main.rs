#![deny(unsafe_code)]

use arkhe_barrier::{
    admit, admit_mediated,
    container::{ContainerIsolationSpec, IpcMediation, MountSpec, NetworkMediation, ShmMediation},
    BarrierQualification, Channel, ChannelPolicyBinding, HoldReason, Release,
    QUALIFICATION_VECTORS,
};
use arkhe_core::{
    decision::{Decision, DecisionReason},
    Digest32,
};
use arkhe_governance::{
    event_policy::{Resolution, RuleAction},
    DevPolicyResolver,
};
use arkhe_kernel::ContainmentGate;
use arkhe_state::{
    atomic::Step, persist_checkpoint, resume, resume_from, CheckpointStatus, FencedCheckpoint,
    Kind, Resume, ResumeOutcome, UnavailableReason,
};
use ed25519_dalek::SigningKey;
use std::{collections::BTreeMap, env, fs, path::PathBuf};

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

fn tla_bool(v: bool) -> &'static str {
    if v {
        "TRUE"
    } else {
        "FALSE"
    }
}

fn build_mediated_spec() -> ContainerIsolationSpec {
    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.network = NetworkMediation::MediatedProxy {
        socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
    };
    spec.filesystem_mounts = vec![MountSpec {
        host_path: PathBuf::from("/var/lib/arkhe/sealed-input"),
        container_path: PathBuf::from("/input"),
        read_only: true,
    }];
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: PathBuf::from("/run/arkhe-broker/ipc.sock"),
        expected_peer_uid: 10001,
    };
    spec.shared_memory = ShmMediation::BoundedReadOnly {
        max_bytes: 16 * 1024 * 1024,
    };
    spec
}

fn build_signed_qualification(
    signer: &SigningKey,
    image: &str,
    spec: &ContainerIsolationSpec,
    engine: [u8; 32],
    binary: [u8; 32],
) -> BarrierQualification {
    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();
    let mut qual = BarrierQualification {
        version: 1,
        image: image.to_string(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: 1000,
        expires_at: 2000,
        evidence_digest: [7u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(signer);
    qual
}

fn generate_admit_trace(mutate: bool) -> (String, String) {
    let image = format!("sha256:{}", "a".repeat(64));
    let signer = SigningKey::from_bytes(&[11u8; 32]);
    let pubkey = signer.verifying_key().to_bytes();
    let wrong_key = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();
    let engine = [2u8; 32];
    let binary = [3u8; 32];

    let mediated_spec = build_mediated_spec();
    let valid_qual = build_signed_qualification(&signer, &image, &mediated_spec, engine, binary);

    let full_binding = ChannelPolicyBinding {
        policy_digest: [9u8; 32],
        image: image.clone(),
        allowed_channels: vec![
            Channel::Network,
            Channel::Filesystem,
            Channel::LocalIpc,
            Channel::SharedMemory,
        ],
        isolation: mediated_spec.clone(),
    };
    let zero_policy_binding = ChannelPolicyBinding {
        policy_digest: [0u8; 32],
        ..full_binding.clone()
    };
    let network_only_binding = ChannelPolicyBinding {
        allowed_channels: vec![Channel::Network],
        ..full_binding.clone()
    };
    let disabled_isolation_binding = ChannelPolicyBinding {
        isolation: ContainerIsolationSpec::hardened_default(),
        ..full_binding.clone()
    };
    let mut unverified_iso_spec = mediated_spec.clone();
    unverified_iso_spec.rootless = false;
    let unverified_iso_binding = ChannelPolicyBinding {
        isolation: unverified_iso_spec,
        ..full_binding.clone()
    };

    struct AdmitStepSample {
        channel: Channel,
        has_binding: bool,
        policy_valid: bool,
        channel_bound: bool,
        isolation: &'static str,
        qualification: &'static str,
        observed: Release,
    }

    let mut samples = Vec::new();
    // 1. Default fail-closed admit() on all four channels (has_binding = FALSE)
    for ch in [
        Channel::Network,
        Channel::Filesystem,
        Channel::LocalIpc,
        Channel::SharedMemory,
    ] {
        samples.push(AdmitStepSample {
            channel: ch,
            has_binding: false,
            policy_valid: false,
            channel_bound: false,
            isolation: "Unmediated",
            qualification: "Invalid",
            observed: admit(b"arkhe-tla-trace-effect", ch),
        });
    }
    // 2. Qualified admit_mediated() granting all four channels
    for ch in [
        Channel::Network,
        Channel::Filesystem,
        Channel::LocalIpc,
        Channel::SharedMemory,
    ] {
        samples.push(AdmitStepSample {
            channel: ch,
            has_binding: true,
            policy_valid: true,
            channel_bound: true,
            isolation: "Verified",
            qualification: "Valid",
            observed: admit_mediated(
                b"arkhe-tla-trace-effect",
                ch,
                Some(&full_binding),
                Some(&valid_qual),
                &pubkey,
                engine,
                binary,
                1500,
            ),
        });
    }
    // 3. Fail-closed admit_mediated() covering all six HoldReason variants
    samples.push(AdmitStepSample {
        channel: Channel::Network,
        has_binding: false,
        policy_valid: true,
        channel_bound: true,
        isolation: "Verified",
        qualification: "Valid",
        observed: admit_mediated(
            b"arkhe-tla-trace-effect",
            Channel::Network,
            None,
            Some(&valid_qual),
            &pubkey,
            engine,
            binary,
            1500,
        ),
    });
    samples.push(AdmitStepSample {
        channel: Channel::Network,
        has_binding: true,
        policy_valid: false,
        channel_bound: true,
        isolation: "Verified",
        qualification: "Valid",
        observed: admit_mediated(
            b"arkhe-tla-trace-effect",
            Channel::Network,
            Some(&zero_policy_binding),
            Some(&valid_qual),
            &pubkey,
            engine,
            binary,
            1500,
        ),
    });
    samples.push(AdmitStepSample {
        channel: Channel::Filesystem,
        has_binding: true,
        policy_valid: true,
        channel_bound: false,
        isolation: "Verified",
        qualification: "Valid",
        observed: admit_mediated(
            b"arkhe-tla-trace-effect",
            Channel::Filesystem,
            Some(&network_only_binding),
            Some(&valid_qual),
            &pubkey,
            engine,
            binary,
            1500,
        ),
    });
    samples.push(AdmitStepSample {
        channel: Channel::Network,
        has_binding: true,
        policy_valid: true,
        channel_bound: true,
        isolation: "Unmediated",
        qualification: "Valid",
        observed: admit_mediated(
            b"arkhe-tla-trace-effect",
            Channel::Network,
            Some(&disabled_isolation_binding),
            Some(&valid_qual),
            &pubkey,
            engine,
            binary,
            1500,
        ),
    });
    samples.push(AdmitStepSample {
        channel: Channel::Network,
        has_binding: true,
        policy_valid: true,
        channel_bound: true,
        isolation: "NotVerified",
        qualification: "Valid",
        observed: admit_mediated(
            b"arkhe-tla-trace-effect",
            Channel::Network,
            Some(&unverified_iso_binding),
            Some(&valid_qual),
            &pubkey,
            engine,
            binary,
            1500,
        ),
    });
    samples.push(AdmitStepSample {
        channel: Channel::Network,
        has_binding: true,
        policy_valid: true,
        channel_bound: true,
        isolation: "Verified",
        qualification: "Expired",
        observed: admit_mediated(
            b"arkhe-tla-trace-effect",
            Channel::Network,
            Some(&full_binding),
            Some(&valid_qual),
            &pubkey,
            engine,
            binary,
            2500,
        ),
    });
    samples.push(AdmitStepSample {
        channel: Channel::Network,
        has_binding: true,
        policy_valid: true,
        channel_bound: true,
        isolation: "Verified",
        qualification: "Invalid",
        observed: admit_mediated(
            b"arkhe-tla-trace-effect",
            Channel::Network,
            Some(&full_binding),
            Some(&valid_qual),
            &wrong_key,
            engine,
            binary,
            1500,
        ),
    });

    let mut records = Vec::with_capacity(samples.len());
    for (idx, s) in samples.iter().enumerate() {
        let (mut rel, mut rsn) = release_and_reason(&s.observed);
        if mutate && idx == 2 {
            // Deliberate mutation: unbound admit() returning Mediated violates
            // MediatedRequiresAllGuards and UnboundFailsClosed.
            rel = "Mediated";
            rsn = "Mediated";
        }
        records.push(format!(
            "    [channel |-> \"{}\", has_binding |-> {}, policy_valid |-> {}, channel_bound |-> {}, isolation |-> \"{}\", qualification |-> \"{}\", release |-> \"{}\", reason |-> \"{}\"]",
            channel_str(s.channel),
            tla_bool(s.has_binding),
            tla_bool(s.policy_valid),
            tla_bool(s.channel_bound),
            s.isolation,
            s.qualification,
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
    /\ channel       = Trace[1].channel
    /\ has_binding   = Trace[1].has_binding
    /\ policy_valid  = Trace[1].policy_valid
    /\ channel_bound = Trace[1].channel_bound
    /\ isolation     = Trace[1].isolation
    /\ qualification = Trace[1].qualification
    /\ release       = Trace[1].release
    /\ reason        = Trace[1].reason
    /\ checked       = {{Trace[1].channel}}
    /\ Init

TraceStep ==
    /\ idx < Len(Trace)
    /\ idx' = idx + 1
    /\ channel'       = Trace[idx + 1].channel
    /\ has_binding'   = Trace[idx + 1].has_binding
    /\ policy_valid'  = Trace[idx + 1].policy_valid
    /\ channel_bound' = Trace[idx + 1].channel_bound
    /\ isolation'     = Trace[idx + 1].isolation
    /\ qualification' = Trace[idx + 1].qualification
    /\ release'       = Trace[idx + 1].release
    /\ reason'        = Trace[idx + 1].reason
    /\ checked'       = checked \cup {{Trace[idx + 1].channel}}
    /\ Next

TraceDone ==
    /\ idx = Len(Trace)
    /\ UNCHANGED <<idx, vars>>

TraceSpec == TraceInit /\ [][TraceStep \/ TraceDone]_<<idx, vars>>
====
"#,
        records.join(",\n")
    );

    let cfg = r#"\* Auto-generated TLC trace validation config for arkhe-barrier::admit and admit_mediated
SPECIFICATION TraceSpec

INVARIANT TypeOK
INVARIANT MediatedRequiresAllGuards
INVARIANT MediatedReasonConsistent
INVARIANT UnboundFailsClosed
INVARIANT HeldHasHoldReason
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
        Resume::Journal(_) => ("Journal", "Recovered"),
    }
}

fn resume_from_outcome_and_status(
    r: &Result<ResumeOutcome, arkhe_state::StateError>,
) -> (&'static str, &'static str) {
    match r {
        Ok(ResumeOutcome::Empty) => ("Empty", "Empty"),
        Ok(ResumeOutcome::Recovered(_)) => ("Recovered", "Recovered"),
        Err(_) => ("Unavailable", "StorageError"),
    }
}

fn generate_resume_trace(mutate: bool) -> (String, String) {
    struct ResumeStepSample {
        op: &'static str,
        kind: Kind,
        store_state: &'static str,
        outcome: &'static str,
        status: &'static str,
    }

    let tmp_base = env::temp_dir().join(format!("arkhe-tla-resume-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_base);
    let atomic_dir = tmp_base.join("atomic");
    let journal_dir = tmp_base.join("journal");
    fs::create_dir_all(&atomic_dir).expect("create atomic temp dir");
    fs::create_dir_all(&journal_dir).expect("create journal temp dir");

    let mut samples = Vec::new();

    // 1. resume(Kind::Atomic) -> Unavailable(NotImplemented)
    let (out, st) = resume_outcome_and_status(&resume(Kind::Atomic));
    samples.push(ResumeStepSample {
        op: "Resume",
        kind: Kind::Atomic,
        store_state: "Unconfigured",
        outcome: out,
        status: st,
    });

    // 2. resume(Kind::Journal) without DB configuration -> Unavailable(NotConfigured)
    if env::var("ARKHE_STATE_DATABASE_URL").is_err() && env::var("DATABASE_URL").is_err() {
        let (out, st) = resume_outcome_and_status(&resume(Kind::Journal));
        samples.push(ResumeStepSample {
            op: "Resume",
            kind: Kind::Journal,
            store_state: "Unconfigured",
            outcome: out,
            status: st,
        });
    }

    // 3. resume_from(Kind::Atomic) on empty store -> Empty
    let (out, st) = resume_from_outcome_and_status(&resume_from(Kind::Atomic, &atomic_dir));
    samples.push(ResumeStepSample {
        op: "ResumeFrom",
        kind: Kind::Atomic,
        store_state: "Empty",
        outcome: out,
        status: st,
    });

    // 4. persist_checkpoint + resume_from(Kind::Atomic) -> Recovered (repeated for determinism)
    let cp_atomic = FencedCheckpoint::new(
        "tla-op-atomic",
        "trace-gen",
        1,
        Step(1),
        CheckpointStatus::Prepared,
        "digest-atomic",
        None,
        None,
        1_700_000_000,
    );
    persist_checkpoint(Kind::Atomic, &atomic_dir, &cp_atomic).expect("persist atomic checkpoint");
    for _ in 0..2 {
        let (out, st) = resume_from_outcome_and_status(&resume_from(Kind::Atomic, &atomic_dir));
        samples.push(ResumeStepSample {
            op: "ResumeFrom",
            kind: Kind::Atomic,
            store_state: "HasCheckpoints",
            outcome: out,
            status: st,
        });
    }

    // 5. resume_from(Kind::Journal) on empty store -> Empty
    let (out, st) = resume_from_outcome_and_status(&resume_from(Kind::Journal, &journal_dir));
    samples.push(ResumeStepSample {
        op: "ResumeFrom",
        kind: Kind::Journal,
        store_state: "Empty",
        outcome: out,
        status: st,
    });

    // 6. persist_checkpoint + resume_from(Kind::Journal) -> Recovered (repeated for determinism)
    let cp_journal = FencedCheckpoint::new(
        "tla-op-journal",
        "trace-gen",
        1,
        Step(1),
        CheckpointStatus::Completed,
        "digest-journal",
        Some(b"ok".to_vec()),
        None,
        1_700_000_001,
    );
    persist_checkpoint(Kind::Journal, &journal_dir, &cp_journal)
        .expect("persist journal checkpoint");
    for _ in 0..2 {
        let (out, st) = resume_from_outcome_and_status(&resume_from(Kind::Journal, &journal_dir));
        samples.push(ResumeStepSample {
            op: "ResumeFrom",
            kind: Kind::Journal,
            store_state: "HasCheckpoints",
            outcome: out,
            status: st,
        });
    }

    let _ = fs::remove_dir_all(&tmp_base);

    let mut records = Vec::with_capacity(samples.len());
    for (idx, s) in samples.iter().enumerate() {
        let mut outcome = s.outcome;
        let mut status = s.status;
        if mutate && idx == 1 {
            // Deliberate mutation: unconfigured resume(Kind::Journal) returning
            // Journal/Recovered violates JournalResumeFailClosedWithoutValidDb
            // and DeterministicResume.
            outcome = "Journal";
            status = "Recovered";
        }
        records.push(format!(
            "    [op |-> \"{}\", kind |-> \"{}\", store_state |-> \"{}\", outcome |-> \"{}\", status |-> \"{}\"]",
            s.op,
            kind_str(s.kind),
            s.store_state,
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
    /\ op          = Trace[1].op
    /\ kind        = Trace[1].kind
    /\ store_state = Trace[1].store_state
    /\ outcome     = Trace[1].outcome
    /\ status      = Trace[1].status
    /\ observed    = [x \in ValidInputs |-> ResumeResult(x[1], x[2], x[3])]
    /\ Init

TraceStep ==
    /\ idx < Len(Trace)
    /\ idx' = idx + 1
    /\ op'          = Trace[idx + 1].op
    /\ kind'        = Trace[idx + 1].kind
    /\ store_state' = Trace[idx + 1].store_state
    /\ outcome'     = Trace[idx + 1].outcome
    /\ status'      = Trace[idx + 1].status
    /\ observed'    = [observed EXCEPT ![<<Trace[idx + 1].op, Trace[idx + 1].kind, Trace[idx + 1].store_state>>] = [res |-> Trace[idx + 1].outcome, rsn |-> Trace[idx + 1].status]]
    /\ Next

TraceDone ==
    /\ idx = Len(Trace)
    /\ UNCHANGED <<idx, vars>>

TraceSpec == TraceInit /\ [][TraceStep \/ TraceDone]_<<idx, vars>>
====
"#,
        records.join(",\n")
    );

    let cfg =
        r#"\* Auto-generated TLC trace validation config for arkhe-state::resume and resume_from
SPECIFICATION TraceSpec

INVARIANT TypeOK
INVARIANT AtomicResumeNotImplemented
INVARIANT JournalResumeFailClosedWithoutValidDb
INVARIANT JournalResumeConnectedSucceeds
INVARIANT ResumeFromDeterministic
INVARIANT DeterministicResume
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
