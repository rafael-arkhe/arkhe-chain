//! Review artifacts and signature verification only; never creates an approval or a root.
use arkhe_bugbounty::{
    classification::ClassificationPolicy,
    governance::{
        now_ms, GovernanceTrustRegistry, RequiredTriageEvidence, SignedTriagePolicyProfile,
        TriagePolicyProfile, VerifiedTriagePolicy,
    },
};
use arkhe_core::Digest32;
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DetachedApprovals {
    registry_digest: Digest32,
    approvals: Vec<arkhe_bugbounty::governance::GovernanceApproval>,
}
const USAGE: &str = "usage: triage_policy prepare <classification-policy.json> <caller> <module> <valid-seconds> | verify [--min-revocation-epoch <u64>] <signed-profile.json> <registry.json> <independent-registry-digest-hex> | verify-files [--min-revocation-epoch <u64>] <profile.json> <profile.sig> <registry.json> <independent-registry-digest-hex> | registry-digest <registry.json>";

fn parse_verify_args(
    args: &[String],
    expected_positionals: usize,
) -> Result<(Vec<&str>, u64), Box<dyn std::error::Error>> {
    let mut positionals = Vec::with_capacity(expected_positionals);
    let mut min_revocation_epoch: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--min-revocation-epoch" {
            if min_revocation_epoch.is_some() {
                return Err("duplicate --min-revocation-epoch flag".into());
            }
            let value = args
                .get(i + 1)
                .ok_or("--min-revocation-epoch requires a u64 value")?;
            min_revocation_epoch = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| "invalid --min-revocation-epoch value: expected u64")?,
            );
            i += 2;
        } else if let Some(value) = arg.strip_prefix("--min-revocation-epoch=") {
            if min_revocation_epoch.is_some() {
                return Err("duplicate --min-revocation-epoch flag".into());
            }
            min_revocation_epoch = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| "invalid --min-revocation-epoch value: expected u64")?,
            );
            i += 1;
        } else if arg.starts_with("--") {
            return Err(format!("unknown flag: {arg}").into());
        } else {
            positionals.push(arg);
            i += 1;
        }
    }
    if positionals.len() != expected_positionals {
        return Err(USAGE.into());
    }
    Ok((positionals, min_revocation_epoch.unwrap_or(0)))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("prepare") if args.len() == 5 => {
            let classification_policy: ClassificationPolicy =
                serde_json::from_slice(&std::fs::read(&args[1])?)?;
            let seconds: i64 = args[4].parse()?;
            if !(1..=86400).contains(&seconds) {
                return Err("validity must be 1..86400 seconds".into());
            }
            let now = now_ms();
            let profile = TriagePolicyProfile {
                version: 1,
                policy_id: format!("triage:{}", classification_policy.policy_id),
                policy_version: 1,
                requested_by: args[2].clone(),
                classification_policy,
                allowed_modules: vec![args[3].clone()],
                required_evidence: vec![
                    RequiredTriageEvidence::ClassificationDigest,
                    RequiredTriageEvidence::ClassificationPolicyDigest,
                ],
                valid_from_ms: now,
                valid_until_ms: now + seconds * 1000,
            };
            profile.validate()?;
            let candidate = SignedTriagePolicyProfile {
                profile,
                registry_digest: Digest32::ZERO,
                approvals: vec![],
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "UNSIGNED_CANDIDATE_NOT_ACTIVE",
                    "profile_digest": candidate.profile.digest().to_hex(),
                    "approval": candidate
                }))?
            );
        }
        Some("verify") => {
            let (pos, min_revocation_epoch) = parse_verify_args(&args[1..], 3)?;
            let signed: SignedTriagePolicyProfile =
                serde_json::from_slice(&std::fs::read(pos[0])?)?;
            let registry: GovernanceTrustRegistry =
                serde_json::from_slice(&std::fs::read(pos[1])?)?;
            let raw = hex::decode(pos[2])?;
            let pinned = Digest32(
                raw.try_into()
                    .map_err(|_| "expected a 32-byte independently pinned registry digest")?,
            );
            let policy =
                VerifiedTriagePolicy::verify(signed, &registry, pinned, min_revocation_epoch)?;
            let binding = policy.binding();
            let quorum = policy.quorum();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "QUORUM_VERIFIED_AGAINST_SUPPLIED_PIN",
                    "policy_id": binding.policy_id,
                    "version": binding.version,
                    "profile_digest": binding.policy_digest.to_hex(),
                    "classification_policy_digest": policy.classification_policy().digest().to_hex(),
                    "distinct_orgs": quorum.distinct_orgs,
                    "distinct_jurisdictions": quorum.distinct_jurisdictions,
                    "independent_custody_signers": quorum.independent_custody_signers,
                    "revocation_epoch": quorum.revocation_epoch
                }))?
            );
        }
        Some("verify-files") => {
            let (pos, min_revocation_epoch) = parse_verify_args(&args[1..], 4)?;
            let profile: TriagePolicyProfile = serde_json::from_slice(&std::fs::read(pos[0])?)?;
            let detached: DetachedApprovals = serde_json::from_slice(&std::fs::read(pos[1])?)?;
            let signed = SignedTriagePolicyProfile {
                profile,
                registry_digest: detached.registry_digest,
                approvals: detached.approvals,
            };
            let registry: GovernanceTrustRegistry =
                serde_json::from_slice(&std::fs::read(pos[2])?)?;
            let raw = hex::decode(pos[3])?;
            let pinned = Digest32(
                raw.try_into()
                    .map_err(|_| "expected a 32-byte independently pinned registry digest")?,
            );
            let policy =
                VerifiedTriagePolicy::verify(signed, &registry, pinned, min_revocation_epoch)?;
            let binding = policy.binding();
            let quorum = policy.quorum();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "QUORUM_VERIFIED_AGAINST_SUPPLIED_PIN",
                    "policy_id": binding.policy_id,
                    "version": binding.version,
                    "profile_digest": binding.policy_digest.to_hex(),
                    "classification_policy_digest": policy.classification_policy().digest().to_hex(),
                    "distinct_orgs": quorum.distinct_orgs,
                    "distinct_jurisdictions": quorum.distinct_jurisdictions,
                    "independent_custody_signers": quorum.independent_custody_signers,
                    "revocation_epoch": quorum.revocation_epoch
                }))?
            );
        }
        Some("registry-digest") if args.len() == 2 => {
            let registry: GovernanceTrustRegistry =
                serde_json::from_slice(&std::fs::read(&args[1])?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "CONTENT_IDENTITY_ONLY_NOT_APPROVAL_OR_ANCHOR",
                    "registry_digest": registry.digest().to_hex()
                }))?
            );
        }
        Some("profile-digest") if args.len() == 2 => {
            let profile: TriagePolicyProfile = serde_json::from_slice(&std::fs::read(&args[1])?)?;
            profile.validate()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "CONTENT_IDENTITY_ONLY_NOT_APPROVAL",
                    "profile_digest": profile.digest().to_hex()
                }))?
            );
        }
        Some("signing-bytes") if args.len() == 4 => {
            let profile: TriagePolicyProfile = serde_json::from_slice(&std::fs::read(&args[1])?)?;
            let registry: GovernanceTrustRegistry =
                serde_json::from_slice(&std::fs::read(&args[2])?)?;
            profile.validate()?;
            registry.validate()?;
            if !registry.keys.iter().any(|key| key.key_id == args[3]) {
                return Err("signer is not present in the candidate registry".into());
            }
            let signed = SignedTriagePolicyProfile {
                profile,
                registry_digest: registry.digest(),
                approvals: vec![],
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "BYTES_ONLY_NOT_APPROVAL",
                    "key_id": args[3],
                    "profile_digest": signed.profile.digest().to_hex(),
                    "registry_digest": signed.registry_digest.to_hex(),
                    "signing_bytes_hex": hex::encode(signed.signing_bytes(&args[3]))
                }))?
            );
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
