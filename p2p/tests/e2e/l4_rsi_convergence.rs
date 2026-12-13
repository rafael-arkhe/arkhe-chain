#[cfg(test)]
mod tests {
    use arkhe_ann_spec::rsi_evidence::{
        compute_bundle_header_digest, compute_nostr_state_digest,
        verify_rsi_evidence_bundle_with_policy,
    };
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_bounds, ConvergenceBounds,
        RsiEvidenceBundle, RsiEvidenceError, RsiVerificationPolicy, WindingAccumulatorState,
        FIXED_POINT_SCALE,
    };
    use arkhe_core::{hash_blake3, Digest32};

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");
    const TRUSTED_PRIVKEY_BYTES: [u8; 32] = [0x11; 32];
    const TRUSTED_PUBKEY_HEX: &str =
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

    fn recompute_bundle_hashes(bundle: &mut RsiEvidenceBundle) {
        let mut prev_hash = Digest32::ZERO;
        let mut winding_index: u64 = 0;
        let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);

        for record in &mut bundle.steps {
            record.payload.metric_delta_hash = record
                .payload
                .compute_metric_delta_hash()
                .expect("canonical metric digest")
                .to_hex();
            let canonical_delta = record
                .payload
                .to_canonical_json_bytes()
                .expect("canonical delta JSON");
            let delta_digest = hash_blake3(&canonical_delta);
            concatenated_delta_digests.extend_from_slice(delta_digest.as_bytes());

            winding_index = (winding_index + 1) % bundle.quasi_periodic_modulus;
            let mut transition_input = Vec::with_capacity(32 + 8 + canonical_delta.len());
            transition_input.extend_from_slice(prev_hash.as_bytes());
            transition_input.extend_from_slice(&winding_index.to_be_bytes());
            transition_input.extend_from_slice(&canonical_delta);
            let next_hash = hash_blake3(&transition_input);

            record.previous_accumulator_hash = prev_hash.to_hex();
            record.delta_digest = delta_digest.to_hex();
            record.winding_index = winding_index;
            record.accumulator_hash = next_hash.to_hex();
            prev_hash = next_hash;
        }

        bundle.final_accumulator_hash = prev_hash.to_hex();
        let mut content = bundle
            .nostr_event
            .parsed_content()
            .expect("parse nostr content");
        content.accumulator_hash = Some(prev_hash.to_hex());
        content.delta_bundle_digest = Some(hash_blake3(&concatenated_delta_digests).to_hex());
        content.bundle_header_digest = compute_bundle_header_digest(bundle)
            .expect("compute bundle header digest")
            .to_hex();
        content.state_digest = Some(
            compute_nostr_state_digest(&content)
                .expect("compute nostr state digest")
                .to_hex(),
        );
        let created_at = bundle.nostr_event.created_at;
        let tags = bundle.nostr_event.tags.clone();
        bundle.nostr_event = arkhe_ann_spec::RsiNostrEvent::sign_nip01(
            &content,
            &TRUSTED_PRIVKEY_BYTES,
            created_at,
            tags,
        )
        .expect("re-sign nostr telemetry");
    }

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");

        let trusted_pubkeys = vec![TRUSTED_PUBKEY_HEX.to_string()];
        let verified = verify_rsi_evidence_bundle(&bundle, &trusted_pubkeys)
            .expect("canonical RSI step-delta fixture must verify cleanly");

        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
        let verified_with_policy = verify_rsi_evidence_bundle_with_policy(
            &bundle,
            policy.policy_ceiling,
            policy.max_grad_norm_fp,
            Some(&policy.trusted_pubkeys),
        )
        .expect("canonical signed RSI fixture must satisfy default convergence policy");
        assert_eq!(
            verified_with_policy.accumulator_hash(),
            verified.accumulator_hash()
        );

        let mut acc = WindingAccumulatorState::try_new(
            bundle.quasi_periodic_modulus,
            bundle.steps.len().max(1),
            bundle.convergence_bounds,
        )
        .expect("valid accumulator state");
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let prev = acc.accumulator_hash();
            let metrics = rec.payload.to_step_metrics(rec.payload.step_index).unwrap();
            let next = acc
                .wind_step(&delta, &metrics)
                .expect("wind_step must succeed");
            assert!(acc
                .verify_state_transition(&prev, &delta, &next, rec.winding_index, &metrics)
                .is_ok());
        }

        assert_eq!(acc.accumulator_hash(), verified.accumulator_hash());
        assert_eq!(
            acc.accumulator_hash().to_hex(),
            bundle.final_accumulator_hash
        );

        // Tampering with NIP-01 nostr signature must fail closed
        let mut tampered = bundle.clone();
        tampered.nostr_event.sig = "00".repeat(64);
        assert!(matches!(
            verify_rsi_evidence_bundle(&tampered, &trusted_pubkeys),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Stricter node policy ceiling must reject a bundle with weaker committed bounds
        let stricter_policy =
            ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 100_000, 0, 100 * FIXED_POINT_SCALE)
                .unwrap();
        assert!(matches!(
            verify_rsi_evidence_bundle_with_bounds(&bundle, &stricter_policy, &trusted_pubkeys),
            Err(RsiEvidenceError::PolicyCeilingExceeded { .. })
        ));
    }

    #[test]
    fn test_e2e_l4_rsi_rejects_divergent_payload_metrics() {
        let base: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
        let trusted = policy.trusted_pubkeys.as_slice();

        // grad_norm_e6 excessivo
        let mut excessive_grad = base.clone();
        excessive_grad.steps[0].payload.grad_norm_e6 = (policy.max_grad_norm_fp + 1) as i64;
        recompute_bundle_hashes(&mut excessive_grad);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(
                &excessive_grad,
                policy.policy_ceiling,
                policy.max_grad_norm_fp,
                Some(trusted),
            ),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
        ));

        // Salto positivo excessivo em loss_delta_e6
        let mut excessive_loss_jump = base.clone();
        excessive_loss_jump.steps[1].payload.loss_delta_e6 =
            excessive_loss_jump.convergence_bounds.max_loss_delta_fp + 1;
        recompute_bundle_hashes(&mut excessive_loss_jump);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(
                &excessive_loss_jump,
                policy.policy_ceiling,
                policy.max_grad_norm_fp,
                Some(trusted),
            ),
            Err(RsiEvidenceError::ConvergenceViolation { step: 2, .. })
        ));

        // entropy_e6 fora dos limites
        let mut out_of_range_entropy = base.clone();
        out_of_range_entropy.steps[2].payload.entropy_e6 =
            (out_of_range_entropy.convergence_bounds.max_entropy_fp + 1) as i64;
        recompute_bundle_hashes(&mut out_of_range_entropy);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(
                &out_of_range_entropy,
                policy.policy_ceiling,
                policy.max_grad_norm_fp,
                Some(trusted),
            ),
            Err(RsiEvidenceError::ConvergenceViolation { step: 3, .. })
        ));

        // entropy_e6 negativo
        let mut negative_entropy = base.clone();
        negative_entropy.steps[3].payload.entropy_e6 = -1;
        recompute_bundle_hashes(&mut negative_entropy);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(
                &negative_entropy,
                policy.policy_ceiling,
                policy.max_grad_norm_fp,
                Some(trusted),
            ),
            Err(RsiEvidenceError::ConvergenceViolation { step: 4, .. })
        ));

        // grad_norm_e6 negativo
        let mut negative_grad = base;
        negative_grad.steps[4].payload.grad_norm_e6 = -1;
        recompute_bundle_hashes(&mut negative_grad);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(
                &negative_grad,
                policy.policy_ceiling,
                policy.max_grad_norm_fp,
                Some(trusted),
            ),
            Err(RsiEvidenceError::ConvergenceViolation { step: 5, .. })
        ));
    }
}
