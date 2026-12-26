//! Adversarial tests for the pinned-VK / public-input-bound Groth16 verifier.
//!
//! These tests target the fixed verifier only: every valid proof is verified
//! with a trusted VK supplied out of band, never with a VK embedded in the
//! proof blob.

#![cfg(feature = "groth16")]

use smp_zk_proofs::{
    prove_location_groth16_with_vk, prove_training_groth16_with_vk, verify_location_groth16,
    verify_training_groth16, BoundingBox, LocationPrivateWitness, LocationPublicInputs,
    ProofScheme, ProvingContext, TrainingPrivateWitness, TrainingPublicInputs,
};

fn ctx() -> ProvingContext {
    // Test-only deterministic key; production key generation must use an RNG.
    ProvingContext::from_seed([0x42; 32])
}

fn location_inputs() -> (LocationPublicInputs, LocationPrivateWitness) {
    let bbox = BoundingBox {
        x_min: 0,
        x_max: 1000,
        y_min: 0,
        y_max: 1000,
    };
    let witness = LocationPrivateWitness {
        x: 123,
        y: 456,
        blinding: [0x11; 32],
    };
    let public_inputs = LocationPublicInputs::from_witness(bbox, &witness).unwrap();
    (public_inputs, witness)
}

fn training_inputs() -> (TrainingPublicInputs, TrainingPrivateWitness) {
    let witness = TrainingPrivateWitness {
        steps_completed: 1000,
        observed_loss_milli: 5000,
        weight_update_digest: [0x22; 32],
        blinding: [0x33; 32],
    };
    let public_inputs =
        TrainingPublicInputs::from_witness(1000, 10_000, [0x44; 32], &witness).unwrap();
    (public_inputs, witness)
}

#[test]
fn valid_proof_with_trusted_vk_and_matching_commitment_passes() {
    let (public_inputs, witness) = location_inputs();
    let (proof, vk) =
        prove_location_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    assert_eq!(proof.scheme, ProofScheme::Groth16V1);
    assert!(verify_location_groth16(&vk, &public_inputs, &proof).is_ok());
}

#[test]
fn prover_supplied_embedded_vk_is_rejected() {
    let (public_inputs, witness) = location_inputs();
    let (proof, vk) =
        prove_location_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    // Legacy blob layout: 4-byte VK length || VK || proof. The fixed parser
    // must reject it even when the embedded VK happens to equal the pinned VK.
    let mut legacy = Vec::new();
    legacy.extend_from_slice(&(vk.len() as u32).to_le_bytes());
    legacy.extend_from_slice(&vk);
    legacy.extend_from_slice(proof.backend_proof.as_deref().unwrap());

    let mut tampered = proof.clone();
    tampered.backend_proof = Some(legacy);
    let err = verify_location_groth16(&vk, &public_inputs, &tampered)
        .expect_err("embedded VK blob must be rejected");
    assert!(
        err.to_string().contains("legacy proof blob") || err.to_string().contains("pinned-VK"),
        "unexpected error: {err}"
    );
}

#[test]
fn prover_supplied_embedded_training_vk_is_rejected() {
    let (public_inputs, witness) = training_inputs();
    let (proof, vk) =
        prove_training_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    let mut legacy = Vec::new();
    legacy.extend_from_slice(&(vk.len() as u32).to_le_bytes());
    legacy.extend_from_slice(&vk);
    legacy.extend_from_slice(proof.backend_proof.as_deref().unwrap());

    let mut tampered = proof.clone();
    tampered.backend_proof = Some(legacy);
    assert!(verify_training_groth16(&vk, &public_inputs, &tampered).is_err());
}

#[test]
fn wrong_pinned_vk_fails() {
    let (public_inputs, witness) = location_inputs();
    let (proof, vk) =
        prove_location_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    // A different trusted key: the proof must not verify under it.
    let (other_proof, other_vk) = prove_location_groth16_with_vk(&ctx(), &public_inputs, &witness)
        .expect("second proof generation");
    assert_ne!(vk, other_vk);
    assert!(verify_location_groth16(&other_vk, &public_inputs, &proof).is_err());

    // Sanity: the proof under its own VK still passes.
    assert!(verify_location_groth16(&vk, &public_inputs, &proof).is_ok());
    assert!(verify_location_groth16(&other_vk, &public_inputs, &other_proof).is_ok());
}

#[test]
fn wrong_commitment_public_inputs_fail() {
    let (public_inputs, witness) = location_inputs();
    let (proof, vk) =
        prove_location_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    // Same bounding box, different commitment: a proof for one commitment
    // must not replay under another commitment.
    let other_commitment = [0xee; 32];
    let mismatched = LocationPublicInputs {
        bounding_box: public_inputs.bounding_box,
        coordinate_commitment: other_commitment,
    };
    let err = verify_location_groth16(&vk, &mismatched, &proof)
        .expect_err("proof with a different commitment must fail");
    assert!(
        err.to_string().contains("statement digest mismatch")
            || err.to_string().contains("proof did not verify"),
        "unexpected error: {err}"
    );
}

#[test]
fn tampered_statement_digest_fails() {
    let (public_inputs, witness) = location_inputs();
    let (proof, vk) =
        prove_location_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    let mut tampered = proof.clone();
    tampered.statement_digest[0] ^= 0x01;
    assert!(verify_location_groth16(&vk, &public_inputs, &tampered).is_err());
}

#[test]
fn tampered_constraint_digest_fails() {
    let (public_inputs, witness) = location_inputs();
    let (proof, vk) =
        prove_location_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    let mut tampered = proof.clone();
    tampered.constraint_digest[0] ^= 0x01;
    assert!(verify_location_groth16(&vk, &public_inputs, &tampered).is_err());
}

#[test]
fn tampered_backend_proof_bytes_fail() {
    let (public_inputs, witness) = location_inputs();
    let (proof, vk) =
        prove_location_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    let mut tampered = proof.clone();
    let mut blob = tampered.backend_proof.unwrap();
    blob[4] ^= 0x01;
    tampered.backend_proof = Some(blob);
    assert!(verify_location_groth16(&vk, &public_inputs, &tampered).is_err());
}

#[test]
fn wrong_training_commitment_public_inputs_fail() {
    let (public_inputs, witness) = training_inputs();
    let (proof, vk) =
        prove_training_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    // Change the update commitment while keeping the same step/loss bounds.
    let mismatched = TrainingPublicInputs {
        expected_steps: public_inputs.expected_steps,
        max_loss_milli: public_inputs.max_loss_milli,
        base_model_digest: public_inputs.base_model_digest,
        update_commitment: [0xff; 32],
    };
    assert!(verify_training_groth16(&vk, &mismatched, &proof).is_err());

    // Change the base-model digest as well.
    let base_mismatch = TrainingPublicInputs {
        expected_steps: public_inputs.expected_steps,
        max_loss_milli: public_inputs.max_loss_milli,
        base_model_digest: [0xaa; 32],
        update_commitment: public_inputs.update_commitment,
    };
    assert!(verify_training_groth16(&vk, &base_mismatch, &proof).is_err());
}

#[test]
fn generic_verifier_refuses_groth16_without_pinned_vk() {
    let (public_inputs, witness) = location_inputs();
    let (proof, _vk) =
        prove_location_groth16_with_vk(&ctx(), &public_inputs, &witness).expect("proof generation");

    // The generic verifier takes only the Ed25519 development-key context; it
    // must not fall back to accepting a Groth16 envelope.
    let generic_key = ctx().verification_key();
    assert!(smp_zk_proofs::verify_location_proof(&generic_key, &public_inputs, &proof).is_err());
}
