//! R1CS circuits for arkworks/Groth16 integration (compiled under `groth16`).

use ark_bn254::Fr;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

/// R1CS circuit that enforces private x/y lie inside the public bounding box.
///
/// The public commitment limbs are included as public inputs so the proof is
/// bound to the commitment; the current circuit does not yet re-hash the
/// witness (see the known limitation above).
#[derive(Clone)]
pub struct LocationR1CS {
    /// Private x coordinate (witness).
    pub x: u32,
    /// Private y coordinate (witness).
    pub y: u32,
    /// Minimum x bound (public input).
    pub x_min: u32,
    /// Maximum x bound (public input).
    pub x_max: u32,
    /// Minimum y bound (public input).
    pub y_min: u32,
    /// Maximum y bound (public input).
    pub y_max: u32,
    /// Little-endian limbs of the public coordinate commitment. These are
    /// public inputs even though the current R1CS does not yet re-hash the
    /// witness; binding them prevents cross-commitment replay.
    pub commitment_limbs: [u64; 4],
}

/// Split a 32-byte commitment/digest into four little-endian u64 public-input
/// limbs. The limbs are bound into the Groth16 public input vector so a proof
/// for one commitment cannot be replayed with another commitment; the full
/// preimage check remains a documented follow-up.
pub fn digest_limbs(value: [u8; 32]) -> [u64; 4] {
    let mut limbs = [0_u64; 4];
    for (idx, limb) in limbs.iter_mut().enumerate() {
        let start = idx * 8;
        let bytes: [u8; 8] = value[start..start + 8].try_into().expect("8-byte limb");
        *limb = u64::from_le_bytes(bytes);
    }
    limbs
}

impl ConstraintSynthesizer<Fr> for LocationR1CS {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let x_var = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(self.x)))?;
        let y_var = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(self.y)))?;

        let x_min_var = FpVar::<Fr>::new_input(cs.clone(), || Ok(Fr::from(self.x_min)))?;
        let x_max_var = FpVar::<Fr>::new_input(cs.clone(), || Ok(Fr::from(self.x_max)))?;
        let y_min_var = FpVar::<Fr>::new_input(cs.clone(), || Ok(Fr::from(self.y_min)))?;
        let y_max_var = FpVar::<Fr>::new_input(cs.clone(), || Ok(Fr::from(self.y_max)))?;
        let mut commitment_limbs_vec = Vec::with_capacity(4);
        for idx in 0..4 {
            commitment_limbs_vec.push(FpVar::<Fr>::new_input(cs.clone(), || {
                Ok(Fr::from(self.commitment_limbs[idx]))
            })?);
        }
        let commitment_limbs: [FpVar<Fr>; 4] = commitment_limbs_vec
            .try_into()
            .expect("four commitment limbs");
        // The limbs are public inputs; the current circuit does not yet re-hash
        // the witness. They are still bound into the proof statement.
        let _ = commitment_limbs;

        // Use comparison gadgets. `is_cmp` yields booleans which we combine to
        // allow equality (>= and <=).
        let gt_x_min = x_var.is_cmp(&x_min_var, core::cmp::Ordering::Greater, true)?;
        let eq_x_min = x_var.is_eq(&x_min_var)?;
        let ge_x_min = Boolean::kary_or(&[gt_x_min, eq_x_min])?;
        ge_x_min.enforce_equal(&Boolean::TRUE)?;

        let lt_x_max = x_var.is_cmp(&x_max_var, core::cmp::Ordering::Less, true)?;
        let eq_x_max = x_var.is_eq(&x_max_var)?;
        let le_x_max = Boolean::kary_or(&[lt_x_max, eq_x_max])?;
        le_x_max.enforce_equal(&Boolean::TRUE)?;

        let gt_y_min = y_var.is_cmp(&y_min_var, core::cmp::Ordering::Greater, true)?;
        let eq_y_min = y_var.is_eq(&y_min_var)?;
        let ge_y_min = Boolean::kary_or(&[gt_y_min, eq_y_min])?;
        ge_y_min.enforce_equal(&Boolean::TRUE)?;

        let lt_y_max = y_var.is_cmp(&y_max_var, core::cmp::Ordering::Less, true)?;
        let eq_y_max = y_var.is_eq(&y_max_var)?;
        let le_y_max = Boolean::kary_or(&[lt_y_max, eq_y_max])?;
        le_y_max.enforce_equal(&Boolean::TRUE)?;

        Ok(())
    }
}
