//! R1CS circuits for arkworks/Groth16 integration (compiled under `groth16`).

use ark_bn254::Fr;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef};
use ark_relations::utils::error::SynthesisError;

/// R1CS circuit that enforces `x_min <= x <= x_max` and `y_min <= y <= y_max`.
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
}

impl ConstraintSynthesizer<Fr> for LocationR1CS {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let x_var = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(self.x)))?;
        let y_var = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(self.y)))?;

        let x_min_var = FpVar::<Fr>::new_input(cs.clone(), || Ok(Fr::from(self.x_min)))?;
        let x_max_var = FpVar::<Fr>::new_input(cs.clone(), || Ok(Fr::from(self.x_max)))?;
        let y_min_var = FpVar::<Fr>::new_input(cs.clone(), || Ok(Fr::from(self.y_min)))?;
        let y_max_var = FpVar::<Fr>::new_input(cs.clone(), || Ok(Fr::from(self.y_max)))?;

        // x >= x_min
        x_var.enforce_cmp(&x_min_var, core::cmp::Ordering::Greater, true)?;
        // x <= x_max
        x_var.enforce_cmp(&x_max_var, core::cmp::Ordering::Less, true)?;
        // y >= y_min
        y_var.enforce_cmp(&y_min_var, core::cmp::Ordering::Greater, true)?;
        // y <= y_max
        y_var.enforce_cmp(&y_max_var, core::cmp::Ordering::Less, true)?;

        Ok(())
    }
}
