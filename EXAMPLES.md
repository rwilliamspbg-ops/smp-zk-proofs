# smp-zk-proofs Examples

This guide provides examples of how to use the `smp-zk-proofs` library for verifiable location and ML training claims.

## Location Verification Proof

Prove that a coordinate `(x, y)` lies within a public bounding box without revealing the exact coordinates.

```rust
use smp_zk_proofs::{
    BoundingBox, LocationCircuit, LocationPrivateWitness, LocationPublicInputs,
    ProvingContext, Circuit, prove_location, verify_location_proof
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Proving context with a seed (use secure RNG in production)
    let context = ProvingContext::from_seed([21u8; 32]);

    // Public bounding box
    let bounding_box = BoundingBox {
        x_min: 0,
        x_max: 1000,
        y_min: 0,
        y_max: 1000,
    };
    
    // Private witness: actual coordinates and blinding factor
    let private_witness = LocationPrivateWitness {
        x: 500,  // Secret coordinate
        y: 500,  // Secret coordinate
        blinding: [42u8; 32],  // Random blinding factor
    };
    
    // Create public inputs from witness
    let public_inputs = LocationPublicInputs::from_witness(
        bounding_box,
        &private_witness,
    )?;
    
    // Generate a development proof (signed transcript)
    let proof = prove_location(&context, &public_inputs, &private_witness)?;
    
    // Verify the proof
    verify_location_proof(&context.verification_key(), &public_inputs, &proof)?;
    
    println!("✓ Location proof verified successfully!");
    Ok(())
}
```

## Training Verification Proof

Prove that a model was trained for the expected number of steps with acceptable loss.

```rust
use smp_zk_proofs::{
    TrainingPrivateWitness, TrainingPublicInputs, ProvingContext,
    prove_training, verify_training_proof
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let context = ProvingContext::from_seed([22u8; 32]);

    // Public parameters
    let expected_steps = 1000;
    let max_loss_milli = 10000;  // 10.0 loss
    let base_model_digest = [1u8; 32];
    
    // Private witness
    let private_witness = TrainingPrivateWitness {
        steps_completed: 1000,
        observed_loss_milli: 5000,  // 5.0 actual loss
        weight_update_digest: [2u8; 32],
        blinding: [13u8; 32],
    };
    
    // Create public inputs
    let public_inputs = TrainingPublicInputs::from_witness(
        expected_steps,
        max_loss_milli,
        base_model_digest,
        &private_witness,
    )?;
    
    // Generate proof
    let proof = prove_training(&context, &public_inputs, &private_witness)?;
    
    // Verify proof
    verify_training_proof(&context.verification_key(), &public_inputs, &proof)?;
    
    println!("✓ Training proof verified successfully!");
    Ok(())
}
```

## Using Groth16 Backend

Generate and verify succinct proofs using the Groth16 backend (requires `groth16` feature). Proofs are VK-free: use `prove_location_groth16_with_vk` to get the proof envelope and the VK to pin, then verify with that trusted VK.

```rust
// Add to Cargo.toml:
// [dependencies]
// smp-zk-proofs = { version = "0.1", features = ["groth16"] }

use smp_zk_proofs::{
    BoundingBox, LocationPrivateWitness, LocationPublicInputs,
    ProvingContext, prove_location_groth16_with_vk, verify_location_groth16,
    generate_deterministic_blinding_factor,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let blinding = generate_deterministic_blinding_factor([25u8; 32]);
    let context = ProvingContext::from_seed([25u8; 32]);
    let bounding_box = BoundingBox { x_min: 0, x_max: 100, y_min: 0, y_max: 100 };
    let witness = LocationPrivateWitness { x: 50, y: 50, blinding };

    let public_inputs = LocationPublicInputs::from_witness(bounding_box, &witness)?;

    // Returns the proof envelope and the VK to register/pin out of band.
    let (proof, pinned_vk) = prove_location_groth16_with_vk(&context, &public_inputs, &witness)?;

    // Verify with the pinned VK, not a VK embedded in the proof.
    verify_location_groth16(&pinned_vk, &public_inputs, &proof)?;

    println!("✓ Groth16 proof verified!");
    Ok(())
}
```

## Running Examples

```bash
# Run basic example
cargo run --example simple_location_proof

# Run the Groth16 tests (the checked-in example uses the default backend;
# the Groth16 flow above is a self-contained snippet)
cargo test --features groth16

# Run all tests
cargo test --features groth16
```
