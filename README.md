# smp-zk-proofs

[![ci](https://github.com/rwilliamspbg-ops/smp-zk-proofs/actions/workflows/ci.yml/badge.svg)](https://github.com/rwilliamspbg-ops/smp-zk-proofs/actions/workflows/ci.yml)

`smp-zk-proofs` is a Rust library for verifiable aggregation ledgers in distributed spatial networks. It provides a clean crate layout, deterministic proof-generation and verification flows, serialization helpers, runnable examples, and benchmark hooks so the repository can evolve toward Halo2/arkworks-backed zero-knowledge proofs without changing its public module boundaries.

## Security status (2026-12-25)

- **The default backend is Ed25519 attestation, not zero-knowledge.** The development signed-transcript scheme signs a transcript; it does not hide witnesses and provides no ZK soundness claim.
- Groth16 is opt-in (`--features groth16`). Since the pinned-VK fix, the Groth16 verifier requires a trusted verification key supplied out of band: proof blobs are VK-free, prover-supplied/embedded VKs are rejected, and coordinate/training commitments and digests are bound into the Groth16 public inputs so a proof for one commitment cannot be replayed with another.
- **Known limitation / no soundness claim yet:** the Groth16 R1CS currently binds the commitment limbs as public inputs but does not re-hash the witness to check commitment preimage. Public-input binding prevents cross-commitment replay; it does not by itself prove that a witness matches the stated commitment. No Groth16 soundness claim is made until that preimage check (or an equivalent hash gadget) lands and independent review passes.

Prerequisites: Rust 1.91 or newer (edition 2024).

## What is being proven?

The repository currently models two proving statements:

- **Location proof**: a node knows secret coordinates `(x, y)` whose commitment lies inside a public bounding box.
- **Training proof**: a node knows a committed local weight update whose step count matches a public training schedule and whose observed loss stays below a public threshold.

The current backend is a **development signed-transcript backend**. It validates circuit constraints locally, commits to the public statement, and signs the resulting transcript for downstream verification. This keeps the code paths, serialization, and examples stable while a full Halo2/arkworks proving backend is integrated.

## Repository layout

```text
smp-zk-proofs/
├── benches/
│   └── proof_benchmarks.rs
├── examples/
│   ├── simple_location_proof.rs
│   └── weight_aggregation_proof.rs
├── src/
│   ├── constraints/
│   │   ├── location_circuit.rs
│   │   ├── mod.rs
│   │   └── training_circuit.rs
│   ├── pq_compatibility/
│   │   └── mod.rs
│   ├── proofs/
│   │   ├── generator.rs
│   │   ├── mod.rs
│   │   ├── types.rs
│   │   └── verifier.rs
│   ├── error.rs
│   ├── lib.rs
│   └── utils/
│       └── mod.rs
├── tests/
│   └── end_to_end.rs
└── Cargo.toml
```

## Public inputs and proof objects

### Location proof inputs

- `BoundingBox { x_min, x_max, y_min, y_max }`
- `LocationPublicInputs { bounding_box, coordinate_commitment }`
- `LocationPrivateWitness { x, y, blinding }`

### Training proof inputs

- `TrainingPublicInputs { expected_steps, max_loss_milli, base_model_digest, update_commitment }`
- `TrainingPrivateWitness { steps_completed, observed_loss_milli, weight_update_digest, blinding }`

### Proof object

```text
pub struct Proof {
    pub circuit: CircuitKind,
    pub scheme: ProofScheme,
    pub statement_digest: [u8; 32],
    pub constraint_digest: [u8; 32],
    pub signature: Vec<u8>,
}
```

Proofs, verification keys, and public inputs support deterministic `bincode` serialization through `to_bytes()` and `from_bytes()` helpers.

## Computational complexity

For the current development backend:

- `prove_location` / `prove_training`: **O(1)** hashing + Ed25519 signing over small transcripts.
- `verify_location_proof` / `verify_training_proof`: **O(1)** hashing + Ed25519 signature verification.

The benchmark harness in `benches/proof_benchmarks.rs` is ready to track latency as the backend evolves.

## Usage

### Location proof

```rust
use smp_zk_proofs::{
    BoundingBox, LocationPrivateWitness, LocationPublicInputs, ProvingContext,
    prove_location, verify_location_proof,
};

let context = ProvingContext::from_seed([7_u8; 32]);
let witness = LocationPrivateWitness {
    x: 41,
    y: 12,
    blinding: [3_u8; 32],
};
let public_inputs = LocationPublicInputs::from_witness(
    BoundingBox {
        x_min: 0,
        x_max: 100,
        y_min: 0,
        y_max: 50,
    },
    &witness,
)?;

let proof = prove_location(&context, &public_inputs, &witness)?;
verify_location_proof(&context.verification_key(), &public_inputs, &proof)?;
# Ok::<(), smp_zk_proofs::ZkProofError>(())
```

### Training proof

```rust
use smp_zk_proofs::{
    ProvingContext, TrainingPrivateWitness, TrainingPublicInputs, prove_training,
    verify_training_proof,
};

let context = ProvingContext::from_seed([9_u8; 32]);
let witness = TrainingPrivateWitness {
    steps_completed: 8,
    observed_loss_milli: 275,
    weight_update_digest: [5_u8; 32],
    blinding: [1_u8; 32],
};
let public_inputs = TrainingPublicInputs::from_witness(8, 300, [2_u8; 32], &witness)?;

let proof = prove_training(&context, &public_inputs, &witness)?;
verify_training_proof(&context.verification_key(), &public_inputs, &proof)?;
# Ok::<(), smp_zk_proofs::ZkProofError>(())
```

Both proof flows also support deterministic `bincode` round-tripping through `to_bytes()` and `from_bytes()`.

## Examples

Run the examples with Cargo:

```bash
cargo run --example simple_location_proof
cargo run --example weight_aggregation_proof
```

## Post-quantum placeholder

`src/pq_compatibility/` reserves a backend-neutral extension point so a future lattice- or hash-based proving system can be slotted in without rewriting the circuit-facing API.

The current placeholder backend advertises a structured migration path: keep the public circuit API stable, add a concrete post-quantum backend behind the generator and verifier facades, and lock the transition down with compatibility tests before switching callers over.

## Release Process

1. Run `cargo fmt --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, and `cargo test --all-targets --locked`.
2. Verify `cargo test --doc --locked`, `cargo build --examples --locked`, and `cargo build --benches --locked`.
3. Update `CHANGELOG.md` with the release summary.
4. Publish the release tag from a clean working tree.
