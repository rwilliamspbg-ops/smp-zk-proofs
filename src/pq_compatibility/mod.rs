//! Post-Quantum Cryptography Compatibility Module
//!
//! This module provides the framework for future post-quantum cryptography (PQC)
//! integration.

/// Status of the post-quantum backend implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostQuantumBackendStatus {
    /// Backend is reserved for future implementation.
    Reserved,
    /// Backend is planned but not yet implemented.
    Planned,
    /// Backend is ready for production use.
    Ready,
}

/// Descriptor providing metadata about a post-quantum backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostQuantumBackendDescriptor {
    /// Human-readable name of the backend.
    pub name: &'static str,
    /// Current implementation status.
    pub status: PostQuantumBackendStatus,
    /// Additional notes about the backend.
    pub notes: &'static str,
    /// Steps required for migration to this backend.
    pub migration_steps: &'static [&'static str],
}

/// Core trait that all post-quantum backends must implement.
pub trait PostQuantumBackend {
    /// Returns the descriptor for this backend.
    fn descriptor(&self) -> PostQuantumBackendDescriptor;
}

/// Type identifier for different PQC backend algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqcBackendType {
    /// Lattice-based cryptography.
    Lattice,
    /// Hash-based cryptography.
    Hash,
    /// Code-based cryptography.
    Code,
}

impl PqcBackendType {
    /// Check if this backend is production-ready.
    pub fn is_production_ready(&self) -> bool {
        false
    }
}

/// Configuration for PQC operations.
#[derive(Debug, Clone)]
pub struct PqcConfig {
    /// The backend type to use.
    pub backend_type: PqcBackendType,
    /// Target security level in bits (e.g., 128, 192, 256).
    pub security_level_bits: u32,
}

impl PqcConfig {
    /// Create a new PQC configuration.
    pub fn new(backend_type: PqcBackendType, security_level_bits: u32) -> Self {
        Self {
            backend_type,
            security_level_bits,
        }
    }

    /// Validate the configuration.
    pub fn validate(&self) -> Result<(), PqcError> {
        if self.security_level_bits < 128 {
            return Err(PqcError::InsufficientSecurityLevel(
                self.security_level_bits,
            ));
        }

        if !self.backend_type.is_production_ready() && !cfg!(test) {
            return Err(PqcError::BackendNotReady(self.backend_type));
        }

        Ok(())
    }
}

/// Error types for PQC operations.
#[derive(Debug, Clone, thiserror::Error)]
pub enum PqcError {
    /// The security level is below the required minimum (128 bits).
    #[error("Insufficient security level: {0} bits (minimum 128)")]
    InsufficientSecurityLevel(u32),

    /// The requested backend type is not ready for production use.
    #[error("Backend {0:?} is not ready for production use")]
    BackendNotReady(PqcBackendType),

    /// Proof generation failed.
    #[error("Proof generation failed: {0}")]
    ProofGenerationFailed(String),

    /// Proof verification failed.
    #[error("Proof verification failed: {0}")]
    VerificationFailed(String),
}

/// Result type for PQC operations.
pub type PqcResult<T> = Result<T, PqcError>;
