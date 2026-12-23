//! Offline Capture → Compile → Prove → Swap controller contracts.
//!
//! Proof values in this module are synthetic test inputs. They are not signatures, live native
//! acceptance, production authorization, or payload/clearance claims.

use crate::execution_package::{
    Compatibility, Digest, ExecutionIdentity, GenerationKey, GenerationRegistry,
    NativeExecutionPackage, NativeSupport, PackageValidationError, PreparedPackage, RegistryError,
    RollbackReadiness, SemanticGap,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProofGate {
    Schema,
    SourceIdentity,
    SemanticCoverage,
    NativeIsolation,
    RollbackReadiness,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofStatus {
    Pass,
    Fail,
    NotRun,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AttemptId {
    pub recovery_family: String,
    pub attempt_digest: Digest,
}

#[derive(Clone, Debug)]
pub struct CaptureBundle {
    pub attempt: AttemptId,
    pub base_generation: u64,
    pub expected: ExecutionIdentity,
    pub observed: ExecutionIdentity,
    pub complete: bool,
    pub static_fallback_used: bool,
}

#[derive(Clone, Debug)]
pub struct ProofBundle {
    pub attempt: AttemptId,
    pub base_generation: u64,
    pub package_id: Digest,
    pub compatibility: Compatibility,
    pub identity: ExecutionIdentity,
    pub gates: BTreeMap<ProofGate, ProofStatus>,
    pub static_fallback_used: bool,
}

#[derive(Clone, Debug)]
pub struct RecoveryPolicy {
    pub max_attempts: u32,
    pub required_gates: BTreeSet<ProofGate>,
    pub support: NativeSupport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryPhase {
    Active,
    DriftSuspected,
    Capturing,
    Compiling,
    Proving,
    ReadyToSwap,
    Quarantined,
    SafeHalt,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControllerError {
    InvalidPolicy,
    InvalidTransition,
    DuplicateAttempt,
    AttemptBudgetExhausted,
    AttemptMismatch,
    StaleGeneration {
        expected: u64,
        actual: u64,
    },
    IncompleteCapture,
    StaticFallbackForbidden,
    QuarantinedPackage,
    IncompleteProof {
        gate: ProofGate,
        status: Option<ProofStatus>,
    },
    ProofGateSetMismatch,
    ProofIdentityMismatch,
    Package(PackageValidationError),
    Registry(RegistryError),
}

impl fmt::Display for ControllerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for ControllerError {}

impl From<RegistryError> for ControllerError {
    fn from(value: RegistryError) -> Self {
        Self::Registry(value)
    }
}

#[derive(Clone, Debug)]
pub struct RecoveryController {
    registry: GenerationRegistry,
    policy: RecoveryPolicy,
    phase: RecoveryPhase,
    attempts: BTreeMap<String, u32>,
    seen_attempts: BTreeSet<AttemptId>,
    current_attempt: Option<AttemptId>,
    capture: Option<CaptureBundle>,
    candidate: Option<PreparedPackage>,
    gap: Option<SemanticGap>,
}

impl RecoveryController {
    pub fn new(
        registry: GenerationRegistry,
        policy: RecoveryPolicy,
    ) -> Result<Self, ControllerError> {
        if policy.max_attempts == 0 || policy.required_gates.is_empty() {
            return Err(ControllerError::InvalidPolicy);
        }
        Ok(Self {
            registry,
            policy,
            phase: RecoveryPhase::Active,
            attempts: BTreeMap::new(),
            seen_attempts: BTreeSet::new(),
            current_attempt: None,
            capture: None,
            candidate: None,
            gap: None,
        })
    }

    pub fn phase(&self) -> RecoveryPhase {
        self.phase
    }

    pub fn registry(&self) -> &GenerationRegistry {
        &self.registry
    }

    pub fn registry_mut(&mut self) -> &mut GenerationRegistry {
        &mut self.registry
    }

    pub fn attempts_used(&self, family: &str) -> u32 {
        self.attempts.get(family).copied().unwrap_or(0)
    }

    pub fn semantic_gap(&self) -> Option<&SemanticGap> {
        self.gap.as_ref()
    }

    pub fn is_quarantined(&self, package_id: &Digest) -> bool {
        self.registry.is_quarantined(package_id)
    }

    pub fn detect_drift(&mut self, gap: SemanticGap) -> Result<(), ControllerError> {
        self.require_phase(&[RecoveryPhase::Active, RecoveryPhase::Quarantined])?;
        self.current_attempt = None;
        self.capture = None;
        self.candidate = None;
        self.gap = Some(gap);
        self.phase = RecoveryPhase::DriftSuspected;
        Ok(())
    }

    pub fn begin_capture(&mut self, attempt: AttemptId) -> Result<(), ControllerError> {
        if self.seen_attempts.contains(&attempt) {
            return Err(ControllerError::DuplicateAttempt);
        }
        self.require_phase(&[RecoveryPhase::DriftSuspected])?;
        let used = self.attempts_used(&attempt.recovery_family);
        if used >= self.policy.max_attempts {
            self.phase = RecoveryPhase::Quarantined;
            return Err(ControllerError::AttemptBudgetExhausted);
        }
        self.attempts
            .insert(attempt.recovery_family.clone(), used + 1);
        self.seen_attempts.insert(attempt.clone());
        self.current_attempt = Some(attempt);
        self.capture = None;
        self.candidate = None;
        self.phase = RecoveryPhase::Capturing;
        Ok(())
    }

    pub fn complete_capture(&mut self, capture: CaptureBundle) -> Result<(), ControllerError> {
        self.require_phase(&[RecoveryPhase::Capturing])?;
        if self.current_attempt.as_ref() != Some(&capture.attempt) {
            self.phase = RecoveryPhase::Quarantined;
            return Err(ControllerError::AttemptMismatch);
        }
        let actual = self.registry.active().key().generation_id;
        if capture.base_generation != actual {
            self.phase = RecoveryPhase::Quarantined;
            return Err(ControllerError::StaleGeneration {
                expected: capture.base_generation,
                actual,
            });
        }
        if !capture.complete {
            self.phase = RecoveryPhase::Quarantined;
            return Err(ControllerError::IncompleteCapture);
        }
        if capture.static_fallback_used {
            self.phase = RecoveryPhase::Quarantined;
            return Err(ControllerError::StaticFallbackForbidden);
        }
        self.capture = Some(capture);
        self.phase = RecoveryPhase::Compiling;
        Ok(())
    }

    pub fn compile_candidate(
        &mut self,
        package: NativeExecutionPackage,
    ) -> Result<(), ControllerError> {
        self.require_phase(&[RecoveryPhase::Compiling])?;
        let package_id = package.package_id.clone();
        if self.registry.is_quarantined(&package_id) {
            self.phase = RecoveryPhase::Quarantined;
            return Err(ControllerError::QuarantinedPackage);
        }
        let capture = self
            .capture
            .as_ref()
            .ok_or(ControllerError::InvalidTransition)?;
        match PreparedPackage::new(
            package,
            &capture.expected,
            &capture.observed,
            &self.policy.support,
        ) {
            Ok(prepared) => {
                self.candidate = Some(prepared);
                self.phase = RecoveryPhase::Proving;
                Ok(())
            }
            Err(error) => {
                self.reject_candidate(package_id);
                Err(ControllerError::Package(error))
            }
        }
    }

    pub fn prove(&mut self, proof: ProofBundle) -> Result<(), ControllerError> {
        self.require_phase(&[RecoveryPhase::Proving])?;
        let candidate = self
            .candidate
            .clone()
            .ok_or(ControllerError::InvalidTransition)?;
        let package_id = candidate.package().package_id.clone();
        let result = self.check_proof(candidate, &proof);
        if let Err(error) = result {
            self.reject_candidate(package_id);
            return Err(error);
        }
        self.phase = RecoveryPhase::ReadyToSwap;
        Ok(())
    }

    pub fn swap(
        &mut self,
        expected_generation: u64,
        expected_lease_epoch: u64,
        release_sequence: u64,
        rollback: RollbackReadiness,
    ) -> Result<GenerationKey, ControllerError> {
        self.require_phase(&[RecoveryPhase::ReadyToSwap])?;
        let candidate = self
            .candidate
            .clone()
            .ok_or(ControllerError::InvalidTransition)?;
        let package_id = candidate.package().package_id.clone();
        match self.registry.swap(
            candidate,
            expected_generation,
            expected_lease_epoch,
            release_sequence,
            rollback,
        ) {
            Ok(key) => {
                self.clear_transaction();
                self.phase = RecoveryPhase::Active;
                Ok(key)
            }
            Err(error) => {
                self.reject_candidate(package_id);
                Err(error.into())
            }
        }
    }

    pub fn rollback(
        &mut self,
        expected_generation: u64,
        expected_lease_epoch: u64,
        release_sequence: u64,
        rollback: RollbackReadiness,
    ) -> Result<GenerationKey, ControllerError> {
        self.require_phase(&[RecoveryPhase::Active])?;
        match self.registry.rollback(
            expected_generation,
            expected_lease_epoch,
            release_sequence,
            rollback,
        ) {
            Ok(key) => {
                self.clear_transaction();
                self.phase = RecoveryPhase::Active;
                Ok(key)
            }
            Err(error) => {
                self.phase = RecoveryPhase::SafeHalt;
                Err(error.into())
            }
        }
    }

    fn require_phase(&self, allowed: &[RecoveryPhase]) -> Result<(), ControllerError> {
        if allowed.contains(&self.phase) {
            Ok(())
        } else {
            Err(ControllerError::InvalidTransition)
        }
    }

    fn check_proof(
        &self,
        candidate: PreparedPackage,
        proof: &ProofBundle,
    ) -> Result<(), ControllerError> {
        if proof.static_fallback_used {
            return Err(ControllerError::StaticFallbackForbidden);
        }
        if self.current_attempt.as_ref() != Some(&proof.attempt) {
            return Err(ControllerError::AttemptMismatch);
        }
        let actual = self.registry.active().key().generation_id;
        if proof.base_generation != actual {
            return Err(ControllerError::StaleGeneration {
                expected: proof.base_generation,
                actual,
            });
        }
        if proof.package_id != candidate.package().package_id
            || proof.compatibility != candidate.package().compatibility
            || proof.identity != *candidate.identity()
        {
            return Err(ControllerError::ProofIdentityMismatch);
        }
        for gate in &self.policy.required_gates {
            match proof.gates.get(gate) {
                Some(ProofStatus::Pass) => {}
                status => {
                    return Err(ControllerError::IncompleteProof {
                        gate: *gate,
                        status: status.copied(),
                    });
                }
            }
        }
        if proof
            .gates
            .keys()
            .any(|gate| !self.policy.required_gates.contains(gate))
        {
            return Err(ControllerError::ProofGateSetMismatch);
        }
        Ok(())
    }

    fn reject_candidate(&mut self, package_id: Digest) {
        self.registry.quarantine_package(package_id);
        self.candidate = None;
        self.phase = RecoveryPhase::Quarantined;
    }

    fn clear_transaction(&mut self) {
        self.current_attempt = None;
        self.capture = None;
        self.candidate = None;
        self.gap = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_package::tests::{
        digest, identity, package, prepared, readiness, support,
    };
    use crate::execution_package::{NativeOperation, SemanticGapKind};

    fn required_gates() -> BTreeSet<ProofGate> {
        BTreeSet::from([
            ProofGate::Schema,
            ProofGate::SourceIdentity,
            ProofGate::SemanticCoverage,
            ProofGate::NativeIsolation,
            ProofGate::RollbackReadiness,
        ])
    }

    fn controller(max_attempts: u32) -> RecoveryController {
        RecoveryController::new(
            GenerationRegistry::bootstrap(prepared(), 1).unwrap(),
            RecoveryPolicy {
                max_attempts,
                required_gates: required_gates(),
                support: support(),
            },
        )
        .unwrap()
    }

    fn gap() -> SemanticGap {
        SemanticGap {
            kind: SemanticGapKind::UnsupportedOperation(NativeOperation::ReadCell),
            program_id: "initial".to_owned(),
            pc: 0,
            key: 7,
            binding: "register-cell-0".to_owned(),
            provenance: "synthetic-capture-v1".to_owned(),
        }
    }

    fn attempt(fill: char) -> AttemptId {
        AttemptId {
            recovery_family: "family-a".to_owned(),
            attempt_digest: digest(fill),
        }
    }

    fn candidate_parts() -> (NativeExecutionPackage, ExecutionIdentity) {
        let mut package = package();
        package.package_id = digest('f');
        package.profile.profile_binding_id = "profile-test-v2".to_owned();
        let mut identity = identity();
        identity.profile.binding_id = "profile-test-v2".to_owned();
        identity.profile.content_sha256 = digest('f');
        (package, identity)
    }

    fn capture(controller: &RecoveryController, attempt: AttemptId) -> CaptureBundle {
        let (_, identity) = candidate_parts();
        CaptureBundle {
            attempt,
            base_generation: controller.registry().active().key().generation_id,
            expected: identity.clone(),
            observed: identity,
            complete: true,
            static_fallback_used: false,
        }
    }

    fn proof(controller: &RecoveryController, attempt: AttemptId) -> ProofBundle {
        let (package, identity) = candidate_parts();
        ProofBundle {
            attempt,
            base_generation: controller.registry().active().key().generation_id,
            package_id: package.package_id,
            compatibility: package.compatibility,
            identity,
            gates: required_gates()
                .into_iter()
                .map(|gate| (gate, ProofStatus::Pass))
                .collect(),
            static_fallback_used: false,
        }
    }

    fn advance_to_proving(controller: &mut RecoveryController, attempt: AttemptId) {
        controller.detect_drift(gap()).unwrap();
        controller.begin_capture(attempt.clone()).unwrap();
        let capture = capture(controller, attempt);
        controller.complete_capture(capture).unwrap();
        controller.compile_candidate(candidate_parts().0).unwrap();
    }

    #[test]
    fn capture_compile_prove_swap_and_rollback_are_deterministic() {
        let mut controller = controller(3);
        let old_key = controller.registry().active().key().clone();
        let old_identity = controller.registry().active().prepared().identity().clone();
        let attempt = attempt('a');

        controller.detect_drift(gap()).unwrap();
        assert_eq!(controller.phase(), RecoveryPhase::DriftSuspected);
        controller.begin_capture(attempt.clone()).unwrap();
        assert_eq!(controller.phase(), RecoveryPhase::Capturing);
        let capture = capture(&controller, attempt.clone());
        controller.complete_capture(capture).unwrap();
        assert_eq!(controller.phase(), RecoveryPhase::Compiling);
        controller.compile_candidate(candidate_parts().0).unwrap();
        assert_eq!(controller.phase(), RecoveryPhase::Proving);
        let proof = proof(&controller, attempt);
        controller.prove(proof).unwrap();
        assert_eq!(controller.phase(), RecoveryPhase::ReadyToSwap);
        let rollback = readiness(controller.registry());
        let new_key = controller
            .swap(old_key.generation_id, 1, 2, rollback)
            .unwrap();

        assert_eq!(new_key.generation_id, old_key.generation_id + 1);
        assert_eq!(new_key.package_id, digest('f'));
        assert_eq!(controller.phase(), RecoveryPhase::Active);
        assert_eq!(controller.registry().lease_epoch(), 2);

        let rollback = RollbackReadiness {
            target_generation_id: old_key.generation_id,
            target_package_id: old_key.package_id.clone(),
            observed_identity: old_identity,
            retained_artifacts: true,
            current_proof: true,
            isolated_native_acceptance: true,
            revoked: false,
            same_unresolved_mechanism: false,
        };
        let restored = controller
            .rollback(new_key.generation_id, 2, 3, rollback)
            .unwrap();
        assert_eq!(restored.generation_id, new_key.generation_id + 1);
        assert_eq!(restored.package_id, old_key.package_id);
        assert_eq!(
            restored.profile_content_sha256,
            old_key.profile_content_sha256
        );
        assert_eq!(controller.registry().active().release_sequence(), 3);
    }

    #[test]
    fn incomplete_proof_quarantines_candidate_without_swapping() {
        let mut controller = controller(3);
        let active = controller.registry().active().key().clone();
        let attempt = attempt('a');
        advance_to_proving(&mut controller, attempt.clone());
        let mut proof = proof(&controller, attempt);
        proof.gates.remove(&ProofGate::NativeIsolation);

        assert_eq!(
            controller.prove(proof),
            Err(ControllerError::IncompleteProof {
                gate: ProofGate::NativeIsolation,
                status: None,
            })
        );
        assert_eq!(controller.phase(), RecoveryPhase::Quarantined);
        assert!(controller.is_quarantined(&digest('f')));
        assert_eq!(controller.registry().active().key(), &active);
        assert_eq!(controller.registry().lease_epoch(), 1);
    }

    #[test]
    fn duplicate_attempt_is_suppressed_without_extra_budget() {
        let mut controller = controller(3);
        let attempt = attempt('a');
        controller.detect_drift(gap()).unwrap();
        controller.begin_capture(attempt.clone()).unwrap();

        assert_eq!(
            controller.begin_capture(attempt),
            Err(ControllerError::DuplicateAttempt)
        );
        assert_eq!(controller.attempts_used("family-a"), 1);
        assert_eq!(controller.phase(), RecoveryPhase::Capturing);
    }

    #[test]
    fn failed_capture_does_not_reset_attempt_budget() {
        let mut controller = controller(1);
        let first = attempt('a');
        controller.detect_drift(gap()).unwrap();
        controller.begin_capture(first.clone()).unwrap();
        let mut capture = capture(&controller, first);
        capture.complete = false;
        assert_eq!(
            controller.complete_capture(capture),
            Err(ControllerError::IncompleteCapture)
        );
        assert_eq!(controller.phase(), RecoveryPhase::Quarantined);

        controller.detect_drift(gap()).unwrap();
        assert_eq!(
            controller.begin_capture(attempt('b')),
            Err(ControllerError::AttemptBudgetExhausted)
        );
        assert_eq!(controller.attempts_used("family-a"), 1);
    }

    #[test]
    fn unsupported_semantics_quarantine_candidate_and_keep_old_active() {
        let mut controller = controller(3);
        controller.policy.support.operations.clear();
        let active = controller.registry().active().key().clone();
        let attempt = attempt('a');
        controller.detect_drift(gap()).unwrap();
        controller.begin_capture(attempt.clone()).unwrap();
        let capture = capture(&controller, attempt);
        controller.complete_capture(capture).unwrap();

        assert!(matches!(
            controller.compile_candidate(candidate_parts().0),
            Err(ControllerError::Package(
                PackageValidationError::SemanticGap(_)
            ))
        ));
        assert_eq!(controller.phase(), RecoveryPhase::Quarantined);
        assert!(controller.is_quarantined(&digest('f')));
        assert_eq!(controller.registry().active().key(), &active);
    }

    #[test]
    fn proof_cannot_enable_static_fallback() {
        let mut controller = controller(3);
        let attempt = attempt('a');
        advance_to_proving(&mut controller, attempt.clone());
        let mut proof = proof(&controller, attempt);
        proof.static_fallback_used = true;

        assert_eq!(
            controller.prove(proof),
            Err(ControllerError::StaticFallbackForbidden)
        );
        assert_eq!(controller.phase(), RecoveryPhase::Quarantined);
        assert!(controller.is_quarantined(&digest('f')));
    }

    #[test]
    fn stale_capture_generation_is_rejected() {
        let mut controller = controller(3);
        let attempt = attempt('a');
        controller.detect_drift(gap()).unwrap();
        controller.begin_capture(attempt.clone()).unwrap();
        let mut capture = capture(&controller, attempt);
        capture.base_generation += 1;

        assert_eq!(
            controller.complete_capture(capture),
            Err(ControllerError::StaleGeneration {
                expected: 2,
                actual: 1
            })
        );
        assert_eq!(controller.phase(), RecoveryPhase::Quarantined);
    }

    #[test]
    fn failed_rollback_safe_halts_without_pointer_rewind() {
        let mut controller = controller(3);
        let old_key = controller.registry().active().key().clone();
        let old_identity = controller.registry().active().prepared().identity().clone();
        let attempt = attempt('a');
        advance_to_proving(&mut controller, attempt.clone());
        let proof = proof(&controller, attempt);
        controller.prove(proof).unwrap();
        let rollback = readiness(controller.registry());
        let candidate_key = controller
            .swap(old_key.generation_id, 1, 2, rollback)
            .unwrap();
        let mut rollback = RollbackReadiness {
            target_generation_id: old_key.generation_id,
            target_package_id: old_key.package_id,
            observed_identity: old_identity,
            retained_artifacts: true,
            current_proof: true,
            isolated_native_acceptance: false,
            revoked: false,
            same_unresolved_mechanism: false,
        };
        rollback.retained_artifacts = false;

        assert_eq!(
            controller.rollback(candidate_key.generation_id, 2, 3, rollback),
            Err(ControllerError::Registry(RegistryError::RollbackNotReady))
        );
        assert_eq!(controller.phase(), RecoveryPhase::SafeHalt);
        assert_eq!(controller.registry().active().key(), &candidate_key);
        assert!(!controller.registry().active().accepting_new());
        assert_eq!(
            controller.registry_mut().acquire_lease("after-halt"),
            Err(RegistryError::QuarantinedGeneration)
        );
    }
}
