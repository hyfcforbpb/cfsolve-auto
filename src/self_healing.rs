//! Offline Capture → Compile → Prove → Swap controller contracts.
//!
//! Proof values in this module are synthetic test inputs. They are not signatures, live native
//! acceptance, production authorization, or payload/clearance claims.

use crate::execution_package::{
    Compatibility, Digest, ExecutionIdentity, GenerationKey, GenerationLifecycle,
    GenerationRegistry, MechanismKey, NativeExecutionPackage, NativeSupport, PackageLease,
    PackageValidationError, PreparedPackage, RegistryError, RollbackReadiness, SemanticGap,
    canonical_digest,
};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProofGate {
    Schema,
    SourceIdentity,
    ProgramIdentity,
    ProfileIdentity,
    StageIdentity,
    SemanticCoverage,
    NativeIsolation,
    RollbackReadiness,
}

impl ProofGate {
    pub const ALL: [Self; 8] = [
        Self::Schema,
        Self::SourceIdentity,
        Self::ProgramIdentity,
        Self::ProfileIdentity,
        Self::StageIdentity,
        Self::SemanticCoverage,
        Self::NativeIsolation,
        Self::RollbackReadiness,
    ];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofStatus {
    Pass,
    Fail,
    NotRun,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofModel {
    SyntheticOffline,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GateResult {
    pub status: ProofStatus,
    pub required_assertions: u64,
    pub executed_assertions: u64,
    pub passed_assertions: u64,
    pub required_controls: u64,
    pub executed_controls: u64,
    pub passed_controls: u64,
}

impl GateResult {
    pub fn pass() -> Self {
        Self {
            status: ProofStatus::Pass,
            required_assertions: 1,
            executed_assertions: 1,
            passed_assertions: 1,
            required_controls: 1,
            executed_controls: 1,
            passed_controls: 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProofCoverage {
    pub required_cases: u64,
    pub executed_cases: u64,
    pub passed_cases: u64,
    pub failed_cases: u64,
    pub not_run_cases: u64,
}

impl ProofCoverage {
    pub fn complete() -> Self {
        Self {
            required_cases: 1,
            executed_cases: 1,
            passed_cases: 1,
            failed_cases: 0,
            not_run_cases: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionPractice {
    ProductionReseed,
    ExpectedNextPruning,
    OracleWrite,
    CapturedStateReuse,
    HiddenFailure,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AttemptId {
    pub mechanism: MechanismKey,
    pub claimed_invariant: SemanticInvariant,
    pub semantic_change: GenericChangeKind,
    pub base_source_digest: Digest,
    pub sealed_evidence_digest: Digest,
    pub dependency_lock_digest: Digest,
    pub toolchain_manifest_digest: Digest,
    pub novelty: SemanticNoveltyKey,
    pub attempt_digest: Digest,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticInvariant {
    ReadYourWrite,
    ExactSourceIdentity,
    ExactStageIdentity,
    NativeIsolation,
    FreshSeed,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GenericChangeKind {
    PackageRecapture,
    StateCodecGeneralization,
    GeneralMachineSemantics,
    GeneralProtocolStateMachine,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
pub struct SemanticNoveltyKey(pub Digest);

impl AttemptId {
    pub fn new(
        gap: &SemanticGap,
        claimed_invariant: SemanticInvariant,
        semantic_change: GenericChangeKind,
        base_source_digest: Digest,
        sealed_evidence_digest: Digest,
        dependency_lock_digest: Digest,
        toolchain_manifest_digest: Digest,
    ) -> Result<Self, ControllerError> {
        let mechanism = gap.mechanism_key()?;
        let novelty = SemanticNoveltyKey(canonical_digest(
            "cfsolve:semantic-novelty:v1\0",
            &(&mechanism, &claimed_invariant, &semantic_change),
        )?);
        let attempt_digest = attempt_digest(
            &novelty,
            &base_source_digest,
            &sealed_evidence_digest,
            &dependency_lock_digest,
            &toolchain_manifest_digest,
        )?;
        Ok(Self {
            mechanism,
            claimed_invariant,
            semantic_change,
            novelty,
            attempt_digest,
            base_source_digest,
            sealed_evidence_digest,
            dependency_lock_digest,
            toolchain_manifest_digest,
        })
    }

    fn recomputed(&self) -> Result<Self, ControllerError> {
        let novelty = SemanticNoveltyKey(canonical_digest(
            "cfsolve:semantic-novelty:v1\0",
            &(
                &self.mechanism,
                &self.claimed_invariant,
                &self.semantic_change,
            ),
        )?);
        let attempt_digest = attempt_digest(
            &novelty,
            &self.base_source_digest,
            &self.sealed_evidence_digest,
            &self.dependency_lock_digest,
            &self.toolchain_manifest_digest,
        )?;
        Ok(Self {
            mechanism: self.mechanism.clone(),
            claimed_invariant: self.claimed_invariant,
            semantic_change: self.semantic_change,
            base_source_digest: self.base_source_digest.clone(),
            sealed_evidence_digest: self.sealed_evidence_digest.clone(),
            dependency_lock_digest: self.dependency_lock_digest.clone(),
            toolchain_manifest_digest: self.toolchain_manifest_digest.clone(),
            novelty,
            attempt_digest,
        })
    }
}

fn attempt_digest(
    novelty: &SemanticNoveltyKey,
    base_source: &Digest,
    evidence: &Digest,
    dependency_lock: &Digest,
    toolchain: &Digest,
) -> Result<Digest, ControllerError> {
    Ok(canonical_digest(
        "cfsolve:recovery-attempt:v1\0",
        &(novelty, base_source, evidence, dependency_lock, toolchain),
    )?)
}

pub trait AttemptLedger {
    fn admit(&self, attempt: &AttemptId, allow_new: bool) -> Result<(), ControllerError>;
    fn count(&self, mechanism: &MechanismKey) -> Result<usize, ControllerError>;
}

#[derive(Debug, Default)]
pub struct MemoryAttemptLedger {
    records: Mutex<BTreeMap<MechanismKey, Vec<AttemptId>>>,
}

impl AttemptLedger for MemoryAttemptLedger {
    fn admit(&self, attempt: &AttemptId, allow_new: bool) -> Result<(), ControllerError> {
        let mut records = self
            .records
            .lock()
            .map_err(|_| ControllerError::LedgerUnavailable)?;
        let attempts = records.entry(attempt.mechanism.clone()).or_default();
        if attempts
            .iter()
            .any(|existing| existing.attempt_digest == attempt.attempt_digest)
        {
            return Err(ControllerError::DuplicateAttempt);
        }
        if attempts
            .iter()
            .any(|existing| existing.novelty == attempt.novelty)
        {
            return Err(ControllerError::DuplicateNovelty);
        }
        if !allow_new {
            return Err(ControllerError::InvalidTransition);
        }
        if attempts.len() >= 3 {
            return Err(ControllerError::AttemptBudgetExhausted);
        }
        attempts.push(attempt.clone());
        Ok(())
    }

    fn count(&self, mechanism: &MechanismKey) -> Result<usize, ControllerError> {
        let records = self
            .records
            .lock()
            .map_err(|_| ControllerError::LedgerUnavailable)?;
        Ok(records.get(mechanism).map_or(0, Vec::len))
    }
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
    pub model: ProofModel,
    pub gates: BTreeMap<ProofGate, GateResult>,
    pub coverage: ProofCoverage,
    pub static_fallback_used: bool,
    pub production_reseed_used: bool,
    pub expected_next_pruning_used: bool,
    pub oracle_writes_used: bool,
    pub captured_state_reused: bool,
    pub unreported_failure_count: u64,
}

#[derive(Clone, Debug)]
pub struct RecoveryPolicy {
    pub support: NativeSupport,
}

impl RecoveryPolicy {
    pub fn synthetic_offline(support: NativeSupport) -> Self {
        Self { support }
    }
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
    DuplicateNovelty,
    AttemptBudgetExhausted,
    LedgerUnavailable,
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
    InvalidGateCounts,
    IncompleteExecutionCoverage,
    ForbiddenExecutionPractice(ExecutionPractice),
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

impl From<PackageValidationError> for ControllerError {
    fn from(value: PackageValidationError) -> Self {
        Self::Package(value)
    }
}

#[derive(Clone)]
pub struct RecoveryController {
    registry: GenerationRegistry,
    policy: RecoveryPolicy,
    phase: RecoveryPhase,
    ledger: Arc<dyn AttemptLedger>,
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
        Self::with_ledger(registry, policy, Arc::new(MemoryAttemptLedger::default()))
    }

    pub fn with_ledger(
        registry: GenerationRegistry,
        policy: RecoveryPolicy,
        ledger: Arc<dyn AttemptLedger>,
    ) -> Result<Self, ControllerError> {
        Ok(Self {
            registry,
            policy,
            phase: RecoveryPhase::Active,
            ledger,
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

    pub fn acquire_lease(
        &mut self,
        attempt_id: impl Into<String>,
    ) -> Result<PackageLease, RegistryError> {
        self.registry.acquire_lease(attempt_id)
    }

    pub fn release_lease(
        &mut self,
        lease: &PackageLease,
    ) -> Result<GenerationLifecycle, RegistryError> {
        self.registry.release_lease(lease)
    }

    pub fn dispose_drained(
        &mut self,
        generation_id: u64,
    ) -> Result<GenerationLifecycle, RegistryError> {
        self.registry.dispose_drained(generation_id)
    }

    pub fn attempts_used(&self, mechanism: &MechanismKey) -> Result<usize, ControllerError> {
        self.ledger.count(mechanism)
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
        let actual_mechanism = self
            .gap
            .as_ref()
            .ok_or(ControllerError::InvalidTransition)?
            .mechanism_key()?;
        if attempt.mechanism != actual_mechanism || attempt.recomputed()? != attempt {
            self.phase = RecoveryPhase::Quarantined;
            return Err(ControllerError::AttemptMismatch);
        }
        let allow_new = self.phase == RecoveryPhase::DriftSuspected;
        if let Err(error) = self.ledger.admit(&attempt, allow_new) {
            if error == ControllerError::AttemptBudgetExhausted {
                self.phase = RecoveryPhase::Quarantined;
            }
            return Err(error);
        }
        self.require_phase(&[RecoveryPhase::DriftSuspected])?;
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
        self.require_phase(&[RecoveryPhase::Active, RecoveryPhase::DriftSuspected])?;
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
                self.registry.quarantine_active();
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
        for (used, practice) in [
            (
                proof.production_reseed_used,
                ExecutionPractice::ProductionReseed,
            ),
            (
                proof.expected_next_pruning_used,
                ExecutionPractice::ExpectedNextPruning,
            ),
            (proof.oracle_writes_used, ExecutionPractice::OracleWrite),
            (
                proof.captured_state_reused,
                ExecutionPractice::CapturedStateReuse,
            ),
            (
                proof.unreported_failure_count != 0,
                ExecutionPractice::HiddenFailure,
            ),
        ] {
            if used {
                return Err(ControllerError::ForbiddenExecutionPractice(practice));
            }
        }
        if proof.coverage.required_cases == 0
            || proof.coverage.required_cases != proof.coverage.executed_cases
            || proof.coverage.required_cases != proof.coverage.passed_cases
            || proof.coverage.failed_cases != 0
            || proof.coverage.not_run_cases != 0
        {
            return Err(ControllerError::IncompleteExecutionCoverage);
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
        for gate in ProofGate::ALL {
            match proof.gates.get(&gate) {
                Some(GateResult {
                    status: ProofStatus::Pass,
                    ..
                }) => {
                    let result = &proof.gates[&gate];
                    let assertions_balance = result.required_assertions != 0
                        && result.required_assertions == result.executed_assertions
                        && result.required_assertions == result.passed_assertions;
                    let controls_balance = result.required_controls != 0
                        && result.required_controls == result.executed_controls
                        && result.required_controls == result.passed_controls;
                    if !assertions_balance || !controls_balance {
                        return Err(ControllerError::InvalidGateCounts);
                    }
                }
                status => {
                    return Err(ControllerError::IncompleteProof {
                        gate,
                        status: status.map(|result| result.status),
                    });
                }
            }
        }
        if proof
            .gates
            .keys()
            .any(|gate| !ProofGate::ALL.contains(gate))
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
    use std::collections::BTreeSet;

    fn required_gates() -> BTreeSet<ProofGate> {
        ProofGate::ALL.into_iter().collect()
    }

    fn controller(_max_attempts: u32) -> RecoveryController {
        RecoveryController::new(
            GenerationRegistry::bootstrap(prepared(), 1).unwrap(),
            RecoveryPolicy::synthetic_offline(support()),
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

    fn hypothesis(fill: char) -> AttemptId {
        let (invariant, change) = match fill {
            'a' => (
                SemanticInvariant::ReadYourWrite,
                GenericChangeKind::PackageRecapture,
            ),
            'b' => (
                SemanticInvariant::ExactSourceIdentity,
                GenericChangeKind::StateCodecGeneralization,
            ),
            'c' => (
                SemanticInvariant::ExactStageIdentity,
                GenericChangeKind::GeneralMachineSemantics,
            ),
            _ => (
                SemanticInvariant::NativeIsolation,
                GenericChangeKind::GeneralProtocolStateMachine,
            ),
        };
        AttemptId::new(
            &gap(),
            invariant,
            change,
            digest('9'),
            digest(fill),
            digest('8'),
            digest('7'),
        )
        .unwrap()
    }

    fn candidate_parts() -> (NativeExecutionPackage, ExecutionIdentity) {
        let mut package = package();
        package.package_id = digest('f');
        package.profile.profile_binding_id = "profile-test-v2".to_owned();
        let package = package.seal().unwrap();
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
                .map(|gate| (gate, GateResult::pass()))
                .collect(),
            model: ProofModel::SyntheticOffline,
            coverage: ProofCoverage::complete(),
            static_fallback_used: false,
            production_reseed_used: false,
            expected_next_pruning_used: false,
            oracle_writes_used: false,
            captured_state_reused: false,
            unreported_failure_count: 0,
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
        let attempt = hypothesis('a');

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
        assert_eq!(new_key.package_id, candidate_parts().0.package_id);
        assert_eq!(controller.phase(), RecoveryPhase::Active);
        assert_eq!(controller.registry().lease_epoch(), 2);

        let rollback = RollbackReadiness {
            target_generation_id: old_key.generation_id,
            target_package_id: old_key.package_id.clone(),
            observed_identity: old_identity,
            observed_compatibility: package().compatibility,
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
        let attempt = hypothesis('a');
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
        assert!(controller.is_quarantined(&candidate_parts().0.package_id));
        assert_eq!(controller.registry().active().key(), &active);
        assert_eq!(controller.registry().lease_epoch(), 1);
    }

    #[test]
    fn duplicate_attempt_is_suppressed_without_extra_budget() {
        let mut controller = controller(3);
        let attempt = hypothesis('a');
        controller.detect_drift(gap()).unwrap();
        controller.begin_capture(attempt.clone()).unwrap();

        assert_eq!(
            controller.begin_capture(attempt),
            Err(ControllerError::DuplicateAttempt)
        );
        assert_eq!(
            controller.attempts_used(&gap().mechanism_key().unwrap()),
            Ok(1)
        );
        assert_eq!(controller.phase(), RecoveryPhase::Capturing);
    }

    #[test]
    fn three_unique_hypotheses_cap_is_enforced() {
        let mut controller = controller(3);
        for fill in ['a', 'b', 'c'] {
            controller.detect_drift(gap()).unwrap();
            controller.begin_capture(hypothesis(fill)).unwrap();
            let mut capture = capture(&controller, hypothesis(fill));
            capture.complete = false;
            assert_eq!(
                controller.complete_capture(capture),
                Err(ControllerError::IncompleteCapture)
            );
        }
        controller.detect_drift(gap()).unwrap();
        assert_eq!(
            controller.begin_capture(hypothesis('d')),
            Err(ControllerError::AttemptBudgetExhausted)
        );
        assert_eq!(
            controller.attempts_used(&gap().mechanism_key().unwrap()),
            Ok(3)
        );
    }

    #[test]
    fn semantic_novelty_does_not_reset_on_rebase_or_controller_restart() {
        let ledger = Arc::new(MemoryAttemptLedger::default());
        let mut first = RecoveryController::with_ledger(
            GenerationRegistry::bootstrap(prepared(), 1).unwrap(),
            RecoveryPolicy::synthetic_offline(support()),
            ledger.clone(),
        )
        .unwrap();
        first.detect_drift(gap()).unwrap();
        first.begin_capture(hypothesis('a')).unwrap();

        let mut restarted = RecoveryController::with_ledger(
            GenerationRegistry::bootstrap(prepared(), 1).unwrap(),
            RecoveryPolicy::synthetic_offline(support()),
            ledger,
        )
        .unwrap();
        restarted.detect_drift(gap()).unwrap();
        assert_eq!(
            restarted.begin_capture(hypothesis('a')),
            Err(ControllerError::DuplicateAttempt)
        );
        let rebased = AttemptId::new(
            &gap(),
            SemanticInvariant::ReadYourWrite,
            GenericChangeKind::PackageRecapture,
            digest('f'),
            digest('e'),
            digest('8'),
            digest('7'),
        )
        .unwrap();
        assert_eq!(
            restarted.begin_capture(rebased),
            Err(ControllerError::DuplicateNovelty)
        );
        assert_eq!(
            restarted.attempts_used(&gap().mechanism_key().unwrap()),
            Ok(1)
        );
    }

    #[test]
    fn unsupported_semantics_quarantine_candidate_and_keep_old_active() {
        let mut controller = controller(3);
        controller.policy.support.operations.clear();
        let active = controller.registry().active().key().clone();
        let attempt = hypothesis('a');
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
        assert!(controller.is_quarantined(&candidate_parts().0.package_id));
        assert_eq!(controller.registry().active().key(), &active);
    }

    #[test]
    fn proof_rejects_unbalanced_gate_counts() {
        let mut controller = controller(3);
        let attempt = hypothesis('a');
        advance_to_proving(&mut controller, attempt.clone());
        let mut proof = proof(&controller, attempt);
        proof
            .gates
            .get_mut(&ProofGate::Schema)
            .unwrap()
            .passed_assertions = 0;

        assert_eq!(
            controller.prove(proof),
            Err(ControllerError::InvalidGateCounts)
        );
    }

    #[test]
    fn proof_rejects_incomplete_execution_coverage() {
        let mut controller = controller(3);
        let attempt = hypothesis('a');
        advance_to_proving(&mut controller, attempt.clone());
        let mut proof = proof(&controller, attempt);
        proof.coverage.failed_cases = 1;

        assert_eq!(
            controller.prove(proof),
            Err(ControllerError::IncompleteExecutionCoverage)
        );
    }

    #[test]
    fn proof_rejects_every_forbidden_executor_shortcut() {
        type PracticeMutation = fn(&mut ProofBundle);
        let cases: [(ExecutionPractice, PracticeMutation); 5] = [
            (ExecutionPractice::ProductionReseed, |proof| {
                proof.production_reseed_used = true;
            }),
            (ExecutionPractice::ExpectedNextPruning, |proof| {
                proof.expected_next_pruning_used = true;
            }),
            (ExecutionPractice::OracleWrite, |proof| {
                proof.oracle_writes_used = true;
            }),
            (ExecutionPractice::CapturedStateReuse, |proof| {
                proof.captured_state_reused = true;
            }),
            (ExecutionPractice::HiddenFailure, |proof| {
                proof.unreported_failure_count = 1;
            }),
        ];
        for (practice, mutate) in cases {
            let mut controller = controller(3);
            let attempt = hypothesis('a');
            advance_to_proving(&mut controller, attempt.clone());
            let mut proof = proof(&controller, attempt);
            mutate(&mut proof);
            assert_eq!(
                controller.prove(proof),
                Err(ControllerError::ForbiddenExecutionPractice(practice))
            );
        }
    }

    #[test]
    fn proof_cannot_enable_static_fallback() {
        let mut controller = controller(3);
        let attempt = hypothesis('a');
        advance_to_proving(&mut controller, attempt.clone());
        let mut proof = proof(&controller, attempt);
        proof.static_fallback_used = true;

        assert_eq!(
            controller.prove(proof),
            Err(ControllerError::StaticFallbackForbidden)
        );
        assert_eq!(controller.phase(), RecoveryPhase::Quarantined);
        assert!(controller.is_quarantined(&candidate_parts().0.package_id));
    }

    #[test]
    fn stale_capture_generation_is_rejected() {
        let mut controller = controller(3);
        let attempt = hypothesis('a');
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
    fn rejected_same_id_candidate_does_not_quarantine_active_generation() {
        let mut controller = controller(3);
        let attempt = hypothesis('a');
        controller.detect_drift(gap()).unwrap();
        controller.begin_capture(attempt.clone()).unwrap();
        let base_generation = controller.registry().active().key().generation_id;
        controller
            .complete_capture(CaptureBundle {
                attempt,
                base_generation,
                expected: identity(),
                observed: identity(),
                complete: true,
                static_fallback_used: false,
            })
            .unwrap();
        controller.compile_candidate(package()).unwrap();
        let proof = ProofBundle {
            attempt: hypothesis('a'),
            base_generation,
            package_id: package().package_id,
            compatibility: package().compatibility,
            identity: identity(),
            gates: required_gates()
                .into_iter()
                .map(|gate| (gate, GateResult::pass()))
                .collect(),
            model: ProofModel::SyntheticOffline,
            coverage: ProofCoverage::complete(),
            static_fallback_used: true,
            production_reseed_used: false,
            expected_next_pruning_used: false,
            oracle_writes_used: false,
            captured_state_reused: false,
            unreported_failure_count: 0,
        };

        assert_eq!(
            controller.prove(proof),
            Err(ControllerError::StaticFallbackForbidden)
        );
        assert!(controller.registry().active().accepting_new());
        assert!(controller.acquire_lease("healthy-old").is_ok());
    }

    #[test]
    fn rollback_is_available_after_drift() {
        let mut controller = controller(3);
        let old_key = controller.registry().active().key().clone();
        let old_identity = controller.registry().active().prepared().identity().clone();
        let attempt = hypothesis('a');
        advance_to_proving(&mut controller, attempt.clone());
        let proof = proof(&controller, attempt);
        controller.prove(proof).unwrap();
        let rollback = readiness(controller.registry());
        let candidate_key = controller
            .swap(old_key.generation_id, 1, 2, rollback)
            .unwrap();
        controller.detect_drift(gap()).unwrap();
        let rollback = RollbackReadiness {
            target_generation_id: old_key.generation_id,
            target_package_id: old_key.package_id.clone(),
            observed_identity: old_identity,
            observed_compatibility: package().compatibility,
            retained_artifacts: true,
            current_proof: true,
            isolated_native_acceptance: true,
            revoked: false,
            same_unresolved_mechanism: false,
        };

        let restored = controller
            .rollback(candidate_key.generation_id, 2, 3, rollback)
            .unwrap();
        assert_eq!(restored.package_id, old_key.package_id);
        assert_eq!(controller.phase(), RecoveryPhase::Active);
    }

    #[test]
    fn stale_rollback_fence_safe_halts_and_quarantines_active_generation() {
        let mut controller = controller(3);
        let old_key = controller.registry().active().key().clone();
        let old_identity = controller.registry().active().prepared().identity().clone();
        let attempt = hypothesis('a');
        advance_to_proving(&mut controller, attempt.clone());
        let proof = proof(&controller, attempt);
        controller.prove(proof).unwrap();
        let rollback = readiness(controller.registry());
        let candidate_key = controller
            .swap(old_key.generation_id, 1, 2, rollback)
            .unwrap();
        let rollback = RollbackReadiness {
            target_generation_id: old_key.generation_id,
            target_package_id: old_key.package_id,
            observed_identity: old_identity,
            observed_compatibility: package().compatibility,
            retained_artifacts: true,
            current_proof: true,
            isolated_native_acceptance: true,
            revoked: false,
            same_unresolved_mechanism: false,
        };

        assert_eq!(
            controller.rollback(candidate_key.generation_id + 1, 2, 3, rollback),
            Err(ControllerError::Registry(RegistryError::StaleGeneration {
                expected: candidate_key.generation_id + 1,
                actual: candidate_key.generation_id,
            }))
        );
        assert_eq!(controller.phase(), RecoveryPhase::SafeHalt);
        assert!(!controller.registry().active().accepting_new());
        assert_eq!(
            controller.acquire_lease("stale-fence"),
            Err(RegistryError::QuarantinedGeneration)
        );
    }

    #[test]
    fn failed_rollback_safe_halts_without_pointer_rewind() {
        let mut controller = controller(3);
        let old_key = controller.registry().active().key().clone();
        let old_identity = controller.registry().active().prepared().identity().clone();
        let attempt = hypothesis('a');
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
            observed_compatibility: package().compatibility,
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
            controller.acquire_lease("after-halt"),
            Err(RegistryError::QuarantinedGeneration)
        );
    }
}
