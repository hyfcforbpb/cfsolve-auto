//! Data-only execution-package contracts and deterministic generation assignment.
//!
//! This module deliberately stops at local schema/identity mechanics. It does not canonicalize
//! or sign packages, resolve remote artifacts, execute payloads, or claim native acceptance.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const EXECUTION_PACKAGE_SCHEMA: &str = "native-execution-package-v2";

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Digest(String);

impl Digest {
    pub fn new(value: String) -> Result<Self, PackageValidationError> {
        let hexadecimal = value.strip_prefix("sha256:");
        let valid = hexadecimal.is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        });
        if valid {
            Ok(Self(value))
        } else {
            Err(PackageValidationError::InvalidDigest)
        }
    }
}

impl TryFrom<String> for Digest {
    type Error = PackageValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Digest> for String {
    fn from(value: Digest) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub artifact_id: String,
    pub sha256: Digest,
    pub bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compatibility {
    pub ir_semantics: String,
    pub engine_semantics_sha256: Digest,
    pub native_abi_sha256: Digest,
    pub semantic_compatibility_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBinding {
    pub source_id: String,
    pub source_binding_id: String,
    pub source_map: ArtifactRef,
    pub ast: ArtifactRef,
    pub parser_semantics: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramRole {
    Initial,
    Response,
    Clearance,
    Form,
    JsdBootstrap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramEntry {
    pub pc: u32,
    pub input_key: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramBinding {
    pub program_id: String,
    pub source_id: String,
    pub role: ProgramRole,
    pub program_binding_id: String,
    pub producer_stage_id: Option<String>,
    pub consumer_stage_ids: Vec<String>,
    pub entry: ProgramEntry,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileBinding {
    pub profile_binding_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageIdentity {
    pub stage_id: String,
    pub source_id: String,
    pub input_program_id: Option<String>,
    pub response_program_id: Option<String>,
    pub request_template_digest: Digest,
    pub header_order_digest: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolBinding {
    pub stage_graph_sha256: Digest,
    pub stages: Vec<StageIdentity>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureContract {
    pub production_reseed_allowed: bool,
    pub static_fallback_allowed: bool,
    pub captured_state_runtime_input: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeOperation {
    AllocateObject,
    ReadRegister,
    WriteRegister,
    ReadCell,
    WriteCell,
    CheckedProgramRead,
    Arithmetic,
    JsonStringify,
    TransactionCommit,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRequirement {
    pub program_id: String,
    pub pc: u32,
    pub key: u8,
    pub binding: String,
    pub provenance: String,
    pub operation: NativeOperation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeExecutionPackage {
    pub schema: String,
    pub package_id: Digest,
    pub compatibility: Compatibility,
    pub sources: Vec<SourceBinding>,
    pub programs: Vec<ProgramBinding>,
    pub profile: ProfileBinding,
    pub protocol: ProtocolBinding,
    pub capture: CaptureContract,
    pub operations: Vec<OperationRequirement>,
}

/// Protected local identities; raw source/program bytes never enter the public package.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourcePreparationIdentity {
    pub source_id: String,
    pub binding_id: String,
    pub raw_sha256: Digest,
    pub decoded_sha256: Digest,
    pub source_map_sha256: Digest,
    pub ast_sha256: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProgramPreparationIdentity {
    pub program_id: String,
    pub source_id: String,
    pub binding_id: String,
    pub decoded_sha256: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfilePreparationIdentity {
    pub binding_id: String,
    pub content_sha256: Digest,
    pub answers_sha256: Digest,
    pub transport_identity_sha256: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionIdentity {
    pub sources: Vec<SourcePreparationIdentity>,
    pub programs: Vec<ProgramPreparationIdentity>,
    pub profile: ProfilePreparationIdentity,
    pub stages: Vec<StageIdentity>,
    pub stage_graph_sha256: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeSupport {
    pub ir_semantics: String,
    pub engine_semantics_sha256: Digest,
    pub native_abi_sha256: Digest,
    pub semantic_compatibility_id: String,
    pub operations: BTreeSet<NativeOperation>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticGapKind {
    UnsupportedOperation(NativeOperation),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticGap {
    pub kind: SemanticGapKind,
    pub program_id: String,
    pub pc: u32,
    pub key: u8,
    pub binding: String,
    pub provenance: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackageValidationError {
    InvalidDigest,
    UnsupportedSchema,
    CompatibilityMismatch,
    StaticFallbackForbidden,
    SourceIdentityMismatch { source_id: String },
    ProgramIdentityMismatch { program_id: String },
    ProfileIdentityMismatch,
    StageIdentityMismatch { stage_id: Option<String> },
    SemanticGap(SemanticGap),
}

impl fmt::Display for PackageValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for PackageValidationError {}

#[derive(Clone, Debug)]
pub struct PreparedPackage {
    package: NativeExecutionPackage,
    identity: ExecutionIdentity,
}

impl PreparedPackage {
    pub fn new(
        package: NativeExecutionPackage,
        expected: &ExecutionIdentity,
        observed: &ExecutionIdentity,
        support: &NativeSupport,
    ) -> Result<Self, PackageValidationError> {
        if package.schema != EXECUTION_PACKAGE_SCHEMA {
            return Err(PackageValidationError::UnsupportedSchema);
        }
        if package.capture.static_fallback_allowed
            || package.capture.production_reseed_allowed
            || package.capture.captured_state_runtime_input
        {
            return Err(PackageValidationError::StaticFallbackForbidden);
        }
        if package.compatibility.ir_semantics != support.ir_semantics
            || package.compatibility.engine_semantics_sha256 != support.engine_semantics_sha256
            || package.compatibility.native_abi_sha256 != support.native_abi_sha256
            || package.compatibility.semantic_compatibility_id != support.semantic_compatibility_id
        {
            return Err(PackageValidationError::CompatibilityMismatch);
        }

        check_expected_identity(&package, expected)?;
        check_observed_identity(expected, observed)?;
        for requirement in &package.operations {
            if !support.operations.contains(&requirement.operation) {
                return Err(PackageValidationError::SemanticGap(SemanticGap {
                    kind: SemanticGapKind::UnsupportedOperation(requirement.operation),
                    program_id: requirement.program_id.clone(),
                    pc: requirement.pc,
                    key: requirement.key,
                    binding: requirement.binding.clone(),
                    provenance: requirement.provenance.clone(),
                }));
            }
        }

        Ok(Self {
            package,
            identity: observed.clone(),
        })
    }

    pub fn package(&self) -> &NativeExecutionPackage {
        &self.package
    }

    pub fn identity(&self) -> &ExecutionIdentity {
        &self.identity
    }
}

fn check_expected_identity(
    package: &NativeExecutionPackage,
    expected: &ExecutionIdentity,
) -> Result<(), PackageValidationError> {
    if package.sources.len() != expected.sources.len() {
        return Err(PackageValidationError::SourceIdentityMismatch {
            source_id: String::new(),
        });
    }
    for (binding, identity) in package.sources.iter().zip(&expected.sources) {
        if binding.source_id != identity.source_id
            || binding.source_binding_id != identity.binding_id
            || binding.source_map.sha256 != identity.source_map_sha256
            || binding.ast.sha256 != identity.ast_sha256
        {
            return Err(PackageValidationError::SourceIdentityMismatch {
                source_id: binding.source_id.clone(),
            });
        }
    }
    if package.programs.len() != expected.programs.len() {
        return Err(PackageValidationError::ProgramIdentityMismatch {
            program_id: String::new(),
        });
    }
    for (binding, identity) in package.programs.iter().zip(&expected.programs) {
        if binding.program_id != identity.program_id
            || binding.source_id != identity.source_id
            || binding.program_binding_id != identity.binding_id
        {
            return Err(PackageValidationError::ProgramIdentityMismatch {
                program_id: binding.program_id.clone(),
            });
        }
    }
    if package.profile.profile_binding_id != expected.profile.binding_id {
        return Err(PackageValidationError::ProfileIdentityMismatch);
    }
    check_stage_identity(package, expected)
}

fn check_observed_identity(
    expected: &ExecutionIdentity,
    observed: &ExecutionIdentity,
) -> Result<(), PackageValidationError> {
    if expected.sources != observed.sources {
        let source_id = expected
            .sources
            .iter()
            .zip(&observed.sources)
            .find_map(|(left, right)| (left != right).then(|| left.source_id.clone()))
            .unwrap_or_default();
        return Err(PackageValidationError::SourceIdentityMismatch { source_id });
    }
    if expected.programs != observed.programs {
        let program_id = expected
            .programs
            .iter()
            .zip(&observed.programs)
            .find_map(|(left, right)| (left != right).then(|| left.program_id.clone()))
            .unwrap_or_default();
        return Err(PackageValidationError::ProgramIdentityMismatch { program_id });
    }
    if expected.profile != observed.profile {
        return Err(PackageValidationError::ProfileIdentityMismatch);
    }
    if expected.stages != observed.stages {
        let stage_id = expected
            .stages
            .iter()
            .zip(&observed.stages)
            .find_map(|(left, right)| (left != right).then(|| left.stage_id.clone()));
        return Err(PackageValidationError::StageIdentityMismatch { stage_id });
    }
    if expected.stage_graph_sha256 != observed.stage_graph_sha256 {
        return Err(PackageValidationError::StageIdentityMismatch { stage_id: None });
    }
    Ok(())
}

fn check_stage_identity(
    package: &NativeExecutionPackage,
    expected: &ExecutionIdentity,
) -> Result<(), PackageValidationError> {
    if package.protocol.stage_graph_sha256 != expected.stage_graph_sha256 {
        return Err(PackageValidationError::StageIdentityMismatch { stage_id: None });
    }
    if package.protocol.stages != expected.stages {
        let stage_id = package
            .protocol
            .stages
            .iter()
            .zip(&expected.stages)
            .find_map(|(left, right)| (left != right).then(|| left.stage_id.clone()));
        return Err(PackageValidationError::StageIdentityMismatch { stage_id });
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationKey {
    pub generation_id: u64,
    pub package_id: Digest,
    pub profile_content_sha256: Digest,
    pub engine_semantics_sha256: Digest,
    pub native_abi_sha256: Digest,
    pub ir_semantics: String,
    pub stage_graph_sha256: Digest,
}

impl GenerationKey {
    fn new(generation_id: u64, prepared: &PreparedPackage) -> Self {
        Self {
            generation_id,
            package_id: prepared.package.package_id.clone(),
            profile_content_sha256: prepared.identity.profile.content_sha256.clone(),
            engine_semantics_sha256: prepared
                .package
                .compatibility
                .engine_semantics_sha256
                .clone(),
            native_abi_sha256: prepared.package.compatibility.native_abi_sha256.clone(),
            ir_semantics: prepared.package.compatibility.ir_semantics.clone(),
            stage_graph_sha256: prepared.package.protocol.stage_graph_sha256.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageLease {
    pub lease_id: u64,
    pub attempt_id: String,
    pub generation: GenerationKey,
}

#[derive(Clone, Debug)]
pub struct RollbackReadiness {
    pub target_generation_id: u64,
    pub target_package_id: Digest,
    pub observed_identity: ExecutionIdentity,
    pub retained_artifacts: bool,
    pub current_proof: bool,
    pub isolated_native_acceptance: bool,
    pub revoked: bool,
    pub same_unresolved_mechanism: bool,
}

#[derive(Clone, Debug)]
pub struct ActiveGeneration {
    key: GenerationKey,
    prepared: PreparedPackage,
    release_sequence: u64,
    accepting_new: bool,
    lease_count: u64,
}

impl ActiveGeneration {
    pub fn key(&self) -> &GenerationKey {
        &self.key
    }

    pub fn prepared(&self) -> &PreparedPackage {
        &self.prepared
    }

    pub fn accepting_new(&self) -> bool {
        self.accepting_new
    }

    pub fn release_sequence(&self) -> u64 {
        self.release_sequence
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistryError {
    InvalidReleaseSequence,
    StaleGeneration { expected: u64, actual: u64 },
    StaleLeaseEpoch { expected: u64, actual: u64 },
    StaleReleaseSequence,
    RollbackNotReady,
    IncompatibleGeneration,
    QuarantinedGeneration,
    DuplicateLeaseAttempt,
    UnknownLease,
    LeaseBindingMismatch,
    IdentityMismatch,
}

impl fmt::Display for RegistryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for RegistryError {}

#[derive(Clone, Debug)]
pub struct GenerationRegistry {
    active: u64,
    generations: BTreeMap<u64, ActiveGeneration>,
    leases: BTreeMap<u64, u64>,
    lease_attempts: BTreeSet<String>,
    quarantined_packages: BTreeSet<Digest>,
    next_generation_id: u64,
    next_lease_id: u64,
    release_sequence: u64,
    lease_epoch: u64,
}

impl GenerationRegistry {
    pub fn bootstrap(
        prepared: PreparedPackage,
        release_sequence: u64,
    ) -> Result<Self, RegistryError> {
        if release_sequence == 0 {
            return Err(RegistryError::InvalidReleaseSequence);
        }
        let generation_id = 1;
        let key = GenerationKey::new(generation_id, &prepared);
        let active = ActiveGeneration {
            key,
            prepared,
            release_sequence,
            accepting_new: true,
            lease_count: 0,
        };
        Ok(Self {
            active: generation_id,
            generations: BTreeMap::from([(generation_id, active)]),
            leases: BTreeMap::new(),
            lease_attempts: BTreeSet::new(),
            quarantined_packages: BTreeSet::new(),
            next_generation_id: 2,
            next_lease_id: 1,
            release_sequence,
            lease_epoch: 1,
        })
    }

    pub fn active(&self) -> &ActiveGeneration {
        &self.generations[&self.active]
    }

    pub fn lease_epoch(&self) -> u64 {
        self.lease_epoch
    }

    pub fn acquire_lease(
        &mut self,
        attempt_id: impl Into<String>,
    ) -> Result<PackageLease, RegistryError> {
        let attempt_id = attempt_id.into();
        if self.lease_attempts.contains(&attempt_id) {
            return Err(RegistryError::DuplicateLeaseAttempt);
        }
        let active = self.active();
        if !active.accepting_new || self.quarantined_packages.contains(&active.key.package_id) {
            return Err(RegistryError::QuarantinedGeneration);
        }
        let lease_id = self.next_lease_id;
        self.next_lease_id += 1;
        self.leases.insert(lease_id, self.active);
        self.lease_attempts.insert(attempt_id.clone());
        let generation = self.active().key.clone();
        let active = self
            .generations
            .get_mut(&self.active)
            .expect("active generation exists");
        active.lease_count += 1;
        Ok(PackageLease {
            lease_id,
            attempt_id,
            generation,
        })
    }

    pub fn validate_lease(
        &self,
        lease: &PackageLease,
        observed: &ExecutionIdentity,
    ) -> Result<(), RegistryError> {
        let generation_id = self
            .leases
            .get(&lease.lease_id)
            .ok_or(RegistryError::UnknownLease)?;
        let generation = self
            .generations
            .get(generation_id)
            .ok_or(RegistryError::UnknownLease)?;
        if lease.generation != generation.key {
            return Err(RegistryError::LeaseBindingMismatch);
        }
        if self
            .quarantined_packages
            .contains(&generation.key.package_id)
        {
            return Err(RegistryError::QuarantinedGeneration);
        }
        if generation.prepared.identity != *observed {
            return Err(RegistryError::IdentityMismatch);
        }
        Ok(())
    }

    pub fn swap(
        &mut self,
        candidate: PreparedPackage,
        expected_generation: u64,
        expected_lease_epoch: u64,
        release_sequence: u64,
        rollback: RollbackReadiness,
    ) -> Result<GenerationKey, RegistryError> {
        self.check_fence(expected_generation, expected_lease_epoch, release_sequence)?;
        if self
            .quarantined_packages
            .contains(&candidate.package.package_id)
        {
            return Err(RegistryError::QuarantinedGeneration);
        }
        self.verify_readiness(&candidate, &rollback)?;
        Ok(self.install(candidate, release_sequence))
    }

    pub fn is_quarantined(&self, package_id: &Digest) -> bool {
        self.quarantined_packages.contains(package_id)
    }

    pub(crate) fn quarantine_package(&mut self, package_id: Digest) {
        if self.active().key.package_id == package_id {
            self.generations
                .get_mut(&self.active)
                .expect("active generation exists")
                .accepting_new = false;
        }
        self.quarantined_packages.insert(package_id);
    }

    pub fn rollback(
        &mut self,
        expected_generation: u64,
        expected_lease_epoch: u64,
        release_sequence: u64,
        rollback: RollbackReadiness,
    ) -> Result<GenerationKey, RegistryError> {
        self.check_fence(expected_generation, expected_lease_epoch, release_sequence)?;
        let target = self
            .generations
            .get(&rollback.target_generation_id)
            .map(|generation| generation.prepared.clone());

        // Fence the rejected generation before readiness evaluation. A failure is SAFE_HALT,
        // never permission to walk backward to another unverified generation.
        let rejected = self.active().key.package_id.clone();
        self.quarantine_package(rejected);
        let target = target.ok_or(RegistryError::RollbackNotReady)?;
        self.verify_readiness(&target, &rollback)?;
        Ok(self.install(target, release_sequence))
    }

    fn check_fence(
        &self,
        expected_generation: u64,
        expected_lease_epoch: u64,
        release_sequence: u64,
    ) -> Result<(), RegistryError> {
        if expected_generation != self.active {
            return Err(RegistryError::StaleGeneration {
                expected: expected_generation,
                actual: self.active,
            });
        }
        if expected_lease_epoch != self.lease_epoch {
            return Err(RegistryError::StaleLeaseEpoch {
                expected: expected_lease_epoch,
                actual: self.lease_epoch,
            });
        }
        if release_sequence <= self.release_sequence {
            return Err(RegistryError::StaleReleaseSequence);
        }
        Ok(())
    }

    fn verify_readiness(
        &self,
        candidate: &PreparedPackage,
        rollback: &RollbackReadiness,
    ) -> Result<(), RegistryError> {
        let target = self
            .generations
            .get(&rollback.target_generation_id)
            .ok_or(RegistryError::RollbackNotReady)?;
        let compatible = candidate.package.compatibility.engine_semantics_sha256
            == target.key.engine_semantics_sha256
            && candidate.package.compatibility.native_abi_sha256 == target.key.native_abi_sha256
            && candidate.package.compatibility.ir_semantics == target.key.ir_semantics;
        if !compatible {
            return Err(RegistryError::IncompatibleGeneration);
        }
        if !rollback.retained_artifacts
            || !rollback.current_proof
            || !rollback.isolated_native_acceptance
            || rollback.revoked
            || rollback.same_unresolved_mechanism
            || rollback.target_package_id != target.key.package_id
            || rollback.observed_identity != target.prepared.identity
            || self.quarantined_packages.contains(&target.key.package_id)
        {
            return Err(RegistryError::RollbackNotReady);
        }
        Ok(())
    }

    fn install(&mut self, prepared: PreparedPackage, release_sequence: u64) -> GenerationKey {
        self.generations
            .get_mut(&self.active)
            .expect("active generation exists")
            .accepting_new = false;
        let generation_id = self.next_generation_id;
        self.next_generation_id += 1;
        let key = GenerationKey::new(generation_id, &prepared);
        let active = ActiveGeneration {
            key: key.clone(),
            prepared,
            release_sequence,
            accepting_new: true,
            lease_count: 0,
        };
        self.generations.insert(generation_id, active);
        self.active = generation_id;
        self.release_sequence = release_sequence;
        self.lease_epoch += 1;
        key
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeSet;

    pub(crate) fn digest(fill: char) -> Digest {
        Digest::new(format!("sha256:{}", fill.to_string().repeat(64))).unwrap()
    }

    pub(crate) fn package() -> NativeExecutionPackage {
        NativeExecutionPackage {
            schema: EXECUTION_PACKAGE_SCHEMA.to_owned(),
            package_id: digest('1'),
            compatibility: Compatibility {
                ir_semantics: "vm-ir-v2".to_owned(),
                engine_semantics_sha256: digest('d'),
                native_abi_sha256: digest('e'),
                semantic_compatibility_id: "semantic-test-v1".to_owned(),
            },
            sources: vec![SourceBinding {
                source_id: "orchestrator".to_owned(),
                source_binding_id: "source-test-v1".to_owned(),
                source_map: ArtifactRef {
                    artifact_id: "source-map".to_owned(),
                    sha256: digest('2'),
                    bytes: 20,
                },
                ast: ArtifactRef {
                    artifact_id: "ast".to_owned(),
                    sha256: digest('3'),
                    bytes: 30,
                },
                parser_semantics: "parser-test-v1".to_owned(),
            }],
            programs: vec![ProgramBinding {
                program_id: "initial".to_owned(),
                source_id: "orchestrator".to_owned(),
                role: ProgramRole::Initial,
                program_binding_id: "program-test-v1".to_owned(),
                producer_stage_id: None,
                consumer_stage_ids: vec!["stage.initial".to_owned()],
                entry: ProgramEntry {
                    pc: 0,
                    input_key: 7,
                },
            }],
            profile: ProfileBinding {
                profile_binding_id: "profile-test-v1".to_owned(),
            },
            protocol: ProtocolBinding {
                stage_graph_sha256: digest('a'),
                stages: vec![StageIdentity {
                    stage_id: "stage.initial".to_owned(),
                    source_id: "orchestrator".to_owned(),
                    input_program_id: Some("initial".to_owned()),
                    response_program_id: None,
                    request_template_digest: digest('b'),
                    header_order_digest: digest('c'),
                }],
            },
            capture: CaptureContract {
                production_reseed_allowed: false,
                static_fallback_allowed: false,
                captured_state_runtime_input: false,
            },
            operations: vec![OperationRequirement {
                program_id: "initial".to_owned(),
                pc: 0,
                key: 7,
                binding: "register-cell-0".to_owned(),
                provenance: "synthetic-capture-v1".to_owned(),
                operation: NativeOperation::ReadCell,
            }],
        }
    }

    pub(crate) fn identity() -> ExecutionIdentity {
        ExecutionIdentity {
            sources: vec![SourcePreparationIdentity {
                source_id: "orchestrator".to_owned(),
                binding_id: "source-test-v1".to_owned(),
                raw_sha256: digest('4'),
                decoded_sha256: digest('5'),
                source_map_sha256: digest('2'),
                ast_sha256: digest('3'),
            }],
            programs: vec![ProgramPreparationIdentity {
                program_id: "initial".to_owned(),
                source_id: "orchestrator".to_owned(),
                binding_id: "program-test-v1".to_owned(),
                decoded_sha256: digest('6'),
            }],
            profile: ProfilePreparationIdentity {
                binding_id: "profile-test-v1".to_owned(),
                content_sha256: digest('7'),
                answers_sha256: digest('8'),
                transport_identity_sha256: digest('9'),
            },
            stages: package().protocol.stages.clone(),
            stage_graph_sha256: digest('a'),
        }
    }

    pub(crate) fn support() -> NativeSupport {
        NativeSupport {
            ir_semantics: "vm-ir-v2".to_owned(),
            engine_semantics_sha256: digest('d'),
            native_abi_sha256: digest('e'),
            semantic_compatibility_id: "semantic-test-v1".to_owned(),
            operations: BTreeSet::from([NativeOperation::ReadCell]),
        }
    }

    pub(crate) fn prepared() -> PreparedPackage {
        PreparedPackage::new(package(), &identity(), &identity(), &support()).unwrap()
    }

    pub(crate) fn prepared_variant(
        package_fill: char,
        profile_id: &str,
        profile_fill: char,
    ) -> PreparedPackage {
        let mut package = package();
        package.package_id = digest(package_fill);
        package.profile.profile_binding_id = profile_id.to_owned();
        let mut identity = identity();
        identity.profile.binding_id = profile_id.to_owned();
        identity.profile.content_sha256 = digest(profile_fill);
        PreparedPackage::new(package, &identity, &identity, &support()).unwrap()
    }

    pub(crate) fn readiness(registry: &GenerationRegistry) -> RollbackReadiness {
        RollbackReadiness {
            target_generation_id: registry.active().key().generation_id,
            target_package_id: registry.active().key().package_id.clone(),
            observed_identity: registry.active().prepared().identity().clone(),
            retained_artifacts: true,
            current_proof: true,
            isolated_native_acceptance: true,
            revoked: false,
            same_unresolved_mechanism: false,
        }
    }

    #[test]
    fn wrong_source_hash_is_rejected_before_preparation() {
        let mut observed = identity();
        observed.sources[0].raw_sha256 = digest('f');

        assert_eq!(
            PreparedPackage::new(package(), &identity(), &observed, &support()).unwrap_err(),
            PackageValidationError::SourceIdentityMismatch {
                source_id: "orchestrator".to_owned()
            }
        );
    }

    #[test]
    fn wrong_program_hash_is_rejected_before_preparation() {
        let mut observed = identity();
        observed.programs[0].decoded_sha256 = digest('f');

        assert_eq!(
            PreparedPackage::new(package(), &identity(), &observed, &support()).unwrap_err(),
            PackageValidationError::ProgramIdentityMismatch {
                program_id: "initial".to_owned()
            }
        );
    }

    #[test]
    fn wrong_profile_hash_is_rejected_before_preparation() {
        let mut observed = identity();
        observed.profile.content_sha256 = digest('f');

        assert_eq!(
            PreparedPackage::new(package(), &identity(), &observed, &support()).unwrap_err(),
            PackageValidationError::ProfileIdentityMismatch
        );
    }

    #[test]
    fn wrong_stage_hash_is_rejected_before_preparation() {
        let mut observed = identity();
        observed.stages[0].request_template_digest = digest('f');

        assert_eq!(
            PreparedPackage::new(package(), &identity(), &observed, &support()).unwrap_err(),
            PackageValidationError::StageIdentityMismatch {
                stage_id: Some("stage.initial".to_owned())
            }
        );
    }

    #[test]
    fn unsupported_semantics_return_exact_typed_gap() {
        let mut support = support();
        support.operations.clear();

        assert_eq!(
            PreparedPackage::new(package(), &identity(), &identity(), &support).unwrap_err(),
            PackageValidationError::SemanticGap(SemanticGap {
                kind: SemanticGapKind::UnsupportedOperation(NativeOperation::ReadCell),
                program_id: "initial".to_owned(),
                pc: 0,
                key: 7,
                binding: "register-cell-0".to_owned(),
                provenance: "synthetic-capture-v1".to_owned(),
            })
        );
    }

    #[test]
    fn static_fallback_policy_is_not_relaxable() {
        let mut package = package();
        package.capture.static_fallback_allowed = true;

        assert_eq!(
            PreparedPackage::new(package, &identity(), &identity(), &support()).unwrap_err(),
            PackageValidationError::StaticFallbackForbidden
        );
    }

    #[test]
    fn schema_rejects_unknown_fields() {
        let mut encoded = serde_json::to_value(package()).unwrap();
        encoded["executable_recognizer"] = serde_json::Value::Bool(true);

        assert!(serde_json::from_value::<NativeExecutionPackage>(encoded).is_err());
    }

    #[test]
    fn stale_generation_cannot_swap() {
        let mut registry = GenerationRegistry::bootstrap(prepared(), 1).unwrap();
        let active = registry.active().key().clone();
        let candidate = prepared_variant('f', "profile-test-v2", 'f');

        assert_eq!(
            registry.swap(
                candidate,
                active.generation_id + 1,
                1,
                2,
                readiness(&registry)
            ),
            Err(RegistryError::StaleGeneration {
                expected: active.generation_id + 1,
                actual: active.generation_id,
            })
        );
        assert_eq!(registry.active().key(), &active);
        assert_eq!(registry.lease_epoch(), 1);
    }

    #[test]
    fn lease_retains_original_identity_across_atomic_swap() {
        let old = prepared();
        let old_identity = old.identity().clone();
        let candidate = prepared_variant('f', "profile-test-v2", 'f');
        let candidate_identity = candidate.identity().clone();
        let mut registry = GenerationRegistry::bootstrap(old, 1).unwrap();
        let old_key = registry.active().key().clone();
        let old_lease = registry.acquire_lease("attempt-old").unwrap();
        let readiness = readiness(&registry);

        let new_key = registry
            .swap(candidate, old_key.generation_id, 1, 2, readiness)
            .unwrap();

        assert_eq!(new_key.generation_id, old_key.generation_id + 1);
        assert_eq!(old_lease.generation, old_key);
        registry.validate_lease(&old_lease, &old_identity).unwrap();
        assert_eq!(
            registry.validate_lease(&old_lease, &candidate_identity),
            Err(RegistryError::IdentityMismatch)
        );
        let new_lease = registry.acquire_lease("attempt-new").unwrap();
        assert_eq!(new_lease.generation, new_key);
        registry
            .validate_lease(&new_lease, &candidate_identity)
            .unwrap();
    }
}
