"""ProfileLab: authorized target registry and evidence oracle."""

from tools.profile_lab.evidence import evaluate_evidence
from tools.profile_lab.models import EvidenceSet, OracleResult, Target
from tools.profile_lab.registry import TargetRegistry

__all__ = [
    "EvidenceSet",
    "OracleResult",
    "Target",
    "TargetRegistry",
    "evaluate_evidence",
]
