"""Lifecycle-safe, deterministic maintenance capture controller."""

from __future__ import annotations

import asyncio
import hashlib
import mimetypes
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from tools.profile_lab.driver import BrowserDriver, BrowserObservation, CaptureProxy
from tools.profile_lab.evidence import evaluate_evidence
from tools.profile_lab.manifest import ArtifactMetadata, CaptureManifest
from tools.profile_lab.models import EvidenceSet, OracleResult, Target
from tools.profile_lab.redaction import RedactionError, safe_error


@dataclass(frozen=True, repr=False)
class CaptureResult:
    manifest: CaptureManifest
    oracle_result: OracleResult
    evidence: EvidenceSet | None = field(default=None, repr=False)
    error: str | None = field(default=None, repr=False)
    cleanup_errors: tuple[str, ...] = field(default_factory=tuple, repr=False)
    artifact_contents: Mapping[str, bytes] = field(default_factory=dict, repr=False)

    def __repr__(self) -> str:
        return (
            f"CaptureResult(manifest={self.manifest!r}, "
            f"oracle_result={self.oracle_result.value!r}, "
            f"evidence={self.evidence!r}, "
            f"error={'[REDACTED]' if self.error else None}, "
            f"cleanup_errors={len(self.cleanup_errors)} redacted error(s))"
        )


def _same_origin(target: str, accepted: str | None) -> bool:
    if not accepted:
        return False
    left = urlsplit(target)
    right = urlsplit(accepted)
    if left.scheme != right.scheme or left.hostname != right.hostname:
        return False
    default_port = {"https": 443, "http": 80}
    left_port = left.port or default_port.get(left.scheme)
    right_port = right.port or default_port.get(right.scheme)
    return left_port == right_port


class ProfileLabRunner:
    """Own exactly the injected driver and proxy for one capture at a time."""

    def __init__(
        self,
        driver: BrowserDriver,
        proxy: CaptureProxy,
        *,
        clock: Callable[[], datetime] | None = None,
        id_factory: Callable[[], str] | None = None,
        secrets: Iterable[str] = (),
        max_attempts: int = 3,
        attempt_timeout: float = 30.0,
        base_profile: str = "chrome-149-linux",
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least one")
        if attempt_timeout <= 0:
            raise ValueError("attempt_timeout must be positive")
        self._driver = driver
        self._proxy = proxy
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._id_factory = id_factory or (lambda: str(uuid.uuid4()))
        self._secrets = tuple(secrets)
        self._max_attempts = max_attempts
        self._attempt_timeout = attempt_timeout
        self._base_profile = base_profile

    async def capture(self, target: Target) -> CaptureResult:
        started = self._clock()
        evidence: EvidenceSet | None = None
        result = OracleResult.INCONCLUSIVE
        error: str | None = None
        artifacts: tuple[ArtifactMetadata, ...] = ()
        cleanup_errors: list[str] = []
        artifact_contents: Mapping[str, bytes] = {}
        sensitive_values = list(self._secrets)
        sensitive_values.append(target.acceptance_oracle.name)
        try:
            await self._driver.start()
            for attempt in range(self._max_attempts):
                try:
                    async def run_attempt() -> tuple[
                        BrowserObservation, str | None, bool, bool
                    ]:
                        await self._driver.navigate(target.url)
                        observation = await self._driver.observe()
                        sensitive_values.extend(observation.cookies)
                        sensitive_values.extend(observation.cookies.values())
                        sensitive_values.extend(observation.tokens)
                        sensitive_values.extend(observation.tokens.values())
                        if observation.proxy_url:
                            sensitive_values.append(observation.proxy_url)
                        observed_egress = await self._proxy.observe_egress()
                        accepted = await self._driver.run_acceptance_oracle(
                            target.acceptance_oracle
                        )
                        negative_control_passed = await self._driver.run_negative_control()
                        accepted_observation = await self._driver.observe()
                        return (
                            observation,
                            accepted_observation,
                            observed_egress,
                            accepted,
                            negative_control_passed,
                        )

                    (
                        observation,
                        accepted_observation,
                        observed_egress,
                        accepted,
                        negative_control_passed,
                    ) = await asyncio.wait_for(
                        run_attempt(), timeout=self._attempt_timeout
                    )
                    evidence = EvidenceSet(
                        target_id=target.id,
                        http_status=observation.http_status,
                        challenge_observed=observation.challenge_observed,
                        challenge_type=observation.challenge_type,
                        token_accepted=(
                            accepted if target.acceptance_oracle.kind == "token" else False
                        ),
                        cookie_accepted=(
                            accepted if target.acceptance_oracle.kind == "cookie" else False
                        ),
                        negative_control_passed=negative_control_passed,
                        observed_egress=observed_egress,
                        expected_egress=target.expected_egress,
                        accepted_http_status=accepted_observation.accepted_http_status,
                        accepted_body_nonempty=accepted_observation.accepted_body_nonempty,
                        accepted_same_origin=_same_origin(
                            target.url, accepted_observation.accepted_url
                        ),
                        expected_challenge_type=target.challenge_type,
                    )
                    result = evaluate_evidence(evidence)
                    artifacts = self._artifact_metadata(observation.artifacts)
                    artifact_contents = dict(observation.artifacts)
                    if result is OracleResult.PASS:
                        error = None
                        break
                    error = f"Capture oracle returned {result.value}"
                except asyncio.TimeoutError:
                    error = f"Capture timed out after {attempt + 1} attempts"
                except Exception as exc:
                    error = self._safe_error(exc, sensitive_values)
                    result = OracleResult.FAIL
        except Exception as exc:
            error = self._safe_error(exc, sensitive_values)
            result = OracleResult.FAIL
        finally:
            for resource in (self._driver, self._proxy):
                try:
                    await asyncio.wait_for(resource.close(), timeout=self._attempt_timeout)
                except asyncio.TimeoutError:
                    cleanup_errors.append("Capture cleanup timed out")
                except Exception as exc:
                    cleanup_errors.append(self._safe_error(exc, sensitive_values))

        duration_ms = max(0, round((self._clock() - started).total_seconds() * 1000))
        manifest = CaptureManifest(
            capture_id=self._id_factory(),
            timestamp=started,
            target_id=target.id,
            challenge_type=target.challenge_type,
            base_profile=self._base_profile,
            result=result,
            duration_ms=duration_ms,
            artifacts=artifacts,
            error=error,
        )
        return CaptureResult(
            manifest=manifest,
            oracle_result=result,
            evidence=evidence,
            error=error,
            cleanup_errors=tuple(cleanup_errors),
            artifact_contents=artifact_contents if result is OracleResult.PASS else {},
        )

    def _safe_error(self, error: BaseException, secrets: Iterable[str]) -> str:
        try:
            return safe_error(error, secrets)
        except RedactionError:
            return "Capture error redacted"

    @staticmethod
    def _artifact_metadata(artifacts: Mapping[str, bytes]) -> tuple[ArtifactMetadata, ...]:
        metadata = []
        for name, content in artifacts.items():
            safe_name = PurePosixPath(name).name
            if safe_name != name or safe_name in {"", ".", ".."}:
                raise ValueError("Artifact names must be plain relative filenames")
            metadata.append(
                ArtifactMetadata(
                    name=safe_name,
                    path=f"artifacts/{safe_name}",
                    content_type=mimetypes.guess_type(safe_name)[0] or "application/octet-stream",
                    sha256=hashlib.sha256(content).hexdigest(),
                )
            )
        return tuple(metadata)
