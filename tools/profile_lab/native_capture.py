"""Lazy, maintenance-only native capture and profile generation boundary.

No native module is imported until an operation is explicitly requested.  A
missing native extension is a capability result, never a generated profile.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import tempfile
import ipaddress
import ssl
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from tools.profile_lab.driver import BrowserDriver, CaptureProxy, create_playwright_driver
from tools.profile_lab.models import Target
from tools.profile_lab.runner import CaptureResult, ProfileLabRunner


class NativeCapabilityStatus(str, Enum):
    """Explicit state of optional native maintenance operations."""

    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_RUN = "NOT_RUN"
    CAPTURED = "CAPTURED"
    FAILED = "FAILED"


@dataclass(frozen=True, repr=False)
class NativeProfileResult:
    """A generated profile exists only after native validation succeeds."""

    status: NativeCapabilityStatus
    reason: str
    profile: Mapping[str, Any] | None = field(default=None, repr=False)
    answers: Mapping[str, Any] | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"status": self.status.value, "reason": self.reason}
        if self.profile is not None and self.answers is not None:
            result["profile"] = dict(self.profile)
            result["answers"] = dict(self.answers)
        return result

    def __repr__(self) -> str:
        return f"NativeProfileResult(status={self.status.value!r}, reason={self.reason!r})"


@dataclass(frozen=True, repr=False)
class NativeCaptureResult:
    """Sanitized capture result; raw observations never cross this boundary."""

    status: NativeCapabilityStatus
    reason: str
    manifest: CaptureResult | None = None
    artifacts: Mapping[str, bytes] = field(default_factory=dict, repr=False)

    def __repr__(self) -> str:
        return (
            f"NativeCaptureResult(status={self.status.value!r}, reason={self.reason!r}, "
            f"manifest={self.manifest!r}, artifacts={len(self.artifacts)})"
        )


class NativeCaptureProxy:
    """Adapt the native async recording proxy to the runner lifecycle."""

    def __init__(
        self,
        target: Target,
        *,
        base_profile: str,
    ) -> None:
        self._target = target
        self._base_profile = base_profile
        self._native: Any | None = None
        self._closed = False
        self._temporary: tempfile.TemporaryDirectory[str] | None = None

    @property
    def driver_options(self) -> dict[str, Any]:
        if self._native is None:
            return {}
        # Current Playwright has no ca_pem browser-context option.  HTTPS error
        # suppression is scoped to this explicit maintenance context and its
        # fresh negative-control context; production never uses this path.
        return {
            "proxy_url": f"http://{self._native.address}",
            "ignore_https_errors": True,
        }

    @property
    def capture_directory(self) -> str | None:
        return self._temporary.name if self._temporary is not None else None

    async def _start(self) -> None:
        native = NativeCapture._native()
        if native is None:
            raise RuntimeError("Native recording proxy is unavailable")
        self._temporary = tempfile.TemporaryDirectory(prefix="profile-lab-raw-")
        hostname = urlsplit(self._target.url).hostname
        if hostname is None:
            raise ValueError("Authorized target has no hostname")
        template = "chrome-149-linux" if self._base_profile == "chrome_capture_160" else self._base_profile
        self._closed = False
        self._native = await native.CaptureProxy.start(
            self._temporary.name,
            sites=[hostname],
            base_profile=template,
            upstream_proxy=self._target.upstream_proxy,
        )

    async def observe_egress(self) -> str | None:
        """Observe the public egress through an explicitly authorized HTTPS probe."""
        url = self._target.egress_observation_url
        if url is None:
            return None

        def fetch() -> str | None:
            if self._native is None:
                return None
            address = f"http://{self._native.address}"
            context = ssl.create_default_context(cadata=self._native.ca_pem)
            handlers: list[urllib.request.BaseHandler] = [
                urllib.request.ProxyHandler({"http": address, "https": address}),
                urllib.request.HTTPSHandler(context=context),
            ]
            opener = urllib.request.build_opener(*handlers)
            request = urllib.request.Request(url, headers={"User-Agent": "profile-lab-egress/1"})
            try:
                with opener.open(request, timeout=10) as response:
                    body = response.read(128).decode("ascii", "strict").strip()
                return str(ipaddress.ip_address(body))
            except (OSError, ValueError, UnicodeError):
                return None

        return await asyncio.to_thread(fetch)

    async def close(self) -> None:
        if self._native is not None and not self._closed:
            self._closed = True
            await self._native.stop()

    def cleanup(self) -> None:
        if self._temporary is not None:
            self._temporary.cleanup()
            self._temporary = None


class NativeCapture:
    """Own the optional native proxy and inject it into ``ProfileLabRunner``."""

    def __init__(self, *, runner: ProfileLabRunner | None = None) -> None:
        self._runner = runner

    @staticmethod
    def _native() -> Any | None:
        try:
            module = importlib.import_module("cfsolve_auto_native")
        except (ImportError, ModuleNotFoundError):
            return None
        return module if getattr(module, "_NATIVE_AVAILABLE", False) else None

    @classmethod
    def capability(cls) -> NativeProfileResult:
        """Probe native availability without starting a proxy or a browser."""
        if cls._native() is None:
            return NativeProfileResult(
                NativeCapabilityStatus.UNAVAILABLE,
                "Native extension is not built; native capture was not run.",
            )
        return NativeProfileResult(
            NativeCapabilityStatus.AVAILABLE,
            "Native extension is importable; capture has not run.",
        )

    @classmethod
    def generate_profile(
        cls,
        capture_dir: str | Path,
        *,
        output_path: str | Path | None = None,
        base_profile: str | dict[str, Any] | None = None,
        worker_fetch_rejected: bool | None = None,
    ) -> NativeProfileResult:
        """Delegate validation to the existing native ``generate_profile`` API."""
        native = cls._native()
        if native is None:
            return NativeProfileResult(
                NativeCapabilityStatus.UNAVAILABLE,
                "Native extension is not built; profile generation was not run.",
            )
        try:
            if base_profile == "chrome_capture_160":
                base_profile = "chrome-149-linux"
            profile, answers = native.generate_profile(
                capture_dir,
                output_path,
                base_profile,
                worker_fetch_rejected,
            )
            if isinstance(profile, str):
                profile = json.loads(profile)
            if isinstance(answers, str):
                answers = json.loads(answers)
            if not isinstance(profile, dict) or not isinstance(answers, dict):
                raise ValueError("Native profile generator returned a non-object result")
            json.dumps(profile, allow_nan=False)
            json.dumps(answers, allow_nan=False)
        except Exception:
            return NativeProfileResult(
                NativeCapabilityStatus.FAILED,
                "Native profile generation failed; capture details are redacted.",
            )
        return NativeProfileResult(
            NativeCapabilityStatus.AVAILABLE,
            "Native generator validated the supplied capture artifacts.",
            profile,
            answers,
        )

    @staticmethod
    def _accepted_page(html: str) -> bool:
        markers = (
            "window._cf_chl_opt",
            "__CF$cv$params",
            "/cdn-cgi/challenge-platform/",
            "cf-turnstile",
            "__jsl_clearance",
            "__jsluid",
            "Just a moment",
            "Attention Required",
        )
        return not any(marker in html for marker in markers)

    @staticmethod
    def _same_origin(target: str, accepted: str) -> bool:
        left = urlsplit(target)
        right = urlsplit(accepted)
        if left.scheme != right.scheme or left.hostname != right.hostname:
            return False
        default_port = {"https": 443, "http": 80}
        return (left.port or default_port.get(left.scheme)) == (
            right.port or default_port.get(right.scheme)
        )

    @staticmethod
    def _cookie_matches(cookies: object, name: str, url: str) -> bool:
        host = urlsplit(url).hostname
        path = urlsplit(url).path or "/"
        if host is None or not isinstance(cookies, (list, tuple)):
            return False
        for cookie in cookies:
            if getattr(cookie, "name", None) != name:
                continue
            domain = getattr(cookie, "domain", None)
            cookie_path = getattr(cookie, "path", None) or "/"
            normalized = domain.lstrip(".") if isinstance(domain, str) and domain else None
            domain_matches = normalized is None or host == normalized or host.endswith("." + normalized)
            path_matches = path == cookie_path or path.startswith(cookie_path.rstrip("/") + "/")
            if domain_matches and path_matches:
                return True
        return False

    @classmethod
    def validate_acceptance(
        cls,
        target: Target,
        *,
        profile: Mapping[str, Any],
        answers: Mapping[str, Any],
        capture_id: str,
        profile_sha256: str,
        answers_sha256: str,
        manifest_sha256: str,
    ) -> dict[str, Any]:
        """Run native candidate and fresh-session control without exposing secrets."""
        protocol = {
            "turnstile": "turnstile",
            "challenge": "challenge_page",
            "jsl": "jsd",
        }.get(target.challenge_type)
        native = cls._native()
        supported = (
            native is not None
            and protocol == "challenge_page"
            and target.acceptance_oracle.kind == "cookie"
            and target.expected_egress is not None
            and target.egress_observation_url is not None
        )
        outcome = "FAIL" if supported else "INCONCLUSIVE"
        negative = "FAIL" if supported else "INCONCLUSIVE"

        async def run() -> tuple[bool, bool]:
            browser = native.Browser.from_json(dict(profile), None, dict(answers))
            options = native.Options(proxy=target.upstream_proxy)

            async def accepted(candidate: Any) -> bool:
                result = await candidate.solve(target.url, options=options)
                if not result.is_cleared:
                    return False
                observed = await candidate.probe_egress(
                    target.egress_observation_url, result.clearance
                )
                if observed != target.expected_egress:
                    return False
                response = await candidate.get_cleared(target.url, result.clearance)
                html = response.text()
                return (
                    cls._cookie_matches(
                        result.clearance.cookies,
                        target.acceptance_oracle.name,
                        response.url,
                    )
                    and cls._same_origin(target.url, response.url)
                    and 200 <= response.status < 300
                    and bool(html.strip())
                    and cls._accepted_page(html)
                )

            positive = await accepted(browser)
            control = native.Browser.from_json(dict(profile), None, None)
            negative_accepted = await accepted(control)
            return positive, not negative_accepted

        if supported:
            try:
                positive, negative_passed = asyncio.run(asyncio.wait_for(run(), timeout=90))
                outcome = "PASS" if positive else "FAIL"
                negative = "PASS" if negative_passed else "FAIL"
            except Exception:
                # Native errors can contain URLs, cookies or profile details.
                outcome = "FAIL"
                negative = "FAIL"
        return {
            "target_id": target.id,
            "capture_id": capture_id,
            "profile_sha256": profile_sha256,
            "answers_sha256": answers_sha256,
            "manifest_sha256": manifest_sha256,
            "native_acceptance": outcome,
            "negative_control": negative,
            "protocol_matrix": {protocol: outcome} if protocol else {},
        }

    def capture_result(self, target: Target | None = None) -> NativeCaptureResult:
        """Return NOT_RUN until a caller explicitly supplies an authorized target."""
        if target is None:
            return NativeCaptureResult(
                NativeCapabilityStatus.NOT_RUN,
                "No authorized target was supplied; native capture was not run.",
            )
        if self._runner is not None:
            return self._capture_with_runner(target)
        native = self._native()
        if native is None:
            return NativeCaptureResult(
                NativeCapabilityStatus.UNAVAILABLE,
                "Native extension is not built; native capture was not run.",
            )
        return NativeCaptureResult(
            NativeCapabilityStatus.NOT_RUN,
            "Native browser driver and explicit live-capture configuration are required; "
            "native capture was not run.",
        )

    @classmethod
    def capture_live(
        cls,
        target: Target,
        *,
        driver_factory: Callable[..., BrowserDriver] | None = None,
        base_profile: str = "chrome_capture_160",
        driver_options: Mapping[str, Any] | None = None,
        proxy: CaptureProxy | None = None,
    ) -> NativeCaptureResult:
        """Run an explicitly requested browser capture through the evidence oracle.

        The driver factory is the offline-test seam.  Its default is the lazy
        Playwright factory; this method itself is never called by default CLI
        capture.  A native proxy can be supplied by a supervised maintenance
        environment, while injected drivers may own their recording proxy.
        """
        try:
            options = dict(driver_options or {})
            if isinstance(proxy, NativeCaptureProxy):
                # Start recording before constructing the browser so its proxy
                # configuration is present from the first navigation.
                async def start_proxy() -> None:
                    await proxy._start()

                asyncio.run(start_proxy())
                options.update(proxy.driver_options)
            factory = driver_factory or create_playwright_driver
            driver = factory(**options)
            if proxy is None:
                proxy = getattr(driver, "proxy", None)
            if proxy is None:
                return NativeCaptureResult(
                    NativeCapabilityStatus.FAILED,
                    "Live capture requires an explicitly configured recording proxy; "
                    "no artifacts were emitted.",
                )
            runner = ProfileLabRunner(driver, proxy, base_profile=base_profile)
            result = cls(runner=runner)._capture_with_runner(target)
            if isinstance(proxy, NativeCaptureProxy) and result.status is NativeCapabilityStatus.CAPTURED:
                capture_dir = proxy.capture_directory
                if capture_dir is None:
                    return NativeCaptureResult(
                        NativeCapabilityStatus.FAILED,
                        "Validated capture directory is unavailable; no artifacts were emitted.",
                    )
                generated = cls.generate_profile(capture_dir, base_profile=base_profile)
                if generated.status is not NativeCapabilityStatus.AVAILABLE:
                    return NativeCaptureResult(
                        NativeCapabilityStatus.FAILED,
                        "Native candidate generation failed; no artifacts were emitted.",
                    )
                profile = dict(generated.profile)
                if target.challenge_type == "challenge":
                    profile.pop("answers", None)
                    profile["challenge_page_answers"] = "answers.json"
                else:
                    profile["answers"] = "answers.json"
                    profile.pop("challenge_page_answers", None)
                artifacts = dict(result.artifacts)
                artifacts["profile.json"] = json.dumps(
                    profile, sort_keys=True, allow_nan=False
                ).encode("utf-8")
                artifacts["answers.json"] = json.dumps(
                    generated.answers, sort_keys=True, allow_nan=False
                ).encode("utf-8")
                capture_result = replace(
                    result.manifest,
                    manifest=replace(
                        result.manifest.manifest,
                        artifacts=ProfileLabRunner._artifact_metadata(artifacts),
                    ),
                )
                result = replace(result, manifest=capture_result, artifacts=artifacts)
            return result
        except Exception:
            if isinstance(proxy, NativeCaptureProxy):
                try:
                    asyncio.run(proxy.close())
                except Exception:
                    pass
            # Construction errors can contain arbitrary registry, URL or proxy
            # details.  Do not echo them at this public maintenance boundary.
            return NativeCaptureResult(
                NativeCapabilityStatus.FAILED,
                "Live browser capture failed; no artifacts were emitted.",
            )
        finally:
            if isinstance(proxy, NativeCaptureProxy):
                proxy.cleanup()

    def _capture_with_runner(self, target: Target) -> NativeCaptureResult:
        """Run injected offline/fake drivers through the existing evidence oracle."""
        assert self._runner is not None
        try:
            result = asyncio.run(self._runner.capture(target))
            if result.oracle_result.value != "PASS":
                return NativeCaptureResult(
                    NativeCapabilityStatus.FAILED,
                    "Capture did not pass its evidence oracle; no artifacts were emitted.",
                )
            return NativeCaptureResult(
                NativeCapabilityStatus.CAPTURED,
                "Capture passed its evidence oracle; experimental candidate only.",
                result,
                self._validated_artifacts(result),
            )
        except Exception:
            return NativeCaptureResult(
                NativeCapabilityStatus.FAILED,
                "Capture validation failed; no artifacts were emitted.",
            )

    @staticmethod
    def _validated_artifacts(result: CaptureResult) -> dict[str, bytes]:
        """Only artifacts represented by validated manifest metadata may be emitted."""
        # The runner exposes bytes only for a PASS result; their hashes are
        # checked again at the file-output boundary.
        raw = result.artifact_contents
        artifacts: dict[str, bytes] = {}
        for metadata in result.manifest.artifacts:
            name = metadata.name
            if PurePosixPath(name).name != name or name not in raw:
                raise ValueError("Capture artifact content is missing or unsafe")
            artifacts[name] = raw[name]
        return artifacts

    @staticmethod
    def write_artifacts(result: NativeCaptureResult, output_dir: str | Path) -> dict[str, Path]:
        """Write only a successful, schema-shaped manifest and validated artifacts."""
        if result.status is not NativeCapabilityStatus.CAPTURED or result.manifest is None:
            raise ValueError("No validated native capture is available to write")
        expected = {
            metadata.name: metadata.sha256
            for metadata in result.manifest.manifest.artifacts
        }
        if set(result.artifacts) != set(expected) or any(
            hashlib.sha256(result.artifacts[name]).hexdigest() != digest
            for name, digest in expected.items()
        ):
            raise ValueError("Capture artifact digest does not match its validated manifest")
        output = Path(output_dir)
        output.mkdir(parents=True, exist_ok=True)
        written: dict[str, Path] = {}
        manifest_path = output / "capture-manifest.json"
        manifest_path.write_text(
            json.dumps(result.manifest.manifest.to_dict(), sort_keys=True),
            encoding="utf-8",
        )
        written[manifest_path.name] = manifest_path
        for name, contents in result.artifacts.items():
            if PurePosixPath(name).name != name or name in {"", ".", ".."}:
                raise ValueError("Artifact names must be plain relative filenames")
            path = output / name
            path.write_bytes(contents)
            written[name] = path
        return written


def create_native_capture_proxy(
    target: Target,
    *,
    base_profile: str,
) -> CaptureProxy:
    """Create a lazy native recording proxy for an authorized registry target."""
    return NativeCaptureProxy(target, base_profile=base_profile)


def generate_profile(
    capture_dir: str | Path,
    *,
    output_path: str | Path | None = None,
    base_profile: str | dict[str, Any] | None = None,
    worker_fetch_rejected: bool | None = None,
) -> NativeProfileResult:
    """Public lazy adapter matching the native generator's validated contract."""
    return NativeCapture.generate_profile(
        capture_dir,
        output_path=output_path,
        base_profile=base_profile,
        worker_fetch_rejected=worker_fetch_rejected,
    )


def redacted_target_id(target_id: str) -> str:
    """Keep target identifiers while ensuring URL-like input cannot leak secrets."""
    if "://" in target_id:
        return urlsplit(target_id).hostname or "invalid-target"
    return target_id
