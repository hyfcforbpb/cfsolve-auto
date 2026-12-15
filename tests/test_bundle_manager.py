"""Deterministic native ProfileBundle candidate and hot-swap behavior."""

from __future__ import annotations

import asyncio
import dataclasses
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cfsolve_auto.bundle import (
    IncompatibleBundleError,
    InvalidBundleSignatureError,
    ProfileBundleManager,
    ProfileBundleManifest,
    sign_bundle,
)


@dataclasses.dataclass(frozen=True)
class FakeNativeHandle:
    content_sha256: str
    disposed: bool = False


class FakeNativeFactory:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.handles: dict[str, FakeNativeHandle] = {}
        self.disposed: list[str] = []
        self.disposal_event = asyncio.Event()

    async def create(self, bundle_json: str) -> FakeNativeHandle:
        document = json.loads(bundle_json)
        assert "signature" not in document
        content_sha256 = document["content_sha256"]
        handle = FakeNativeHandle(content_sha256)
        self.calls.append(document)
        self.handles[content_sha256] = handle
        return handle

    async def dispose(self, handle: FakeNativeHandle) -> None:
        self.disposed.append(handle.content_sha256)
        self.handles[handle.content_sha256] = dataclasses.replace(handle, disposed=True)
        self.disposal_event.set()


def make_manifest(content: str = "one", **overrides) -> ProfileBundleManifest:
    values = {
        "name": "friendly-release-name",
        "profile": {
            "fingerprint": {"user_agent": "Example Agent/149.0"},
            "answers": {"content": content},
            "challenge_page_answers": {},
        },
        "schema_version": 1,
        "browser_identity": {
            "name": "chrome",
            "version": "149.0.0.0",
            "platform": "linux",
        },
        "min_core_version": "1.0.0",
        "max_core_version": "2.0.0",
        "created_at": "2026-12-11T00:00:00Z",
    }
    values.update(overrides)
    return ProfileBundleManifest(**values)


def make_manager(
    factory: FakeNativeFactory | None = None,
    key: Ed25519PrivateKey | None = None,
) -> tuple[ProfileBundleManager, FakeNativeFactory, Ed25519PrivateKey]:
    factory = factory or FakeNativeFactory()
    key = key or Ed25519PrivateKey.generate()
    manager = ProfileBundleManager(
        factory=factory,
        public_key=key.public_key(),
        core_version="1.0.0",
        schema_version=1,
        browser_identity={
            "name": "chrome",
            "version": "149.0.0.0",
            "platform": "linux",
        },
    )
    return manager, factory, key


async def test_valid_candidate_constructs_before_becoming_current() -> None:
    manager, factory, key = make_manager()
    manifest = make_manifest()
    signature = sign_bundle(manifest, key)

    candidate = await manager.load_candidate(manifest, signature)

    assert candidate.handle is factory.handles[manifest.content_sha256]
    assert len(factory.calls) == 1
    assert await manager.current() is None

    await manager.promote(candidate)
    current = await manager.current()
    assert current is not None
    assert current.handle is candidate.handle
    assert current.content_sha256 == manifest.content_sha256


async def test_invalid_signature_never_constructs_a_candidate() -> None:
    manager, factory, key = make_manager()
    wrong_key = Ed25519PrivateKey.generate()
    manifest = make_manifest()

    with pytest.raises(InvalidBundleSignatureError):
        await manager.load_candidate(manifest, sign_bundle(manifest, wrong_key))
    assert factory.calls == []
    assert await manager.current() is None


async def test_incompatible_candidate_never_constructs_or_replaces_current() -> None:
    manager, factory, key = make_manager()
    original = make_manifest("original")
    await manager.promote(
        await manager.load_candidate(original, sign_bundle(original, key))
    )
    incompatible = make_manifest("new", min_core_version="2.0.0")

    with pytest.raises(IncompatibleBundleError):
        await manager.load_candidate(incompatible, sign_bundle(incompatible, key))

    assert len(factory.calls) == 1
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == original.content_sha256


async def test_candidate_cache_identity_uses_content_not_bundle_name() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("same", name="first-friendly-name")
    renamed = make_manifest("same", name="second-friendly-name")

    first_candidate = await manager.load_candidate(first, sign_bundle(first, key))
    renamed_candidate = await manager.load_candidate(renamed, sign_bundle(renamed, key))

    assert renamed_candidate.handle is first_candidate.handle
    assert renamed_candidate.content_sha256 == first_candidate.content_sha256
    assert len(factory.calls) == 1


async def test_candidate_from_another_manager_cannot_be_promoted() -> None:
    manager, factory, key = make_manager()
    other_manager, _, _ = make_manager(key=key)
    manifest = make_manifest()
    foreign_candidate = await other_manager.load_candidate(
        manifest, sign_bundle(manifest, key)
    )

    with pytest.raises(ValueError, match="manager"):
        await manager.promote(foreign_candidate)
    assert factory.calls == []
    assert await manager.current() is None


async def test_released_candidate_cannot_be_promoted() -> None:
    manager, factory, key = make_manager()
    manifest = make_manifest()
    candidate = await manager.load_candidate(manifest, sign_bundle(manifest, key))
    await candidate.release()

    with pytest.raises(ValueError, match="released"):
        await manager.promote(candidate)

    assert await manager.current() is None
    assert factory.disposed == []


async def test_retired_previous_candidate_cannot_be_promoted() -> None:
    manager, factory, key = make_manager()
    manifests = [make_manifest(content) for content in ("first", "second", "third")]
    for manifest in manifests[:2]:
        await manager.promote(
            await manager.load_candidate(manifest, sign_bundle(manifest, key))
        )
    previous_lease = await manager.load_candidate(
        manifests[0], sign_bundle(manifests[0], key)
    )
    promote_task = asyncio.create_task(
        manager.promote(
            await manager.load_candidate(manifests[2], sign_bundle(manifests[2], key))
        )
    )
    await asyncio.sleep(0)

    with pytest.raises(ValueError, match="retired"):
        await manager.promote(previous_lease)
    await previous_lease.release()
    await previous_lease.release()
    await asyncio.wait_for(promote_task, timeout=1)

    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == manifests[2].content_sha256
    assert factory.disposed == [manifests[0].content_sha256]


async def test_concurrent_release_during_promote_cannot_underflow_references() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    await manager.promote(await manager.load_candidate(first, sign_bundle(first, key)))
    candidate = await manager.load_candidate(second, sign_bundle(second, key))
    original_lock = manager._lock
    release_started = asyncio.Event()
    finish_release = asyncio.Event()
    pause_next_exit = True

    class ControlledLock:
        async def __aenter__(self):
            await original_lock.__aenter__()

        async def __aexit__(self, exc_type, exc, traceback):
            nonlocal pause_next_exit
            should_pause = pause_next_exit
            pause_next_exit = False
            await original_lock.__aexit__(exc_type, exc, traceback)
            if should_pause:
                release_started.set()
                await finish_release.wait()

    manager._lock = ControlledLock()
    promote_task = asyncio.create_task(manager.promote(candidate))
    await asyncio.wait_for(release_started.wait(), timeout=1)
    await candidate.release()
    finish_release.set()

    await asyncio.wait_for(promote_task, timeout=1)
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == second.content_sha256
    assert factory.disposed == []


async def test_repeated_promote_of_active_candidate_is_safe() -> None:
    manager, factory, key = make_manager()
    manifest = make_manifest()
    candidate = await manager.load_candidate(manifest, sign_bundle(manifest, key))

    await manager.promote(candidate)
    await manager.promote(candidate)
    await candidate.release()
    await candidate.release()

    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == manifest.content_sha256
    assert factory.disposed == []


async def test_rollback_without_previous_is_idempotent() -> None:
    manager, factory, key = make_manager()
    manifest = make_manifest()
    await manager.promote(await manager.load_candidate(manifest, sign_bundle(manifest, key)))

    await asyncio.wait_for(manager.rollback(), timeout=1)
    await asyncio.wait_for(manager.rollback(), timeout=1)

    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == manifest.content_sha256
    assert factory.disposed == []


async def test_repeated_rollback_does_not_retire_or_drain_active_bundle() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    await manager.promote(await manager.load_candidate(first, sign_bundle(first, key)))
    await manager.promote(await manager.load_candidate(second, sign_bundle(second, key)))

    await asyncio.wait_for(manager.rollback(), timeout=1)
    await asyncio.wait_for(manager.rollback(), timeout=1)

    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == first.content_sha256
    assert factory.disposed == [second.content_sha256]


async def test_health_check_failure_without_previous_does_not_drain_itself() -> None:
    manager, factory, key = make_manager()
    manifest = make_manifest()
    await manager.promote(await manager.load_candidate(manifest, sign_bundle(manifest, key)))

    async def unhealthy(handle: FakeNativeHandle) -> bool:
        return False

    assert await asyncio.wait_for(manager.health_check(unhealthy), timeout=1) is False
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == manifest.content_sha256
    assert factory.disposed == []


async def test_health_check_cancellation_releases_its_lease() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    await manager.promote(await manager.load_candidate(first, sign_bundle(first, key)))
    await manager.promote(await manager.load_candidate(second, sign_bundle(second, key)))
    started = asyncio.Event()

    async def blocked_check(handle: FakeNativeHandle) -> bool:
        started.set()
        await asyncio.Event().wait()
        return True

    health_task = asyncio.create_task(manager.health_check(blocked_check))
    await asyncio.wait_for(started.wait(), timeout=1)
    health_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(health_task, timeout=1)

    await asyncio.wait_for(manager.rollback(), timeout=1)
    assert factory.disposed == [second.content_sha256]


async def test_current_swaps_atomically_and_retained_previous_handle_stays_alive() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    await manager.promote(await manager.load_candidate(first, sign_bundle(first, key)))
    old_lease = await manager.current()
    assert old_lease is not None

    candidate = await manager.load_candidate(second, sign_bundle(second, key))
    await manager.promote(candidate)

    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == second.content_sha256
    assert old_lease.content_sha256 == first.content_sha256
    assert factory.disposed == []
    await old_lease.release()
    assert factory.disposed == []


async def test_displaced_previous_handle_drains_before_disposal() -> None:
    manager, factory, key = make_manager()
    manifests = [make_manifest(content) for content in ("first", "second", "third")]
    for manifest in manifests[:2]:
        await manager.promote(
            await manager.load_candidate(manifest, sign_bundle(manifest, key))
        )
    old_lease = await manager.current()
    assert old_lease is not None
    assert old_lease.content_sha256 == manifests[1].content_sha256
    displaced_lease = await manager.load_candidate(
        manifests[0], sign_bundle(manifests[0], key)
    )
    assert displaced_lease.content_sha256 == manifests[0].content_sha256

    candidate = await manager.load_candidate(manifests[2], sign_bundle(manifests[2], key))
    promote_task = asyncio.create_task(manager.promote(candidate))
    await asyncio.sleep(0)

    assert not promote_task.done()
    assert factory.disposed == []
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == manifests[2].content_sha256

    await old_lease.release()
    await displaced_lease.release()
    await asyncio.wait_for(promote_task, timeout=1)
    assert factory.disposed == [manifests[0].content_sha256]
    assert factory.handles[manifests[0].content_sha256].disposed is True


async def test_repromoting_previous_does_not_drain_new_active_handle() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    third = make_manifest("third")
    for manifest in (first, second):
        await manager.promote(
            await manager.load_candidate(manifest, sign_bundle(manifest, key))
        )
    previous_candidate = await manager.load_candidate(first, sign_bundle(first, key))

    await asyncio.wait_for(manager.promote(previous_candidate), timeout=1)

    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == first.content_sha256
    assert current.handle is previous_candidate.handle
    assert factory.disposed == []

    await asyncio.wait_for(
        manager.promote(await manager.load_candidate(third, sign_bundle(third, key))),
        timeout=1,
    )

    assert factory.disposed == [second.content_sha256]


async def test_failed_health_check_restores_previous_bundle() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    await manager.promote(await manager.load_candidate(first, sign_bundle(first, key)))
    await manager.promote(await manager.load_candidate(second, sign_bundle(second, key)))

    async def unhealthy(handle: FakeNativeHandle) -> bool:
        assert handle.content_sha256 == second.content_sha256
        return False

    assert await manager.health_check(unhealthy) is False
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == first.content_sha256
    assert factory.disposed == [second.content_sha256]


async def test_health_check_exception_also_rolls_back() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    await manager.promote(await manager.load_candidate(first, sign_bundle(first, key)))
    await manager.promote(await manager.load_candidate(second, sign_bundle(second, key)))

    async def failed_check(handle: FakeNativeHandle) -> bool:
        raise RuntimeError("synthetic native health failure")

    assert await manager.health_check(failed_check) is False
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == first.content_sha256


async def test_successful_health_check_keeps_current_bundle() -> None:
    manager, factory, key = make_manager()
    manifest = make_manifest()
    await manager.promote(await manager.load_candidate(manifest, sign_bundle(manifest, key)))

    async def healthy(handle: FakeNativeHandle) -> bool:
        return handle.content_sha256 == manifest.content_sha256

    assert await manager.health_check(healthy) is True
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == manifest.content_sha256
    assert factory.disposed == []


async def test_explicit_rollback_restores_previous_bundle() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    await manager.promote(await manager.load_candidate(first, sign_bundle(first, key)))
    await manager.promote(await manager.load_candidate(second, sign_bundle(second, key)))

    await manager.rollback()

    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == first.content_sha256
    assert factory.disposed == [second.content_sha256]


async def test_health_check_failure_waits_for_failed_handle_leases_to_drain() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    await manager.promote(await manager.load_candidate(first, sign_bundle(first, key)))
    await manager.promote(await manager.load_candidate(second, sign_bundle(second, key)))
    failed_lease = await manager.current()
    assert failed_lease is not None

    async def unhealthy(handle: FakeNativeHandle) -> bool:
        return False

    health_task = asyncio.create_task(manager.health_check(unhealthy))
    await asyncio.sleep(0)
    assert not health_task.done()
    assert factory.disposed == []
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == first.content_sha256

    await failed_lease.release()
    assert await asyncio.wait_for(health_task, timeout=1) is False
    assert factory.disposed == [second.content_sha256]


async def test_retired_candidate_reload_uses_new_state_and_old_drain_preserves_it() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    third = make_manifest("third")
    for manifest in (first, second):
        await manager.promote(
            await manager.load_candidate(manifest, sign_bundle(manifest, key))
        )
    displaced_lease = await manager.load_candidate(first, sign_bundle(first, key))
    third_candidate = await manager.load_candidate(third, sign_bundle(third, key))
    promote_task = asyncio.create_task(manager.promote(third_candidate))
    await asyncio.sleep(0)
    assert not promote_task.done()

    reloaded = await manager.load_candidate(first, sign_bundle(first, key))

    assert reloaded.handle is not displaced_lease.handle
    await displaced_lease.release()
    await asyncio.wait_for(promote_task, timeout=1)
    assert factory.disposed == [first.content_sha256]

    await manager.promote(reloaded)
    current = await manager.current()
    assert current is not None
    assert current.handle is reloaded.handle
    assert factory.disposed == [first.content_sha256, second.content_sha256]


async def test_cancelled_promote_drain_survives_until_last_release() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    third = make_manifest("third")
    for manifest in (first, second):
        await manager.promote(
            await manager.load_candidate(manifest, sign_bundle(manifest, key))
        )
    displaced_lease = await manager.load_candidate(first, sign_bundle(first, key))
    third_candidate = await manager.load_candidate(third, sign_bundle(third, key))
    promote_task = asyncio.create_task(manager.promote(third_candidate))
    await asyncio.sleep(0)
    assert not promote_task.done()

    promote_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await promote_task
    await displaced_lease.release()

    await asyncio.wait_for(factory.disposal_event.wait(), timeout=1)
    assert factory.disposed == [first.content_sha256]
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == third.content_sha256


async def test_cancelled_rollback_drain_survives_until_last_release() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    for manifest in (first, second):
        await manager.promote(
            await manager.load_candidate(manifest, sign_bundle(manifest, key))
        )
    failed_lease = await manager.current()
    assert failed_lease is not None
    rollback_task = asyncio.create_task(manager.rollback())
    await asyncio.sleep(0)
    assert not rollback_task.done()

    rollback_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await rollback_task
    await failed_lease.release()

    await asyncio.wait_for(factory.disposal_event.wait(), timeout=1)
    assert factory.disposed == [second.content_sha256]
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == first.content_sha256


async def test_noop_promote_consumes_only_unreleased_active_candidate_lease() -> None:
    manager, factory, key = make_manager()
    first = make_manifest("first")
    second = make_manifest("second")
    third = make_manifest("third")
    first_candidate = await manager.load_candidate(first, sign_bundle(first, key))
    await manager.promote(first_candidate)
    await manager.promote(first_candidate)

    active_duplicate = await manager.load_candidate(first, sign_bundle(first, key))
    await manager.promote(active_duplicate)
    await manager.promote(active_duplicate)
    await manager.promote(
        await manager.load_candidate(second, sign_bundle(second, key))
    )
    third_candidate = await manager.load_candidate(third, sign_bundle(third, key))

    await asyncio.wait_for(manager.promote(third_candidate), timeout=1)

    assert factory.disposed == [first.content_sha256]
    current = await manager.current()
    assert current is not None
    assert current.content_sha256 == third.content_sha256
