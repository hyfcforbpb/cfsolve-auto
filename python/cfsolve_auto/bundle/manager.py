"""Async native ProfileBundle candidate, hot-swap, drain, and rollback manager.

Only ProfileBundles are replaced in process. Core package updates require a
staged environment, separate canary, and external supervisor; they are not
performed by this manager.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Generic, Mapping, Protocol, TypeVar

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .manifest import ProfileBundleManifest
from .signing import verify_bundle

NativeHandle = TypeVar("NativeHandle")


class NativeHandleFactory(Protocol[NativeHandle]):
    """Injectable boundary to opaque immutable native handles.

    ``create`` receives canonical unsigned bundle JSON. ``dispose`` is called
    only after a retired handle's outstanding leases have drained.
    """

    async def create(self, bundle_json: str) -> NativeHandle:
        ...

    async def dispose(self, handle: NativeHandle) -> None:
        ...


@dataclass(eq=False)
class _BundleState(Generic[NativeHandle]):
    manifest: ProfileBundleManifest
    handle: NativeHandle
    references: int = 0
    retired: bool = False
    drained: asyncio.Event | None = None
    drain_task: asyncio.Task[None] | None = None


class BundleHandle(Generic[NativeHandle]):
    """A leased immutable native handle and its content-derived identity."""

    def __init__(self, manager: "ProfileBundleManager[NativeHandle]", state: _BundleState[NativeHandle]) -> None:
        self._manager = manager
        self._state = state
        self._released = False

    @property
    def handle(self) -> NativeHandle:
        return self._state.handle

    @property
    def manifest(self) -> ProfileBundleManifest:
        return self._state.manifest

    @property
    def content_sha256(self) -> str:
        return self._state.manifest.content_sha256

    async def release(self) -> None:
        """Release this lease once, allowing a retired handle to dispose."""
        if self._released:
            return
        self._released = True
        await self._manager._release(self._state)

    async def __aenter__(self) -> "BundleHandle[NativeHandle]":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        await self.release()


class ProfileBundleManager(Generic[NativeHandle]):
    """Verify and construct candidates before atomically promoting them."""

    def __init__(
        self,
        *,
        factory: NativeHandleFactory[NativeHandle],
        public_key: Ed25519PublicKey,
        core_version: str,
        schema_version: int,
        browser_identity: Mapping[str, Any],
    ) -> None:
        self._factory = factory
        self._public_key = public_key
        self._core_version = core_version
        self._schema_version = schema_version
        self._browser_identity = dict(browser_identity)
        self._lock = asyncio.Lock()
        self._candidates: dict[str, _BundleState[NativeHandle]] = {}
        self._active: _BundleState[NativeHandle] | None = None
        self._previous: _BundleState[NativeHandle] | None = None
        self._retired: set[_BundleState[NativeHandle]] = set()
        self._drain_tasks: set[asyncio.Task[None]] = set()

    async def load_candidate(
        self,
        manifest: ProfileBundleManifest,
        signature: str | bytes,
    ) -> BundleHandle[NativeHandle]:
        """Verify compatibility/signature, then construct outside the state lock."""
        manifest.check_compatibility(
            core_version=self._core_version,
            schema_version=self._schema_version,
            browser_identity=self._browser_identity,
        )
        verify_bundle(manifest, signature, self._public_key)
        identity = manifest.content_sha256
        async with self._lock:
            existing = self._candidates.get(identity)
            if existing is not None and not existing.retired:
                existing.references += 1
                return BundleHandle(self, existing)
        handle = await self._factory.create(manifest.to_json())
        state = _BundleState(manifest, handle, references=1)
        async with self._lock:
            existing = self._candidates.get(identity)
            if existing is not None and not existing.retired:
                existing.references += 1
                duplicate = True
            else:
                self._candidates[identity] = state
                duplicate = False
        if duplicate:
            await self._dispose_handle(handle)
            return BundleHandle(self, existing)
        return BundleHandle(self, state)

    async def promote(self, candidate: BundleHandle[NativeHandle]) -> None:
        """Atomically swap the active pointer, then drain the displaced handle."""
        state = candidate._state
        async with self._lock:
            if candidate._manager is not self:
                raise ValueError("candidate belongs to a different manager")
            old_active = self._active
            if old_active is state:
                if not candidate._released:
                    candidate._released = True
                    state.references -= 1
                return
            if candidate._released:
                raise ValueError("cannot promote a released candidate")
            if self._candidates.get(state.manifest.content_sha256) is not state:
                raise ValueError("candidate is not loaded in this manager")
            if state.retired:
                raise ValueError("cannot promote a retired candidate")
            displaced_previous = self._previous
            self._previous = old_active
            self._active = state
            candidate._released = True
            state.references -= 1
            if state.retired and state.references == 0:
                self._retired.add(state)
                if state.drained is not None:
                    state.drained.set()
            drain_task = None
            if (
                displaced_previous is not None
                and displaced_previous is not old_active
                and displaced_previous is not state
            ):
                drain_task = self._retire(displaced_previous)
        if drain_task is not None:
            await asyncio.shield(drain_task)

    async def current(self) -> BundleHandle[NativeHandle] | None:
        """Acquire the active handle under the same lock used for swaps."""
        async with self._lock:
            if self._active is None:
                return None
            self._active.references += 1
            return BundleHandle(self, self._active)

    async def health_check(
        self,
        check: Callable[[NativeHandle], Awaitable[bool]],
    ) -> bool:
        """Run an injected async check; restore the previous bundle on failure."""
        lease = await self.current()
        if lease is None:
            return False
        try:
            healthy = await check(lease.handle)
        except asyncio.CancelledError:
            await lease.release()
            raise
        except Exception:
            healthy = False
        if healthy:
            await lease.release()
            return True
        await self._restore_previous(lease)
        return False

    async def rollback(self) -> None:
        """Restore the retained previous bundle, if one exists."""
        lease = await self.current()
        if lease is None:
            return
        await self._restore_previous(lease)

    async def _restore_previous(self, failed_lease: BundleHandle[NativeHandle]) -> None:
        failed = failed_lease._state
        async with self._lock:
            if self._active is not failed:
                restore = False
            else:
                previous = self._previous
                restore = previous is not None
            drain_task = None
            if restore:
                self._active = previous
                self._previous = None
                previous.retired = False
                drain_task = self._retire(failed)
        await failed_lease.release()
        if drain_task is not None:
            await asyncio.shield(drain_task)

    def _retire(self, state: _BundleState[NativeHandle]) -> asyncio.Task[None]:
        state.retired = True
        if state.references == 0:
            self._retired.add(state)
        elif state.drained is None:
            state.drained = asyncio.Event()
        return self._ensure_drain_task(state)

    def _ensure_drain_task(
        self, state: _BundleState[NativeHandle]
    ) -> asyncio.Task[None]:
        """Create one strongly-held drain task while the state lock is held."""
        if state.drain_task is None:
            task = asyncio.create_task(self._drain(state))
            state.drain_task = task
            self._drain_tasks.add(task)
            task.add_done_callback(self._drain_tasks.discard)
        return state.drain_task

    async def _release(self, state: _BundleState[NativeHandle]) -> None:
        async with self._lock:
            state.references -= 1
            if state.references < 0:
                raise RuntimeError("bundle handle reference count underflow")
            if state.retired and state.references == 0:
                self._retired.add(state)
                if state.drained is not None:
                    state.drained.set()

    async def _drain(self, state: _BundleState[NativeHandle]) -> None:
        while True:
            async with self._lock:
                if not state.retired:
                    self._retired.discard(state)
                    return
                if state.references == 0:
                    self._retired.discard(state)
                    identity = state.manifest.content_sha256
                    if self._candidates.get(identity) is state:
                        del self._candidates[identity]
                    break
                if state.drained is None:
                    state.drained = asyncio.Event()
                drained = state.drained
                drained.clear()
            await drained.wait()
        await self._dispose_handle(state.handle)

    async def _dispose_handle(self, handle: NativeHandle) -> None:
        dispose = getattr(self._factory, "dispose", None)
        if dispose is not None:
            await dispose(handle)
