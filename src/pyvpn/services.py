"""Interfaces between workstreams (Phase 0 contract).

The daemon (B) depends only on these protocols; the real implementations come
from D (targets), E (apps), F (DNS) and G (rules), and ``tests/fakes/`` has a
fake of each.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from typing import Protocol, runtime_checkable

from pyvpn.config.models import AppGroup, Config, Policy
from pyvpn.state import AppBinding, DestSet, PolicyPlan, TargetStatus


class TargetWatcher(Protocol):
    """D. Yields the full status map (target name -> status) on every change."""

    def statuses(self) -> AsyncIterator[dict[str, TargetStatus]]: ...


class AppManager(Protocol):
    """E."""

    async def bind(
        self, policy_id: int, policy: Policy, groups: Sequence[AppGroup]
    ) -> AppBinding: ...

    async def unbind(self, policy_id: int) -> None: ...

    async def place_pid(self, pid: int, policy_id: int) -> None: ...

    def bindings(self) -> AsyncIterator[AppBinding]:
        """Yields a policy's binding whenever it changes."""
        ...


# ``(policy id, drop)``: which policy owns a name's addresses, and whether a
# ``drop:`` rule claimed them (``DestSet.drop``).
Owner = tuple[int, bool]

# The addresses a policy learned and the DNS name chain they came from. The
# daemon keeps the chain so a reload can re-decide a name against the new
# config: an address whose name a new ``drop:`` rule claims must move from the
# routed set to the drop set, which the addresses alone cannot say.
DestCallback = Callable[[DestSet, tuple[str, ...]], Awaitable[None]]


class DnsService(Protocol):
    """F. ``start`` is also called to update a running stub (new interface)."""

    async def start(self, plan: PolicyPlan) -> None: ...

    async def stop(self, policy_id: int) -> None: ...

    def on_answer(self, cb: DestCallback) -> None:
        """``cb`` must complete before the stub releases the answer."""


class RuleMatcher(Protocol):
    """G."""

    def match(self, domain: str) -> int | None: ...

    def static_sets(self) -> list[DestSet]: ...


RuleMatcherFactory = Callable[[Config], RuleMatcher]


@runtime_checkable
class ChainMatcher(Protocol):
    """A matcher that decides a whole CNAME chain, not one name at a time."""

    def match_chain(self, *domains: str) -> int | None: ...


@runtime_checkable
class DecidingMatcher(Protocol):
    """A matcher that also says whether a ``drop:`` rule claimed the chain."""

    def decide_chain(self, *domains: str) -> Owner | None: ...


@runtime_checkable
class ScopedMatcher(Protocol):
    """A matcher that can be narrowed to one policy's rules."""

    def scoped(self, policy_id: int) -> RuleMatcher: ...


def match_chain(matcher: RuleMatcher, domains: tuple[str, ...]) -> int | None:
    """The policy that owns a name chain, or None when no policy claims it."""
    if isinstance(matcher, ChainMatcher):
        return matcher.match_chain(*domains)
    # Phase 0 matchers compare individual names. Policy IDs follow config order.
    matches = (matcher.match(domain) for domain in domains)
    return min((match for match in matches if match is not None), default=None)


def decide_chain(matcher: RuleMatcher, domains: tuple[str, ...]) -> Owner | None:
    """The owner of a chain's addresses; a ``drop:`` match counts as one."""
    if isinstance(matcher, DecidingMatcher):
        return matcher.decide_chain(*domains)
    policy_id = match_chain(matcher, domains)
    return None if policy_id is None else (policy_id, False)
