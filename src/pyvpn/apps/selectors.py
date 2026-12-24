"""Process metadata extraction and configuration selector matching."""

from __future__ import annotations

import os
import pwd
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from pyvpn.config.models import AppGroup, AppSelector, Policy


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    exe: str | None = None
    name: str | None = None
    uid: int | None = None
    user: str | None = None
    cgroup: str = ""
    flatpak: str | None = None
    snap: str | None = None


def _read_exe(link: Path) -> str | None:
    """The process's executable path as the kernel reports it.

    Read with ``readlink``, not resolved: the target lives in the process's
    mount namespace (a Flatpak's ``/app/bin/...``) and may be gone after an
    upgrade (``... (deleted)``), and neither must hide the process. Raises
    ``FileNotFoundError`` for exited processes and kernel threads; returns
    None when the link is not readable (e.g. permission).
    """
    try:
        target = os.readlink(link)
    except FileNotFoundError:
        raise
    except OSError:
        return None
    return target.removesuffix(" (deleted)")


def read_process(pid: int, proc_root: str | Path = "/proc") -> ProcessInfo | None:
    """Read process metadata; return None when it exited or is inaccessible."""
    if pid <= 0:
        return None
    base = Path(proc_root) / str(pid)
    try:
        exe = _read_exe(base / "exe")
        name = (base / "comm").read_text(encoding="utf-8").strip()
        status = (base / "status").read_text(encoding="utf-8")
        cgroup = (base / "cgroup").read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    uid_line = next((line for line in status.splitlines() if line.startswith("Uid:")), None)
    if uid_line is None:
        return None
    try:
        uid = int(uid_line.split()[1])
        user = pwd.getpwuid(uid).pw_name
    except (ValueError, IndexError, KeyError):
        user = None
        try:
            uid = int(uid_line.split()[1])
        except (ValueError, IndexError):
            return None
    paths = [line.split(":", 2)[-1] for line in cgroup.splitlines() if ":" in line]
    joined = "\n".join(paths)
    flatpak = None
    snap = None
    for component in joined.split("/"):
        if component.startswith("app-flatpak-"):
            flatpak = component.removeprefix("app-flatpak-").split(".scope", 1)[0]
        elif component.startswith("snap."):
            bits = component.split(".")
            if len(bits) >= 3:
                snap = bits[1]
    return ProcessInfo(pid, exe, name, uid, user, joined, flatpak, snap)


class SelectorMatcher:
    """Expand groups and match process metadata against policies."""

    def __init__(self, groups: Iterable[AppGroup] = ()) -> None:
        self.groups = {group.name: group.apps for group in groups}

    def expand(self, refs: Iterable[AppSelector | str]) -> tuple[AppSelector, ...]:
        expanded: list[AppSelector] = []
        for ref in refs:
            if isinstance(ref, AppSelector):
                expanded.append(ref)
            elif ref.startswith("group:"):
                name = ref.removeprefix("group:")
                if name not in self.groups:
                    raise ValueError(f"unknown app group {name!r}")
                expanded.extend(self.groups[name])
            else:
                raise ValueError(f"invalid app reference {ref!r}")
        return tuple(expanded)

    @staticmethod
    def matches(selector: AppSelector, process: ProcessInfo) -> bool:
        # One hook per selector kind, so a new field cannot be silently
        # compared against the wrong attribute: ``ProcessInfo`` may hold
        # ``None`` for anything the reader could not determine.
        field, expected = next(iter(selector.model_dump(exclude_none=True).items()))
        checks: dict[str, Callable[[object], bool]] = {
            "exe": lambda _: process.exe == expected,
            "name": lambda _: process.name == expected,
            "unit": lambda _: any(
                part == str(expected) or part.endswith("/" + str(expected))
                for part in process.cgroup.splitlines()
            ),
            "uid": lambda _: process.uid == expected,
            "user": lambda _: process.user == expected,
            "flatpak": lambda _: (
                process.flatpak == expected
                or (process.flatpak is not None and process.flatpak.startswith(f"{expected}-"))
            ),
            "snap": lambda _: process.snap == expected,
        }
        check = checks.get(field)
        return check(expected) if check is not None else False

    def matches_policy(self, policy: Policy, process: ProcessInfo) -> bool:
        excluded = self.expand(policy.exclude_apps)
        if any(self.matches(selector, process) for selector in excluded):
            return False
        return any(self.matches(selector, process) for selector in self.expand(policy.apps))

    def matching_policy(self, policies: Iterable[Policy], process: ProcessInfo) -> int | None:
        for policy_id, policy in enumerate(policies, start=1):
            if self.matches_policy(policy, process):
                return policy_id
        return None
