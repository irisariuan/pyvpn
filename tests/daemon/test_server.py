"""Socket access control: who may talk to the daemon, and under what mode."""

from __future__ import annotations

import asyncio
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from pyvpn.daemon import server as server_module
from pyvpn.daemon.server import (
    FALLBACK_SOCKET_MODE,
    SOCKET_MODE,
    ApiServer,
    socket_group_id,
)


async def _handler(_method: str, _params: dict[str, Any], _peer: Any) -> dict[str, Any]:
    return {}


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _start(tmp_path: Path, **kwargs: Any) -> ApiServer:
    socket_path = tmp_path / "run" / "pyvpn.sock"
    server = ApiServer(socket_path, _handler, **kwargs)
    asyncio.run(server.start())
    return server


def test_group_lookup_reports_a_missing_group() -> None:
    assert socket_group_id("pyvpn-does-not-exist") is None


def test_an_unknown_group_falls_back_to_world_writable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(server_module, "socket_group_id", lambda group="pyvpn": None)
    with caplog.at_level("WARNING", logger="pyvpn.daemon.server"):
        server = _start(tmp_path, group="absent")
    try:
        # A manual run still works, but the operator is told the socket is open
        # to every local user until the group exists.
        assert _mode(server.path) == FALLBACK_SOCKET_MODE
        assert server.mode == FALLBACK_SOCKET_MODE
        assert "world-writable" in caplog.text
    finally:
        asyncio.run(server.close())


def test_a_present_group_restricts_the_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server_module, "socket_group_id", lambda group="pyvpn": os.getgid())
    server = _start(tmp_path, group="pyvpn")
    try:
        assert _mode(server.path) == SOCKET_MODE
        # The socket belongs to the daemon's group so a member can connect.
        assert server.path.stat().st_gid == os.getgid()
    finally:
        asyncio.run(server.close())


def test_a_directory_the_daemon_creates_is_narrowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server_module, "socket_group_id", lambda group="pyvpn": os.getgid())
    server = _start(tmp_path, group="pyvpn")  # tmp_path/run does not exist yet
    try:
        assert stat.S_IMODE(server.path.parent.stat().st_mode) == 0o750
    finally:
        asyncio.run(server.close())


def test_a_pre_existing_parent_keeps_its_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A caller-supplied socket dir is not the daemon's to narrow.

    The netns end-to-end test hands the daemon a 0755 tmpdir so an unprivileged
    client can reach the socket; narrowing it to 0750 locked that client out.
    """
    monkeypatch.setattr(server_module, "socket_group_id", lambda group="pyvpn": os.getgid())
    parent = tmp_path / "run"
    parent.mkdir(mode=0o755)
    os.chmod(parent, 0o755)
    server = _start(tmp_path, group="pyvpn")
    try:
        assert stat.S_IMODE(parent.stat().st_mode) == 0o755
        assert _mode(server.path) == SOCKET_MODE  # the socket is still restricted
    finally:
        asyncio.run(server.close())


def test_binding_does_not_depend_on_the_process_umask(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server_module, "socket_group_id", lambda group="pyvpn": os.getgid())
    previous = os.umask(0o000)  # a permissive umask would create a 0o777 socket
    try:
        server = _start(tmp_path, group="pyvpn")
    finally:
        os.umask(previous)
    try:
        assert _mode(server.path) == SOCKET_MODE
    finally:
        asyncio.run(server.close())


def test_an_explicit_mode_still_wins_for_tests(tmp_path: Path) -> None:
    server = _start(tmp_path, mode=0o600)
    try:
        assert _mode(server.path) == 0o600
    finally:
        asyncio.run(server.close())


def test_a_directory_the_daemon_creates_belongs_to_the_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """0750 is only traversable by members if the directory is theirs too."""
    monkeypatch.setattr(server_module, "socket_group_id", lambda group="pyvpn": os.getgid())
    server = _start(tmp_path, group="pyvpn")
    try:
        assert server.path.parent.stat().st_gid == os.getgid()
    finally:
        asyncio.run(server.close())


def test_a_failed_socket_chown_is_not_swallowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """0660 on the wrong group locks every intended client out silently."""
    monkeypatch.setattr(server_module, "socket_group_id", lambda group="pyvpn": os.getgid())

    def refuse(path: object, *args: object, **kwargs: object) -> None:
        raise PermissionError("chown: operation not permitted")

    monkeypatch.setattr(server_module.os, "chown", refuse)
    socket_path = tmp_path / "run" / "pyvpn.sock"
    server = ApiServer(socket_path, _handler, group="pyvpn")
    with pytest.raises(PermissionError, match="operation not permitted"):
        asyncio.run(server.start())
