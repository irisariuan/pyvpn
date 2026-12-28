"""Unix-socket JSON-lines API server (protocol in ``daemon/api.py``)."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import grp
import json
import logging
import os
import select
import socket
import stat
import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pyvpn.constants import SOCKET_PATH
from pyvpn.daemon.api import MAX_LINE, METHODS, Error, ErrorCode, Response

log = logging.getLogger(__name__)

SOCKET_GROUP = "pyvpn"
"""Unix group that may talk to the daemon (``pyvpn install`` creates it, 2c)."""
SOCKET_MODE = 0o660
"""Socket mode once the group exists: the daemon's uid and ``pyvpn`` only."""
SOCKET_DIR_MODE = 0o750
"""Directory mode for the socket's parent: no traversal for other users."""
FALLBACK_SOCKET_MODE = 0o666
"""Mode when the ``pyvpn`` group is absent, so a manual run still works.

World-writable is the historical behaviour; it is kept only for a foreground
run on a host that never ran ``pyvpn install``. The daemon logs a warning.
"""


def socket_group_id(group: str = SOCKET_GROUP) -> int | None:
    """The gid of ``group``, or None when it does not exist."""
    try:
        return grp.getgrnam(group).gr_gid
    except KeyError:
        return None


@dataclass(frozen=True)
class PeerCred:
    pid: int
    uid: int
    gid: int
    # A pidfd for ``pid`` opened when the connection was accepted. It keeps
    # referring to that process, so a later PID reuse can be detected.
    pidfd: int | None = field(default=None, compare=False)

    def same_process_alive(self) -> bool:
        """Whether the connecting process still exists (not a reused PID).

        A pidfd becomes readable once its process exits. Without a pidfd the
        identity cannot be checked, so this returns False (fail closed).
        """
        if self.pidfd is None:
            return False
        try:
            readable, _, _ = select.select([self.pidfd], [], [], 0)
        except (OSError, ValueError):
            return False
        return not readable


class ApiError(Exception):
    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code: ErrorCode = code
        self.message = message


Handler = Callable[[str, dict[str, Any], PeerCred | None], Awaitable[Any]]


def peer_cred(sock: socket.socket | None) -> PeerCred | None:
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if sock is None or so_peercred is None:
        return None
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
    except OSError:
        return None
    pid, uid, gid = struct.unpack("3i", raw)
    pidfd = None
    pidfd_open = getattr(os, "pidfd_open", None)
    if pidfd_open is not None and pid > 0:
        with contextlib.suppress(OSError):
            pidfd = pidfd_open(pid)
    return PeerCred(pid, uid, gid, pidfd)


def _owns_socket_dir(socket_path: Path) -> bool:
    """Whether ``socket_path``'s parent is the daemon's own socket directory.

    The daemon narrows and chowns its parent only when it is the documented
    socket directory. A caller-supplied path (a test tmpdir, a custom
    ``--socket``) keeps whatever mode it chose, so an unprivileged client can
    still reach the socket.
    """
    return socket_path.parent == Path(SOCKET_PATH).parent


def acquire_instance_lock(path: Path) -> int:
    """Lock the daemon instance until the caller closes the returned descriptor."""
    # This runs before ``ApiServer.start``, so it must not create the socket
    # directory with a umask-derived mode: the server would then see an
    # existing directory and skip setting the group permissions on it.
    path.parent.mkdir(mode=SOCKET_DIR_MODE, parents=True, exist_ok=True)
    lock_path = path.with_name(f"{path.name}.lock")
    # Keep this file in place so competing daemons always lock the same inode.
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException as exc:
        os.close(fd)
        if isinstance(exc, BlockingIOError):
            raise RuntimeError(f"another pyvpn daemon owns {path}") from None
        raise
    return fd


class ApiServer:
    def __init__(
        self,
        path: str | os.PathLike[str],
        handler: Handler,
        mode: int | None = None,
        *,
        group: str = SOCKET_GROUP,
    ) -> None:
        self.path = Path(path)
        self._handler = handler
        # ``mode`` is explicit in tests; production derives it from the group.
        self._mode = mode
        self._group = group
        self._gid: int | None = None
        self._created_dir = False
        self._server: asyncio.Server | None = None
        self._inode: int | None = None
        self._clients: dict[asyncio.Task[None], asyncio.StreamWriter] = {}
        self._closing = False
        self.drain_timeout = 5.0
        # The socket is reachable by the ``pyvpn`` group: bound what one member
        # can hold.
        self.max_clients = 64
        self.idle_timeout = 30.0  # seconds a connection may wait between requests

    @property
    def mode(self) -> int:
        """The socket mode this server will use (resolved on first ``start``)."""
        if self._mode is not None:
            return self._mode
        return SOCKET_MODE if self._gid is not None else FALLBACK_SOCKET_MODE

    def _resolve_access(self) -> None:
        """Pick the socket's group and mode before the server binds it."""
        if self._mode is not None:  # tests pin both
            return
        self._gid = socket_group_id(self._group)
        if self._gid is None:
            log.warning(
                "%s group not found: the daemon socket is world-writable until "
                "`pyvpn install` creates it (systemd) or you create it by hand",
                self._group,
            )

    async def start(self, *, start_serving: bool = True) -> None:
        self._resolve_access()
        # The daemon owns the documented socket directory, whether it creates
        # it here or the instance lock created it a moment earlier. Any other
        # parent (a test tmpdir, a custom --socket) keeps whatever mode its
        # caller chose, so an unprivileged client can still reach the socket.
        try:
            self.path.parent.mkdir(mode=SOCKET_DIR_MODE, parents=True, exist_ok=False)
        except FileExistsError:
            pass
        else:
            self._created_dir = True
        if _owns_socket_dir(self.path):
            self._created_dir = True
        with contextlib.suppress(FileNotFoundError):
            if not stat.S_ISSOCK(self.path.lstat().st_mode):
                raise RuntimeError(f"API socket path is occupied: {self.path}")
            if await _accepts_connections(self.path):
                raise RuntimeError(f"another pyvpn daemon is serving {self.path}")
            self.path.unlink(missing_ok=True)  # stale socket from a previous run
        self._closing = False
        # Bind under a restrictive umask: the socket exists with a mode from
        # the moment it is created, so there is no window where a wider mode or
        # the process umask applies before the chmod below.
        previous_umask = os.umask(0o077)
        try:
            self._server = await asyncio.start_unix_server(
                self._accept, path=str(self.path), limit=MAX_LINE, start_serving=start_serving
            )
        finally:
            os.umask(previous_umask)
        self._inode = self.path.stat().st_ino
        self._apply_access()

    def _apply_access(self) -> None:
        """Set the socket's group and mode; the parent too when we created it."""
        if self._created_dir and self._gid is not None:
            # 0750 alone is not enough: members also need the directory to be
            # theirs to traverse it.
            with contextlib.suppress(OSError):
                os.chown(self.path.parent, -1, self._gid)
        if self._created_dir:
            with contextlib.suppress(OSError):
                os.chmod(self.path.parent, SOCKET_DIR_MODE)
        if self._gid is not None:
            # A failed chown must be reported: mode 0660 on the wrong group
            # locks out every intended client, and suppressing it hid that.
            os.chown(self.path, -1, self._gid)
        os.chmod(self.path, self.mode)

    async def serve(self) -> None:
        assert self._server is not None
        await self._server.start_serving()

    async def close(self) -> None:
        self._closing = True
        if self._server is not None:
            self._server.close()
            for writer in self._clients.values():
                writer.close()
            clients = list(self._clients)
            if clients:
                # A request stuck in its handler (audit, reload) must not block
                # shutdown forever: wait a bit, then cancel. Config changes
                # roll back on cancellation.
                _, pending = await asyncio.wait(clients, timeout=self.drain_timeout)
                for task in pending:
                    task.cancel()
                await asyncio.gather(*clients, return_exceptions=True)
            await self._server.wait_closed()
            self._server = None
        # Remove the socket only if it is still ours, not a successor's.
        with contextlib.suppress(FileNotFoundError):
            if self._inode is not None and self.path.stat().st_ino == self._inode:
                self.path.unlink()
        self._inode = None

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._closing or len(self._clients) >= self.max_clients:
            writer.close()  # over the limit: refuse rather than exhaust descriptors
            return
        task = asyncio.create_task(self._client(reader, writer))
        self._clients[task] = writer
        task.add_done_callback(self._clients.pop)

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = peer_cred(writer.get_extra_info("socket"))
        try:
            await self._serve_client(reader, writer, peer)
        finally:
            if peer is not None and peer.pidfd is not None:
                os.close(peer.pidfd)

    async def _serve_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer: PeerCred | None
    ) -> None:
        try:
            while not self._closing:
                try:
                    line = await asyncio.wait_for(reader.readline(), self.idle_timeout)
                except TimeoutError:
                    break  # idle connection: free its descriptor and task
                except (asyncio.LimitOverrunError, ValueError):
                    writer.write(
                        Response(None, False, error=Error("bad_request", "line too long")).encode()
                    )
                    break
                if not line or self._closing:
                    break
                writer.write((await self._dispatch(line, peer)).encode())
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def _dispatch(self, line: bytes, peer: PeerCred | None) -> Response:
        rid: int | None = None
        try:
            try:
                req = json.loads(line)
            except ValueError as e:
                raise ApiError("bad_request", f"invalid JSON: {e}") from None
            if not isinstance(req, dict):
                raise ApiError("bad_request", "request must be an object")
            rid = req.get("id") if isinstance(req.get("id"), int) else None
            method = req.get("method")
            params = req.get("params") or {}
            if not isinstance(method, str) or method not in METHODS:
                raise ApiError("unknown_method", f"unknown method {method!r}")
            if not isinstance(params, dict):
                raise ApiError("bad_request", "params must be an object")
            result = await self._handler(method, params, peer)
            return Response(rid, True, result=result)
        except ApiError as e:
            return Response(rid, False, error=Error(e.code, e.message))
        except Exception as e:
            log.exception("API handler failed")
            return Response(rid, False, error=Error("internal", str(e)))


async def _accepts_connections(path: Path) -> bool:
    """Whether a live server is listening on the unix socket at ``path``."""
    try:
        _, writer = await asyncio.wait_for(asyncio.open_unix_connection(str(path)), 1.0)
    except (FileNotFoundError, ConnectionRefusedError):
        return False
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()
    return True
