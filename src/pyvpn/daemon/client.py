"""Synchronous JSON-lines client for the pyvpn daemon."""

from __future__ import annotations

import json
import math
import socket
from pathlib import Path
from typing import Any, cast

from pyvpn.constants import MAX_POLICIES, SOCKET_PATH
from pyvpn.daemon.api import MAX_LINE, Error, ErrorCode, Request, Response

ERROR_CODES = frozenset(
    {"bad_request", "unknown_method", "not_found", "forbidden", "unavailable", "internal"}
)


def _decode_response_boundary(line: bytes) -> Response:
    """validate the daemon response envelope before using shared dataclasses."""

    def reject_constant(value: str) -> None:
        raise ValueError(f"invalid JSON constant: {value}")

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    decoded = json.loads(
        line,
        parse_constant=reject_constant,
        object_pairs_hook=reject_duplicate_keys,
    )
    if not isinstance(decoded, dict):
        raise ValueError("daemon response must be a JSON object")
    if set(decoded) - {"id", "ok", "result", "error"}:
        raise ValueError("daemon response contains unknown fields")
    if "id" not in decoded or type(decoded["id"]) is not int:
        raise ValueError("daemon response id must be an integer")
    if "ok" not in decoded or type(decoded["ok"]) is not bool:
        raise ValueError("daemon response ok must be a boolean")

    response_id = decoded["id"]
    ok = decoded["ok"]
    if ok:
        if "error" in decoded or "result" not in decoded:
            raise ValueError("successful daemon response requires result and no error")
        return Response(id=response_id, ok=True, result=decoded["result"])

    if "result" in decoded or "error" not in decoded:
        raise ValueError("error daemon response requires error and no result")
    error = decoded["error"]
    if not isinstance(error, dict) or set(error) != {"code", "message"}:
        raise ValueError("daemon error must contain code and message")
    code = error["code"]
    message = error["message"]
    if code not in ERROR_CODES:
        raise ValueError("daemon error code is invalid")
    if not isinstance(message, str):
        raise ValueError("daemon error message must be a string")
    return Response(
        id=response_id,
        ok=False,
        error=Error(cast(ErrorCode, code), message),
    )


class DaemonClientError(RuntimeError):
    """base class for daemon client failures."""


class DaemonUnavailable(DaemonClientError):
    """the daemon could not be contacted or returned no complete response."""


class DaemonTimeout(DaemonUnavailable):
    """the daemon accepted the connection but did not answer in time.

    A kill switch armed on a link that has gone down makes ``reload`` and
    ``status`` wait for the apply; a timeout there is not the same as a daemon
    that is not running, and the operator needs to tell them apart.
    """


class DaemonProtocolError(DaemonClientError):
    """the daemon returned an invalid JSON-lines response."""


class DaemonRequestError(DaemonClientError):
    """the daemon rejected one request."""

    def __init__(self, error: Error) -> None:
        super().__init__(error.message)
        self.error = error


# Requests that can wait on the daemon's own work (an apply, a config reload,
# the audit sweep) get a longer budget than a plain query. Keep these below the
# server's idle_timeout so a healthy daemon is never mistaken for a hung one.
SLOW_TIMEOUT = 30.0
"""Budget for a request that waits on an apply, a reload or the audit."""


class DaemonClient:
    """send JSON-lines requests over the daemon Unix socket."""

    def __init__(
        self,
        socket_path: str | Path = SOCKET_PATH,
        *,
        timeout: float = 2.0,
        slow_timeout: float = SLOW_TIMEOUT,
    ) -> None:
        for label, value in (("daemon timeout", timeout), ("daemon slow timeout", slow_timeout)):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{label} must be a finite positive number")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{label} must be a finite positive number")
        if slow_timeout < timeout:
            raise ValueError("daemon slow timeout must not be shorter than the timeout")
        self.socket_path = str(socket_path)
        self.timeout = float(timeout)
        self.slow_timeout = float(slow_timeout)
        self._next_id = 1

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        """send one daemon request and return its result.

        ``timeout`` defaults to the client's ``timeout``; pass ``slow_timeout``
        for a request that runs an apply or a reload.
        """
        budget = self.timeout if timeout is None else timeout
        request_id = self._next_id
        self._next_id += 1
        request = Request(request_id, method, params or {})

        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as daemon:
                daemon.settimeout(budget)
                daemon.connect(self.socket_path)
                daemon.sendall(request.encode())
                with daemon.makefile("rb") as stream:
                    line = stream.readline(MAX_LINE + 1)
        except TimeoutError as exc:
            raise DaemonTimeout(
                f"pyvpn daemon did not answer {method!r} within {budget:g}s: {exc}"
            ) from exc
        except OSError as exc:
            raise DaemonUnavailable(f"cannot contact pyvpn daemon: {exc}") from exc

        if not line:
            raise DaemonUnavailable("daemon returned an empty response")
        if len(line) > MAX_LINE:
            raise DaemonUnavailable("daemon returned an oversized response")
        if not line.endswith(b"\n"):
            raise DaemonProtocolError("daemon returned a response without a newline")

        try:
            response = _decode_response_boundary(line)
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise DaemonProtocolError("daemon returned an invalid response") from exc

        if response.id != request_id:
            raise DaemonProtocolError(
                f"daemon returned response id {response.id!r}; expected {request_id}"
            )
        if not response.ok:
            error = response.error
            if error is None:
                raise DaemonProtocolError("daemon returned an error without details")
            raise DaemonRequestError(error)
        return response.result

    def status(self) -> Any:
        # The daemon answers status from its committed plan; it never waits.
        return self.request("status")

    def apps(self) -> Any:
        return self.request("apps")

    def reload(self) -> Any:
        # A reload applies the new config, which can wait on the backend.
        return self.request("reload", timeout=self.slow_timeout)

    def place_pid(self, pid: int, policy: str | int) -> Any:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("pid must be a positive integer")
        if isinstance(policy, bool) or not isinstance(policy, (str, int)):
            raise ValueError("policy must be a non-empty name or policy id")
        if isinstance(policy, int):
            if not 1 <= policy <= MAX_POLICIES:
                raise ValueError(f"policy id must be between 1 and {MAX_POLICIES}")
        elif not policy.strip():
            raise ValueError("policy name must not be empty")
        # Placement waits for the policy's rules to be installed.
        return self.request("place_pid", {"pid": pid, "policy": policy}, timeout=self.slow_timeout)

    def disable(self) -> Any:
        # Removing rules runs a backend apply.
        return self.request("disable", timeout=self.slow_timeout)

    def enable(self) -> Any:
        return self.request("enable", timeout=self.slow_timeout)

    def audit(self) -> Any:
        # The audit sweeps rules, stubs and interfaces.
        return self.request("audit", timeout=self.slow_timeout)
