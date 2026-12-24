"""Optional TCP reachability probes through target interfaces.

This module is OS-agnostic: it parses probe endpoints and runs probes, but
binding a socket to an interface is platform-specific (``SO_BINDTODEVICE`` on
Linux, ``IP_BOUND_IF`` on macOS, see PLAN.md §2.1). The caller passes a
:data:`Connector` from ``pyvpn.platform.<os>``; on Linux that is
:func:`pyvpn.platform.linux.netlink.tcp_connect_bound`.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections.abc import Callable, Sequence

log = logging.getLogger(__name__)

Connector = Callable[[str, str, int, float], bool]
"""``connect(interface, host, port, timeout)``: whether a TCP connect bound to
``interface`` succeeds. ``host`` is always an IP literal. Blocking; it is run
in a worker thread."""


def parse_probe(endpoint: str) -> tuple[str, int]:
    """Parse a probe endpoint in ``host:port`` form.

    Only IP literals are accepted: resolving a hostname would go through the
    system resolver, i.e. over the default route, outside the target.
    """

    host, separator, port_text = endpoint.rpartition(":")
    if not separator or not host or not port_text:
        raise ValueError(f"invalid probe endpoint: {endpoint!r}")
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError as exc:
        raise ValueError("probe targets must use IP literals") from exc
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError(f"invalid probe port: {port}")
    return str(address), port


async def probe_target(
    interface: str,
    endpoints: Sequence[str],
    connect: Connector,
    timeout: float = 3.0,
) -> bool:
    """Return whether any endpoint is reachable through ``interface``.

    Runs the blocking ``connect`` in a worker thread so the event loop is not
    blocked.
    """

    first_error: BaseException | None = None
    for endpoint in endpoints:
        # A malformed endpoint is a configuration error, not a failed probe.
        host, port = parse_probe(endpoint)
        try:
            if await asyncio.to_thread(connect, interface, host, port, timeout):
                return True
        except Exception as exc:
            # One unreachable endpoint must not hide the rest: a target is
            # reachable when any endpoint answers.
            if first_error is None:
                first_error = exc
            log.debug("probe endpoint %r through %s failed: %s", endpoint, interface, exc)
    if first_error is not None:
        log.warning("probe through %s failed: %s", interface, first_error)
    return False
