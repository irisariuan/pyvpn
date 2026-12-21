"""Probe endpoint iteration: one failing endpoint must not hide the rest."""

from __future__ import annotations

import asyncio
import logging

import pytest

from pyvpn.targets.probes import parse_probe, probe_target


def test_parse_probe_accepts_ip_literals_and_rejects_hostnames() -> None:
    assert parse_probe("192.0.2.1:443") == ("192.0.2.1", 443)
    assert parse_probe("[2001:db8::1]:853") == ("2001:db8::1", 853)
    with pytest.raises(ValueError, match="IP literals"):
        parse_probe("vpn.example:443")


def test_probe_target_continues_past_a_raising_endpoint() -> None:
    calls: list[str] = []

    def connect(interface: str, host: str, port: int, timeout: float) -> bool:
        calls.append(host)
        if host == "192.0.2.1":
            raise OSError("network unreachable")
        return True

    assert asyncio.run(probe_target("wg0", ("192.0.2.1:443", "192.0.2.2:443"), connect))
    assert calls == ["192.0.2.1", "192.0.2.2"]


def test_probe_target_is_false_when_every_endpoint_raises(caplog: pytest.LogCaptureFixture) -> None:
    def connect(interface: str, host: str, port: int, timeout: float) -> bool:
        raise OSError("network unreachable")

    with caplog.at_level(logging.WARNING):
        assert not asyncio.run(probe_target("wg0", ("192.0.2.1:443", "192.0.2.2:443"), connect))
    # The first error is logged so an operator can tell why the probe failed.
    assert "network unreachable" in caplog.text
