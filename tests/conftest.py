"""Shared test setup: no test may reach the network.

An autouse fixture makes internet connections and name lookups raise, so a
test cannot download data or call a service by accident, locally or in CI. A
test that really needs the network must say so with
``@pytest.mark.allow_network``. No test needs it today; one only checks that
the marker works.

Unix domain sockets stay usable because they are local inter-process
channels, not network access.
"""

from __future__ import annotations

import socket

import pytest

# Address families that reach other machines. AF_INET6 is missing on some builds.
INTERNET_FAMILIES = {socket.AF_INET, getattr(socket, "AF_INET6", socket.AF_INET)}


class NetworkBlockedError(RuntimeError):
    """Raised instead of opening a network connection during a test.

    It is not an OSError, so urllib and requests do not turn it into an
    ordinary connection failure that the code under test might swallow.
    """


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "allow_network: let this test open network connections")


def _refuse(*args, **kwargs):
    raise NetworkBlockedError(
        "network access is blocked in tests; mark the test allow_network to opt out")


@pytest.fixture(autouse=True)
def _block_network(request):
    if request.node.get_closest_marker("allow_network"):
        yield
        return
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def connect(sock, address):
        if sock.family in INTERNET_FAMILIES:
            _refuse()
        return real_connect(sock, address)

    def connect_ex(sock, address):
        if sock.family in INTERNET_FAMILIES:
            _refuse()
        return real_connect_ex(sock, address)

    # A separate MonkeyPatch so a test calling monkeypatch.undo() keeps the block.
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(socket.socket, "connect", connect)
        patch.setattr(socket.socket, "connect_ex", connect_ex)
        patch.setattr(socket, "create_connection", _refuse)
        patch.setattr(socket, "getaddrinfo", _refuse)
        yield
