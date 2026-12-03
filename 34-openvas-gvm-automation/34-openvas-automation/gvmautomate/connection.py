"""
connection.py
-------------
Helpers for connecting to an OpenVAS / Greenbone Vulnerability Management
(GVM) daemon ("gvmd") via the GMP protocol, using the official `python-gvm`
library (https://github.com/greenbone/python-gvm).

This module only establishes and authenticates a connection. All actual
scan orchestration lives in `automation.py`.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator, Optional

from gvm.connections import TLSConnection, UnixSocketConnection
from gvm.protocols.gmp import Gmp
from gvm.transforms import EtreeCheckCommandTransform


@dataclass
class GvmConfig:
    """
    Connection settings for your own GVM/OpenVAS instance.

    Use either a Unix socket (common for a local gvmd install, e.g.
    /run/gvmd/gvmd.sock) OR a host/port TLS connection (common for a
    remote or containerized gvmd exposing its GMP TLS port, often 9390).
    """
    username: str
    password: str
    socket_path: Optional[str] = "/run/gvmd/gvmd.sock"
    host: Optional[str] = None
    port: int = 9390


@contextmanager
def gmp_session(config: GvmConfig) -> Iterator:
    """
    Context manager yielding an authenticated, version-negotiated GMP
    client object (the result of python-gvm's own `with Gmp(...) as gmp`
    pattern). Use it as:

        with gmp_session(config) as gmp:
            gmp.get_tasks()
    """
    if config.host:
        connection = TLSConnection(hostname=config.host, port=config.port)
    else:
        connection = UnixSocketConnection(path=config.socket_path)

    transform = EtreeCheckCommandTransform()
    with Gmp(connection=connection, transform=transform) as gmp:
        gmp.authenticate(config.username, config.password)
        yield gmp
