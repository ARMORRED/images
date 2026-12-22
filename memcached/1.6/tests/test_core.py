"""Function of the memcached image, seen by a client of the text protocol."""

import json
import socket
from collections.abc import Generator
from pathlib import Path
from typing import BinaryIO

import pytest
from podman.domain.containers import Container

from conftest import exec_text, host_port

VERSION = json.loads((Path(__file__).parent.parent / "version.json").read_text())["version"]


@pytest.fixture
def client(container: Container) -> Generator[BinaryIO, None, None]:
    """Open a connection to the published port, with an empty cache."""
    with socket.create_connection(("127.0.0.1", host_port(container, 11211)), timeout=5) as connection:
        with connection.makefile("rwb", buffering=0) as stream:
            assert ask(stream, "flush_all") == "OK"
            yield stream


def ask(stream: BinaryIO, request: str) -> str:
    """Send one request; return the first line of the reply."""
    stream.write(f"{request}\r\n".encode())
    return stream.readline().decode().rstrip("\r\n")


def test_version(client: BinaryIO) -> None:
    """The server is the version that version.json names."""
    assert ask(client, "version") == f"VERSION {VERSION}"


def test_set_get_delete(client: BinaryIO) -> None:
    """A value is stored, read back and deleted."""
    assert ask(client, "set key 0 60 5\r\nvalue") == "STORED"
    assert ask(client, "get key") == "VALUE key 0 5"
    assert [client.readline(), client.readline()] == [b"value\r\n", b"END\r\n"]
    assert ask(client, "delete key") == "DELETED"
    assert ask(client, "get key") == "END"


@pytest.mark.parametrize("option", ["--enable-sasl", "ext_path", "proxy_config"])
def test_optional_feature(container: Container, tier: str, option: str) -> None:
    """The hardened tier has the optional features of upstream; the locked tier does not."""
    exit_code, output = exec_text(container, ["memcached", "--help"])
    assert exit_code == 0, output
    assert (option in output) == (tier == "hardened"), output


def test_tls_is_available(container: Container) -> None:
    """Both tiers can serve TLS."""
    exit_code, output = exec_text(container, ["memcached", "--help"])
    assert exit_code == 0 and "--enable-ssl" in output, output


def test_stops_on_sigterm(container: Container) -> None:
    """Memcached exits by itself on SIGTERM, before podman kills it."""
    container.stop(timeout=10)
    container.reload()
    assert container.attrs["State"]["ExitCode"] != 137
