"""Fixtures and helpers shared by the tests of the __PRODUCT__ image.

Nothing here is specific to __PRODUCT__: ports, user and binary come from the image config.
"""

import os
import time
from collections.abc import Generator

import podman
import pytest
from podman.domain.containers import Container

START_TIMEOUT_SECONDS = 30


def pytest_addoption(parser: pytest.Parser) -> None:
    """Add the options that select the image under test."""
    parser.addoption("--image", action="store", required=True, help="Image to test")
    parser.addoption("--tier", action="store", required=True, help="Tier of the image: hardened or locked")


@pytest.fixture(scope="session")
def podman_client() -> Generator[podman.PodmanClient, None, None]:
    """Connect to the podman socket in CONTAINER_HOST, or to the user's socket."""
    base_url = os.environ.get("CONTAINER_HOST", f"unix:///run/user/{os.getuid()}/podman/podman.sock")
    client = podman.PodmanClient(base_url=base_url)
    yield client
    client.close()


@pytest.fixture
def tier(request: pytest.FixtureRequest) -> str:
    """Return the tier of the image under test."""
    return str(request.config.getoption("--tier"))


@pytest.fixture(scope="module")
def container(podman_client: podman.PodmanClient, request: pytest.FixtureRequest) -> Generator[Container, None, None]:
    """Run the image read-only, with no capabilities, until every exposed TCP port listens."""
    container = podman_client.containers.run(
        image=request.config.getoption("--image"),
        name=f"__PRODUCT___test_{time.time_ns()}",
        detach=True,
        read_only=True,
        publish_all_ports=True,
        mounts=[{"type": "tmpfs", "source": "tmpfs", "target": "/tmp", "size": "64m"}],
        cap_drop=["ALL"],
        # podman-py passes security_opt as SELinux options; this sets no_new_privs.
        no_new_privileges=True,
        # journald stores lines after the container exits; a file has them at once.
        log_config={"Type": "k8s-file"},
    )
    try:
        wait_until_listening(container)
        yield container
    finally:
        container.remove(force=True)


def wait_until_listening(container: Container) -> None:
    """Wait until the exposed TCP ports listen; fail with the container log when they do not."""
    deadline = time.monotonic() + START_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        container.reload()
        if container.status == "running" and exposed_ports(container) <= listening_ports(container):
            return
        time.sleep(0.5)
    pytest.fail(f"Ports not listening after {START_TIMEOUT_SECONDS} s.\nLogs:\n{container_logs(container)}")


def exposed_ports(container: Container) -> set[int]:
    """Return the TCP ports the image config exposes."""
    ports = container.attrs["Config"].get("ExposedPorts") or {}
    return {int(port.removesuffix("/tcp")) for port in ports if port.endswith("/tcp")}


def listening_ports(container: Container) -> set[int]:
    """Return the TCP ports in LISTEN state (0A) in the container, over IPv4 and IPv6."""
    exit_code, output = exec_text(container, ["cat", "/proc/net/tcp", "/proc/net/tcp6"])
    assert exit_code == 0, f"Reading /proc/net/tcp failed: {output}"
    rows = [line.split() for line in output.splitlines()]
    return {int(fields[1].rsplit(":", 1)[1], 16) for fields in rows if fields[3] == "0A"}


def host_port(container: Container, port: int) -> int:
    """Return the host port mapped to a container TCP port."""
    return int(container.ports[f"{port}/tcp"][0]["HostPort"])


def exec_text(container: Container, cmd: list[str]) -> tuple[int, str]:
    """Run cmd in the container as the image user; return exit code and stdout plus stderr."""
    user = container.attrs["Config"]["User"]
    exit_code, (stdout, stderr) = container.exec_run(cmd, user=user, demux=True)
    return exit_code, (stdout or b"").decode() + (stderr or b"").decode()


def process_status(container: Container, pid: int = 1) -> dict[str, str]:
    """Return the fields of /proc/<pid>/status of a process in the container."""
    exit_code, output = exec_text(container, ["cat", f"/proc/{pid}/status"])
    assert exit_code == 0, f"Reading /proc/{pid}/status failed: {output}"
    fields = (line.split(":", 1) for line in output.splitlines() if ":" in line)
    return {key: value.strip() for key, value in fields}


def container_logs(container: Container) -> str:
    """Return the container log as text, whether podman-py yields bytes or chunks."""
    raw = container.logs(stdout=True, stderr=True)
    return raw.decode() if isinstance(raw, bytes) else b"".join(raw).decode()
