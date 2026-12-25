"""Fixtures and helpers shared by the tests of the postgresql image."""

import os
import secrets
import subprocess
import time
from collections.abc import Callable, Generator
from contextlib import ExitStack
from pathlib import Path
from typing import Any

import podman
import pytest
from podman.domain.containers import Container

START_TIMEOUT_SECONDS = 60

# Random, with the characters that a shell or an SQL literal would interpret.
PASSWORD = f"""p'a"s$HOME\\s w;d--%{secrets.token_hex(8)}"""

Start = Callable[..., Container]
Secret = Callable[[str, bytes], dict[str, str | int]]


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
def cleanup() -> Generator[ExitStack, None, None]:
    """Collect what to remove at the end of the module, in reverse order of creation."""
    with ExitStack() as stack:
        yield stack


@pytest.fixture(scope="session")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bytes]:
    """Create a server certificate for 127.0.0.1 and its key; return them by file name."""
    directory = tmp_path_factory.mktemp("certificate")
    files = {name: directory / name for name in ("server.crt", "server.key")}
    command = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    command += ["-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"]
    command += ["-keyout", str(files["server.key"]), "-out", str(files["server.crt"])]
    subprocess.run(command, capture_output=True, check=True)  # noqa: S603
    return {name: Path(path).read_bytes() for name, path in files.items()}


def create_secret(
    client: podman.PodmanClient, cleanup: ExitStack, target: str, content: bytes, uid: int = 999
) -> dict[str, str | int]:
    """Create a secret; return the option that mounts it at /run/secrets/<target> for uid."""
    name = f"postgresql_test_{time.time_ns()}"
    client.secrets.create(name, content)
    cleanup.callback(client.secrets.remove, name)
    return {"source": name, "target": f"/run/secrets/{target}", "uid": uid, "gid": uid, "mode": 0o400}


@pytest.fixture(scope="module")
def secret_certificate(
    podman_client: podman.PodmanClient, cleanup: ExitStack, certificate: dict[str, bytes]
) -> list[dict[str, str | int]]:
    """Return the options that mount the server certificate and key."""
    return [create_secret(podman_client, cleanup, name, content) for name, content in certificate.items()]


@pytest.fixture(scope="module")
def start(
    podman_client: podman.PodmanClient,
    cleanup: ExitStack,
    certificate: dict[str, bytes],
    request: pytest.FixtureRequest,
) -> Start:
    """Return a function that runs the image read-only and with no capabilities.

    Its arguments are those of podman-py. The locked tier needs a certificate, which is
    mounted unless certificate is false or the caller mounts its own. image is another one
    than the image under test.
    """

    def run(command: list[str] | None = None, **options: Any) -> Container:
        settings: dict[str, Any] = {
            "name": f"postgresql_test_{time.time_ns()}",
            "read_only": True,
            # A random port of the loopback address: test servers accept no other host.
            "ports": {"5432/tcp": ("127.0.0.1", 0)},
            "mounts": [
                {"type": "tmpfs", "source": "tmpfs", "target": target, "size": "64m"}
                for target in ("/tmp", "/run/postgresql")
            ],
            "cap_drop": ["ALL"],
            # podman-py passes security_opt as SELinux options; this sets no_new_privs.
            "no_new_privileges": True,
            # journald stores lines after the container exits; a file has them at once.
            "log_config": {"Type": "k8s-file"},
        }
        image = options.pop("image", request.config.getoption("--image"))
        if options.pop("certificate", True) and request.config.getoption("--tier") == "locked":
            uid = int(str(options.get("user", "999")).split(":")[0])
            mounted = {entry["target"] for entry in options.get("secrets", [])}
            options["secrets"] = options.get("secrets", []) + [
                create_secret(podman_client, cleanup, name, content, uid)
                for name, content in certificate.items()
                if f"/run/secrets/{name}" not in mounted
            ]
        container = podman_client.containers.create(image, command, **(settings | options))
        cleanup.callback(container.remove, force=True, v=True)
        container.start()
        return container

    return run


@pytest.fixture(scope="module")
def container(start: Start) -> Container:
    """Run the image with a password, until every exposed TCP port listens."""
    container = start(environment={"POSTGRES_PASSWORD": PASSWORD})
    wait_until_listening(container)
    return container


@pytest.fixture
def secret(podman_client: podman.PodmanClient, cleanup: ExitStack) -> Secret:
    """Return a function that creates a secret and returns the option that mounts it.

    The server user can read it at /run/secrets/<target>.
    """

    def create(target: str, content: bytes) -> dict[str, str | int]:
        return create_secret(podman_client, cleanup, target, content)

    return create


@pytest.fixture
def volume(podman_client: podman.PodmanClient, cleanup: ExitStack) -> str:
    """Create a named volume; return its name."""
    volume = podman_client.volumes.create(f"postgresql_test_{time.time_ns()}")
    cleanup.callback(volume.remove, force=True)
    return volume.name


def wait_until_listening(container: Container) -> None:
    """Wait until the exposed TCP ports listen; fail with the container log when they do not."""
    deadline = time.monotonic() + START_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        container.reload()
        if container.status == "exited":
            break
        if container.status == "running" and exposed_ports(container) <= listening_ports(container):
            return
        time.sleep(0.5)
    pytest.fail(f"Ports not listening, status {container.status}.\nLogs:\n{container_logs(container)}")


def wait_until_exited(container: Container) -> int:
    """Wait until the container exits; return its exit code."""
    deadline = time.monotonic() + START_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        container.reload()
        if container.status == "exited":
            return int(container.attrs["State"]["ExitCode"])
        time.sleep(0.5)
    pytest.fail(f"The container still runs.\nLogs:\n{container_logs(container)}")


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


def exec_text(container: Container, cmd: list[str], environment: dict[str, str] | None = None) -> tuple[int, str]:
    """Run cmd in the container as the image user; return exit code and stdout plus stderr."""
    user = container.attrs["Config"]["User"]
    exit_code, (stdout, stderr) = container.exec_run(cmd, user=user, demux=True, environment=environment)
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
