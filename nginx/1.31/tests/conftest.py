"""Pytest fixtures for Nginx image testing."""

import io
import os
import socket
import subprocess
import tarfile
import time
from collections.abc import Callable, Generator
from pathlib import Path

import podman
import pytest
import requests
from podman.domain.containers import Container


def pytest_addoption(parser: pytest.Parser) -> None:
    """Add custom command line options."""
    parser.addoption(
        "--image",
        action="store",
        default="armorred/nginx:hardened",
        help="Nginx image to test",
    )
    parser.addoption(
        "--tier",
        action="store",
        default="hardened",
        help="Security tier (hardened or locked)",
    )


@pytest.fixture(scope="session")
def podman_client() -> Generator[podman.PodmanClient, None, None]:
    """Create a Podman client for the test session."""
    base_url = os.environ.get(
        "CONTAINER_HOST", f"unix:///run/user/{os.getuid()}/podman/podman.sock"
    )
    client = podman.PodmanClient(base_url=base_url)
    yield client
    client.close()


@pytest.fixture
def image(request: pytest.FixtureRequest) -> str:
    """Get the image name from command line options."""
    return request.config.getoption("--image")


@pytest.fixture
def tier(request: pytest.FixtureRequest) -> str:
    """Get the tier name from command line options."""
    return request.config.getoption("--tier")


@pytest.fixture(scope="module")
def container(
    podman_client: podman.PodmanClient,
    request: pytest.FixtureRequest,
) -> Generator[Container, None, None]:
    """
    Start an Nginx container for testing.

    The container is created with:
    - Random high port mapping for port 8080
    - tmpfs mounts for writable paths
    - Security hardening (read-only root, no new privileges, dropped caps)
    """
    image = request.config.getoption("--image")
    tier = request.config.getoption("--tier")

    print(f"\n[*] Starting Nginx container: {image} (tier: {tier})")

    try:
        # Pull image if not present
        try:
            podman_client.images.get(image)
            print(f"[*] Image {image} already present")
        except podman.errors.exceptions.ImageNotFound:
            print(f"[*] Pulling image {image}...")
            podman_client.images.pull(image)
            print(f"[+] Image {image} pulled successfully")

        # Start container with security hardening
        nginx_container = podman_client.containers.run(
            image=image,
            name=f"nginx_test_{int(time.time() * 1000)}",
            detach=True,
            remove=False,
            read_only=True,
            ports={"8080/tcp": None},  # Random host port
            mounts=[
                {"type": "tmpfs", "source": "tmpfs", "target": "/tmp", "size": "64m"},
                {
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "target": "/var/cache/nginx",
                    "size": "64m",
                },
            ],
            cap_drop=["ALL"],
            # podman-py passes security_opt as SELinux options; this sets no_new_privs.
            no_new_privileges=True,
            # journald stores lines after the container exits; a file has them at once.
            log_config={"Type": "k8s-file"},
        )

        # Wait for container to be ready
        print("[*] Waiting for Nginx to be ready...")
        max_wait = 30  # seconds
        start_time = time.time()

        while time.time() - start_time < max_wait:
            nginx_container.reload()
            if nginx_container.status == "running":
                # Try to hit the health endpoint
                try:
                    host_port = get_container_host_port(nginx_container)
                    response = requests.get(
                        f"http://127.0.0.1:{host_port}/health", timeout=2
                    )
                    if response.status_code == 200:
                        print("[+] Nginx ready and responding")
                        break
                except requests.RequestException:
                    pass
            time.sleep(1)
        else:
            # Dump logs if failed to start
            logs = get_container_logs(nginx_container)
            pytest.fail(
                f"Nginx container failed to start within {max_wait}s.\nLogs:\n{logs}"
            )

        # Attach tier information to container for tests
        nginx_container.tier = tier  # type: ignore

        yield nginx_container

    finally:
        # Cleanup
        print("[*] Stopping and removing container...")
        try:
            nginx_container.stop(timeout=10)
            nginx_container.remove()
            print("[+] Container cleaned up")
        except Exception as e:
            print(f"[-] Error during cleanup: {e}")


def get_container_host_port(container: Container, container_port: str = "8080") -> int:
    """Extract the host port for a given container port."""
    return int(container.ports[f"{container_port}/tcp"][0]["HostPort"])


def exec_text(container: Container, cmd: list[str]) -> tuple[int, str]:
    """Run cmd in the container as the image user; return exit code and stdout plus stderr.

    The output is demultiplexed, so it holds the command's text without stream frame headers.
    """
    user = container.attrs["Config"]["User"]
    exit_code, (stdout, stderr) = container.exec_run(cmd, user=user, demux=True)
    return exit_code, (stdout or b"").decode() + (stderr or b"").decode()


# The tests read the image and its processes from outside: the locked tier has no
# tool to run inside it.


def host_pid(container: Container) -> int:
    """Return the host process id of the container's process 1."""
    container.reload()
    return int(container.attrs["State"]["Pid"])


def image_paths(container: Container) -> set[str]:
    """Return every path of the container's file system, absolute."""
    result = subprocess.run(["podman", "export", container.name], capture_output=True, check=True)
    with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
        return {"/" + name.removeprefix("./").strip("/") for name in archive.getnames()}


def read_file(container: Container, path: str) -> bytes:
    """Return the content of a regular file of the container."""
    chunks, _ = container.get_archive(path)
    with tarfile.open(fileobj=io.BytesIO(b"".join(chunks))) as archive:
        stream = archive.extractfile(archive.getmembers()[0])
        assert stream is not None, f"{path} is not a regular file in the image"
        return stream.read()


def container_id(pid: int, map_name: str, host_id: int) -> int:
    """Translate a host user or group id to the id inside the user namespace of pid."""
    for line in Path(f"/proc/{pid}/{map_name}").read_text().splitlines():
        inside, outside, count = map(int, line.split())
        if outside <= host_id < outside + count:
            return inside + host_id - outside
    pytest.fail(f"[-] id {host_id} is not mapped by {map_name} of {pid}")


def process_status(container: Container) -> dict[str, str]:
    """Return the fields of /proc/<pid>/status of process 1, with ids as the container sees them."""
    pid = host_pid(container)
    lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    status = {key: value.strip() for key, value in (line.split(":", 1) for line in lines if ":" in line)}
    for key, map_name in (("Uid", "uid_map"), ("Gid", "gid_map")):
        status[key] = " ".join(str(container_id(pid, map_name, int(i))) for i in status[key].split())
    return status


class Server:
    """A container started by a test with its own configuration."""

    def __init__(self, name: str) -> None:
        self.name = name

    def port(self, port: int = 8080) -> int:
        """Return the loopback port published for a container port."""
        return int(podman_cli("port", self.name, f"{port}/tcp").stdout.strip().rsplit(":", 1)[1])

    def running(self) -> bool:
        return podman_cli("inspect", "-f", "{{.State.Running}}", self.name).stdout.strip() == "true"

    def logs(self) -> str:
        result = podman_cli("logs", self.name)
        return result.stdout + result.stderr


def podman_cli(*args: str) -> subprocess.CompletedProcess[str]:
    """Run the podman command line and return its result."""
    return subprocess.run(["podman", *args], capture_output=True, text=True, check=False, timeout=60)


Start = Callable[..., Server]


def write_files(root: Path, files: dict[str, str]) -> list[str]:
    """Write files under root and return the options that mount each at its container path."""
    options: list[str] = []
    for index, (target, content) in enumerate(files.items()):
        source = root / str(index)
        source.write_text(content)
        source.chmod(0o644)
        options += ["-v", f"{source}:{target}:ro"]
    return options


@pytest.fixture
def start(image: str, tmp_path: Path) -> Generator[Start, None, None]:
    """Start the image with files mounted, hardened the way the image documents."""
    names: list[str] = []

    def run(
        files: dict[str, str] | None = None,
        options: tuple[str, ...] = (),
        ports: tuple[int, ...] = (8080,),
        wait: bool = True,
        confined: bool = True,
    ) -> Server:
        name = f"nginx_case_{time.time_ns()}"
        root = tmp_path / name
        root.mkdir()
        publish = [arg for port in ports for arg in ("-p", f"127.0.0.1::{port}")]
        # confined=False is the default `podman run`: writable root, default capabilities.
        confinement = ["--read-only", "--cap-drop", "all", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp"]
        result = podman_cli(
            "run", "-d", "--name", name, *(confinement if confined else []), *publish,
            *write_files(root, files or {}), *options, image,
        )  # fmt: skip
        names.append(name)
        assert result.returncode == 0, f"podman run failed: {result.stderr}"
        server = Server(name)
        if wait:
            deadline = time.monotonic() + 20
            while True:
                assert server.running(), f"The server stopped:\n{server.logs()}"
                try:
                    with socket.create_connection(("127.0.0.1", server.port(ports[0])), timeout=1) as probe:
                        probe.sendall(b"GET / HTTP/1.0\r\n\r\n")
                        if not probe.recv(1):
                            raise OSError("closed without an answer")
                    break
                except OSError:
                    assert time.monotonic() < deadline, f"No answer:\n{server.logs()}"
                    time.sleep(0.2)
        return server

    yield run
    for name in names:
        podman_cli("rm", "--force", "--time", "0", name)


@pytest.fixture
def check_config(image: str, tmp_path: Path) -> Callable[[str], tuple[int, str]]:
    """Run nginx -t of the image on a configuration; return exit code and output."""

    def run(config: str) -> tuple[int, str]:
        source = tmp_path / "check.conf"
        source.write_text(config)
        source.chmod(0o644)
        result = podman_cli(
            "run", "--rm", "--read-only", "--tmpfs", "/tmp", "-v", f"{source}:/etc/check.conf:ro",
            "--entrypoint", "/bin/nginx", image, "-t", "-c", "/etc/check.conf",
        )  # fmt: skip
        return result.returncode, result.stdout + result.stderr

    return run


def get_config_path(container: Container) -> str:
    """Return the configuration file nginx reads, the same as in the upstream image."""
    return "/etc/nginx/nginx.conf"


def get_container_logs(container: Container) -> str:
    """Return the container log as text, whether podman-py yields bytes or chunks."""
    raw = container.logs(stdout=True, stderr=True)
    if isinstance(raw, bytes):
        return raw.decode()
    return b"".join(raw).decode()
