"""Security contract of every image: user, privileges, filesystem, ports, binary hardening."""

import io
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest
from podman.domain.containers import Container

from conftest import exec_text, exposed_ports, listening_ports, process_status

NETWORK_CLIENTS = {"curl", "wget", "nc", "netcat", "telnet", "ftp"}
SHELLS = {"sh", "bash", "zsh", "ash", "dash"}


class TestRuntime:
    """What the kernel enforces on the main process (pid 1)."""

    def test_non_root(self, container: Container) -> None:
        """No uid or gid of the process is root: real, effective, saved, filesystem."""
        status = process_status(container)
        assert "0" not in status["Uid"].split(), f"Uid {status['Uid']}"
        assert "0" not in status["Gid"].split(), f"Gid {status['Gid']}"

    def test_no_new_privileges(self, container: Container) -> None:
        """The process runs with no_new_privs, so it cannot gain privileges on exec."""
        assert process_status(container)["NoNewPrivs"] == "1"

    @pytest.mark.parametrize("capability_set", ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"])
    def test_no_capabilities(self, container: Container, capability_set: str) -> None:
        """The image works with every capability dropped."""
        assert int(process_status(container)[capability_set], 16) == 0

    def test_read_only_root(self, container: Container) -> None:
        """The image works with its root filesystem mounted read-only."""
        exit_code, output = exec_text(container, ["cat", "/proc/self/mounts"])
        assert exit_code == 0, output
        roots = [fields[3].split(",") for fields in map(str.split, output.splitlines()) if fields[1] == "/"]
        assert roots and "ro" in roots[-1], f"Options of /: {roots}"

    def test_only_exposed_ports_listen(self, container: Container) -> None:
        """The process listens on the ports the image declares and on no other."""
        assert listening_ports(container) == exposed_ports(container)


class TestContents:
    """What the image holds."""

    def test_accounts(self, container: Container) -> None:
        """The image user has a name, and no account has a login shell."""
        exit_code, output = exec_text(container, ["id", "-un"])
        assert exit_code == 0 and output.strip() == "nobody", output
        exit_code, output = exec_text(container, ["cat", "/etc/passwd"])
        assert exit_code == 0, output
        assert {entry.split(":")[6] for entry in output.splitlines()} == {"/sbin/nologin"}

    def test_no_network_clients(self, container: Container) -> None:
        """/bin, the only PATH entry, holds no network client."""
        assert not NETWORK_CLIENTS & commands(container)

    def test_shell(self, container: Container, tier: str) -> None:
        """The hardened tier has a shell for debugging; the locked tier has none."""
        assert bool(SHELLS & commands(container)) == (tier == "hardened")


def commands(container: Container) -> set[str]:
    """Return the names in /bin of the image."""
    exit_code, output = exec_text(container, ["ls", "-1", "/bin"])
    assert exit_code == 0, output
    return set(output.split())


@pytest.fixture(scope="module")
def binary(container: Container, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Copy the entrypoint of the image to the host."""
    entrypoint = container.attrs["Config"]["Entrypoint"][0]
    chunks, _ = container.get_archive(entrypoint)
    with tarfile.open(fileobj=io.BytesIO(b"".join(chunks))) as archive:
        stream = archive.extractfile(archive.getmembers()[0])
        assert stream is not None, f"{entrypoint} is not a regular file in the image"
        path = tmp_path_factory.mktemp("elf") / "binary"
        path.write_bytes(stream.read())
    return path


def readelf(path: Path, *options: str) -> str:
    """Return the output of readelf, which the devShell of the line provides."""
    tool = shutil.which("readelf")
    assert tool is not None, "readelf is not on PATH: run the tests in the devShell of the line"
    result = subprocess.run([tool, "-W", *options, str(path)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, f"readelf {options} failed: {result.stderr}"
    return result.stdout


class TestBinary:
    """Hardening of the entrypoint binary, read on the host."""

    def test_pie(self, binary: Path) -> None:
        """The binary is position independent: ET_DYN with the PIE flag."""
        assert re.search(r"Type:\s+DYN\b", readelf(binary, "-h"))
        assert re.search(r"\(FLAGS_1\).*\bPIE\b", readelf(binary, "-d"))

    def test_full_relro(self, binary: Path) -> None:
        """The binary has a RELRO segment and binds every symbol at start."""
        assert "GNU_RELRO" in readelf(binary, "-l")
        assert re.search(r"\bBIND_NOW\b|\(FLAGS_1\).*\bNOW\b", readelf(binary, "-d"))

    def test_stack_canary(self, binary: Path) -> None:
        """The binary references the stack protector failure handler."""
        assert "__stack_chk_fail" in readelf(binary, "--dyn-syms")

    def test_nx_stack(self, binary: Path) -> None:
        """The stack segment is present and not executable."""
        stack = [line.split() for line in readelf(binary, "-l").splitlines() if "GNU_STACK" in line]
        # Columns: type, offset, vaddr, paddr, filesz, memsz, flags (one or more), align.
        assert stack and "E" not in "".join(stack[0][6:-1]), f"GNU_STACK: {stack}"

    def test_fortify_source(self, binary: Path) -> None:
        """The binary calls fortified libc functions."""
        assert re.search(r"\b__\w+_chk\b", readelf(binary, "--dyn-syms"))
