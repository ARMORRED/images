"""Security hardening tests for Nginx images."""

import io
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest
from podman.domain.containers import Container

from conftest import exec_text, process_status

# The --with- module and feature flags `nginx -V` of the upstream image of this line reports.
UPSTREAM_MODULES = [
    "compat",
    "control-api",
    "http_json_module",
    "file-aio",
    "threads",
    "http_addition_module",
    "http_auth_request_module",
    "http_dav_module",
    "http_flv_module",
    "http_gunzip_module",
    "http_gzip_static_module",
    "http_mp4_module",
    "http_random_index_module",
    "http_realip_module",
    "http_secure_link_module",
    "http_slice_module",
    "http_ssl_module",
    "http_stub_status_module",
    "http_sub_module",
    "http_v2_module",
    "http_v3_module",
    "mail",
    "mail_ssl_module",
    "stream",
    "stream_realip_module",
    "stream_ssl_module",
    "stream_ssl_preread_module",
]

# Prefixes of the flags the locked tier leaves out.
LOCKED_DROPS = ("stream", "mail", "http_dav_module", "control-api")


class TestDependencyVersions:
    """Minimum versions of the linked libraries."""

    def test_openssl_version(self, container: Container) -> None:
        """nginx is built with OpenSSL 3.5.10 or newer."""
        exit_code, output = exec_text(container, ["nginx", "-V"])
        assert exit_code == 0
        match = re.search(r"built with OpenSSL (\d+)\.(\d+)\.(\d+)", output)
        assert match, f"No OpenSSL version in:\n{output}"
        assert tuple(map(int, match.groups())) >= (3, 5, 10), match.group(0)
        assert "running with OpenSSL" not in output, output


class TestSecurityHardening:
    """Test security hardening features."""

    def test_runs_as_non_root(self, container: Container) -> None:
        """Test that the nginx master (pid 1) has no root uid or gid, real, effective or saved."""
        status = process_status(container)

        uids = status["Uid"].split()
        gids = status["Gid"].split()

        assert "0" not in uids, f"nginx master runs with uid 0: Uid {uids}"
        assert "0" not in gids, f"nginx master runs with gid 0: Gid {gids}"
        print(f"[+] nginx master runs as non-root (Uid {uids}, Gid {gids})")

    def test_user_names_resolve(self, container: Container) -> None:
        """Test that /etc/passwd and /etc/group name the image user, with no login shell."""
        exit_code, output = exec_text(container, ["id", "-un"])
        assert exit_code == 0, f"id -un failed: {output}"
        assert output.strip() == "nobody"

        exit_code, output = exec_text(container, ["id", "-gn"])
        assert exit_code == 0, f"id -gn failed: {output}"
        assert output.strip() == "nobody"

        exit_code, output = exec_text(container, ["cat", "/etc/passwd"])
        assert exit_code == 0
        for entry in output.splitlines():
            shell = entry.split(":")[6]
            assert shell == "/sbin/nologin", f"Login shell in /etc/passwd: {entry}"
        print("[+] uid 65534 resolves to nobody, no account has a login shell")

    def test_minimal_installed_packages(self, container: Container) -> None:
        """Test that no network client tool is installed in /bin, the image's only PATH entry."""
        unnecessary_tools = {"curl", "wget", "nc", "netcat", "telnet", "ftp"}

        exit_code, output = exec_text(container, ["ls", "-1", "/bin"])
        assert exit_code == 0, f"Listing /bin failed: {output}"

        found = unnecessary_tools & set(output.split())
        assert not found, f"Unnecessary tools found in image: {sorted(found)}"
        print("[+] No unnecessary tools found in image")

    def test_read_only_root_filesystem(self, container: Container) -> None:
        """Test that the kernel mounts the root filesystem read-only."""
        exit_code, output = exec_text(container, ["cat", "/proc/self/mounts"])
        assert exit_code == 0, f"Reading mounts failed: {output}"

        root_options = [
            fields[3].split(",") for fields in (line.split() for line in output.splitlines()) if fields[1] == "/"
        ]

        assert root_options, "No mount for / in /proc/self/mounts"
        assert "ro" in root_options[-1], f"Root filesystem is mounted {root_options[-1]}"
        print("[+] Root filesystem is read-only")

    def test_tmpfs_writable(self, container: Container) -> None:
        """Test that tmpfs mounts are writable."""
        # /tmp should be writable
        exit_code, output = exec_text(container, ["touch", "/tmp/test-file"])

        assert exit_code == 0, f"Failed to write to /tmp: {output}"

        # Clean up
        exec_text(container, ["rm", "/tmp/test-file"])
        print("[+] tmpfs mounts are writable")


class TestTierDifferences:
    """Test differences between hardened and locked tiers."""

    def test_shell_availability(self, container: Container, tier: str) -> None:
        """Test shell availability based on tier."""
        shells = ["/bin/bash", "/bin/sh", "/bin/zsh"]

        if tier == "hardened":
            # Hardened tier should have bash available
            exit_code, _ = exec_text(container, ["test", "-f", "/bin/bash"])
            assert exit_code == 0, "Bash should be available in hardened tier"
            print("[+] Bash available in hardened tier")
        elif tier == "locked":
            # Locked tier should NOT have any shells
            for shell in shells:
                exit_code, _ = exec_text(container, ["test", "-f", shell])
                assert exit_code != 0, (
                    f"Shell {shell} should not be available in locked tier"
                )
            print("[+] No shells available in locked tier")

    @pytest.mark.parametrize("flag", UPSTREAM_MODULES)
    def test_upstream_module(self, container: Container, tier: str, flag: str) -> None:
        """The hardened tier has every module of upstream; the locked tier lacks only what it drops."""
        exit_code, output = exec_text(container, ["nginx", "-V"])
        assert exit_code == 0
        present = f"--with-{flag}" in output.split()
        expected = tier == "hardened" or not flag.startswith(LOCKED_DROPS)
        assert present == expected, f"{flag} present: {present} in {tier}"

    @pytest.mark.parametrize("module", ["stream", "mail", "http_xslt_module", "http_dav_module", "control-api"])
    def test_optional_module(self, container: Container, tier: str, module: str) -> None:
        """The hardened tier has the optional modules of upstream; the locked tier does not."""
        exit_code, output = exec_text(container, ["nginx", "-V"])
        assert exit_code == 0
        present = f"--with-{module}" in output.split()
        assert present == (tier == "hardened"), f"{module} present: {present} in {tier}"


def readelf(binary: Path, *options: str) -> str:
    """Return the output of the host readelf for binary; fail the test when it cannot run."""
    tool = shutil.which("readelf")
    if tool is None:
        pytest.fail("[-] readelf is not on the host PATH: run the tests in the line's devShell")
    result = subprocess.run([tool, "-W", *options, str(binary)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, f"readelf {options} failed: {result.stderr}"
    return result.stdout


@pytest.fixture(scope="module")
def nginx_binary(container: Container, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Copy the binary of the image's entrypoint to a host temp directory."""
    entrypoint = container.attrs["Config"]["Entrypoint"][0]
    chunks, _ = container.get_archive(entrypoint)
    with tarfile.open(fileobj=io.BytesIO(b"".join(chunks))) as archive:
        stream = archive.extractfile(archive.getmembers()[0])
        assert stream is not None, f"{entrypoint} is not a regular file in the image"
        binary = tmp_path_factory.mktemp("elf") / "nginx"
        binary.write_bytes(stream.read())
    return binary


class TestBinaryHardening:
    """Test hardening of the nginx binary, inspected on the host."""

    def test_binary_is_pie(self, nginx_binary: Path) -> None:
        """Test that nginx is a position independent executable (ET_DYN with the PIE flag)."""
        header = readelf(nginx_binary, "-h")
        dynamic = readelf(nginx_binary, "-d")

        assert re.search(r"Type:\s+DYN\b", header), f"Binary is not ET_DYN:\n{header}"
        assert re.search(r"\(FLAGS_1\).*\bPIE\b", dynamic), f"DF_1_PIE is not set:\n{dynamic}"
        print("[+] Binary is PIE")

    def test_full_relro(self, nginx_binary: Path) -> None:
        """Test full RELRO: a GNU_RELRO segment and immediate binding."""
        segments = readelf(nginx_binary, "-l")
        dynamic = readelf(nginx_binary, "-d")

        assert "GNU_RELRO" in segments, f"No GNU_RELRO segment:\n{segments}"
        assert re.search(r"\bBIND_NOW\b|\(FLAGS_1\).*\bNOW\b", dynamic), f"BIND_NOW is not set:\n{dynamic}"
        print("[+] Full RELRO is enabled")

    def test_stack_canary(self, nginx_binary: Path) -> None:
        """Test that nginx references the stack protector failure handler."""
        symbols = readelf(nginx_binary, "--dyn-syms")

        assert "__stack_chk_fail" in symbols, "__stack_chk_fail is not referenced: no stack canary"
        print("[+] Stack canary protection is enabled")

    def test_nx_stack(self, nginx_binary: Path) -> None:
        """Test that the GNU_STACK segment exists and is not executable."""
        segments = readelf(nginx_binary, "-l")

        stack = [line.split() for line in segments.splitlines() if line.strip().startswith("GNU_STACK")]
        assert stack, "No GNU_STACK segment: the stack may be executable"
        # Columns: type, offset, vaddr, paddr, filesz, memsz, flags (one or more), align.
        flags = "".join(stack[0][6:-1])
        assert "E" not in flags, f"Stack is executable: GNU_STACK flags {flags}"
        print(f"[+] Stack is not executable (GNU_STACK {flags})")

    def test_fortify_source(self, nginx_binary: Path) -> None:
        """Test that nginx calls fortified libc functions (__*_chk)."""
        symbols = readelf(nginx_binary, "--dyn-syms")

        fortified = sorted(set(re.findall(r"\b__\w+_chk\b", symbols)))
        assert fortified, "No __*_chk symbol: FORTIFY_SOURCE is not in effect"
        print(f"[+] Fortified calls: {', '.join(fortified)}")


def listening_ports(table: str) -> set[int]:
    """Return the ports in LISTEN state (0A) of a /proc/net/tcp or tcp6 table."""
    rows = (line.split() for line in table.splitlines()[1:])
    return {int(fields[1].rsplit(":", 1)[1], 16) for fields in rows if fields[3] == "0A"}


class TestNetworkSecurity:
    """Test network-related security features."""

    def test_only_port_8080_listens(self, container: Container) -> None:
        """Test that 8080 is the only listening TCP port, over IPv4 and IPv6."""
        ports: set[int] = set()
        for path in ["/proc/net/tcp", "/proc/net/tcp6"]:
            exit_code, output = exec_text(container, ["cat", path])
            assert exit_code == 0, f"Reading {path} failed: {output}"
            ports |= listening_ports(output)

        assert ports == {8080}, f"Listening ports are {sorted(ports)}, expected only 8080"
        print("[+] Only port 8080 is listening")


class TestContainerSecurity:
    """Test container-level security configuration."""

    def test_no_new_privileges(self, container: Container) -> None:
        """Test that the kernel enforces no_new_privs on the nginx master (pid 1)."""
        status = process_status(container)

        assert status["NoNewPrivs"] == "1", f"no_new_privs not set: NoNewPrivs {status['NoNewPrivs']}"
        print("[+] no_new_privs is set on the nginx master")

    def test_capabilities_dropped(self, container: Container) -> None:
        """Test that the nginx master (pid 1) holds no capability in any set."""
        status = process_status(container)

        for capability_set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"]:
            assert int(status[capability_set], 16) == 0, f"{capability_set} is not empty: {status[capability_set]}"
        print("[+] Every capability set of the nginx master is empty")

    def test_readonly_rootfs(self, container: Container) -> None:
        """Test that root filesystem is read-only."""
        inspect = container.attrs

        readonly_rootfs = inspect.get("HostConfig", {}).get("ReadonlyRootfs", False)
        assert readonly_rootfs is True, "Root filesystem is not read-only"
        print("[+] Root filesystem is read-only (via container config)")


class TestBuildInformation:
    """Test build information."""

    def test_nginx_modules(self, container: Container) -> None:
        """Test that nginx has expected modules compiled in."""
        exit_code, output = exec_text(container, ["nginx", "-V"])

        output_str = output
        assert exit_code == 0

        # Core modules should be present
        assert "--with-http_ssl_module" in output_str, "SSL module not compiled"
        assert "--with-http_v2_module" in output_str, "HTTP/2 module not compiled"

        print("[+] Core modules (SSL, HTTP/2) are compiled in")
