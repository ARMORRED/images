"""Attacks on the built image, one per protection, and the upstream uses it has to keep.

Each test says what the locked tier stops. Where the hardened tier keeps the upstream
behaviour, the same test shows the attempt succeeding there.
"""

import re
import shutil
import socket
import ssl
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest
import requests
from podman.domain.containers import Container

from conftest import Server, Start, host_pid, image_paths, podman_cli, read_file

CheckConfig = Callable[[str], tuple[int, str]]

CONF_D = "/etc/nginx/conf.d/default.conf"
WEB_ROOT = "/usr/share/nginx/html"

# The /etc/nginx/nginx.conf of the upstream image, the file its users copy and mount.
UPSTREAM_NGINX_CONF = """
user  nginx;
worker_processes  auto;
error_log  /var/log/nginx/error.log notice;
pid        /run/nginx.pid;
events {
    worker_connections  1024;
}
http {
    include       /etc/nginx/mime.types;
    default_type  application/octet-stream;
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" '
                      '"$http_user_agent" "$http_x_forwarded_for"';
    access_log  /var/log/nginx/access.log  main;
    sendfile        on;
    keepalive_timeout  65;
    include /etc/nginx/conf.d/*.conf;
}
"""


def server(body: str, listen: str = "8080") -> str:
    """Return one server block."""
    return f"server {{ listen {listen}; {body} }}\n"


def http_config(body: str) -> str:
    """Return a complete configuration around the content of the http block."""
    return f"pid /tmp/nginx.pid;\nevents {{}}\nhttp {{ {body} }}\n"


def url(port: int, path: str = "/") -> str:
    return f"http://127.0.0.1:{port}{path}"


@pytest.fixture(scope="session")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """A certificate authority's self-signed certificate and key for the name localhost."""
    directory = tmp_path_factory.mktemp("tls")
    openssl = shutil.which("openssl")
    assert openssl, "[-] openssl is not on PATH: run the tests in the line's devShell"
    pairs = {}
    for name in ("server", "client"):
        key, crt = directory / f"{name}.key", directory / f"{name}.crt"
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(crt)],
            check=True, capture_output=True,
        )  # fmt: skip
        pairs[f"{name}.key"], pairs[f"{name}.crt"] = key.read_text(), crt.read_text()
    return pairs


def tls_files(certificates: dict[str, str]) -> dict[str, str]:
    return {f"/etc/nginx/{name}": content for name, content in certificates.items()}


TLS_SERVER = "ssl_certificate /etc/nginx/server.crt; ssl_certificate_key /etc/nginx/server.key;"


def handshake(port: int, version: ssl.TLSVersion, ciphers: str | None = None) -> bool:
    """Return whether a TLS handshake with exactly this version, and cipher, succeeds."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = version
    if ciphers:
        context.set_ciphers(ciphers)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw, context.wrap_socket(raw):
            return True
    except (ssl.SSLError, ConnectionError):
        return False


# Password file entries for the password "correct".
STRONG_HASHES = {
    "bcrypt": "$2b$05$abcdefghijklmnopqrstuuSSgfZSwfwKPbBZRnD5O0VgRw2zVgiZC",
    "yescrypt": "$y$j9T$abcdefgh$69kpazlZHUT4FsaJzrPHxV7JKBsA7FwyJAbdbDtYX67",
    "sha512-crypt": "$6$abcdefgh$xRrhnavKotRuHxJf64nkbpQJosQLSbh.68UmBSweveVmqsVd0pmhcVqlTk4EWnW1DyyxUflWDA6xYWEhPVSRG/",
}
WEAK_HASHES = {
    "plain": "{PLAIN}correct",
    "sha1": "{SHA}MXmmXv8lI7veU8mbKZtxnBCjUjU=",
    "salted-sha1": "{SSHA}2rlfI8DfIeNQFPZuOcV2hWQp5TBzYWx0",
    "apr1": "$apr1$abcdefgh$ZwCv133gy1bjX2PgjiZVm.",
    "md5-crypt": "$1$abcdefgh$.1SEZkSEnJ1EsH8YBRHq20",
    "sha256-crypt": "$5$abcdefgh$GQCGCglVy/GrdjSAIWF1yntMhIBg.giBYttpdkwkSBB",
    "des": "abpWIu4f4hFp2",
}


def password_protected(entry: str) -> dict[str, str]:
    return {
        CONF_D: server(f'root {WEB_ROOT}; auth_basic "private"; auth_basic_user_file /etc/nginx/htpasswd;'),
        "/etc/nginx/htpasswd": f"user:{entry}\n",
    }


class TestPasswordFormats:
    """hardened accepts what upstream accepts; locked accepts slow salted hashes only."""

    @pytest.mark.parametrize("scheme", STRONG_HASHES)
    def test_strong_hash(self, start: Start, scheme: str) -> None:
        running = start(password_protected(STRONG_HASHES[scheme]))

        assert requests.get(url(running.port()), auth=("user", "wrong"), timeout=5).status_code == 401
        assert requests.get(url(running.port()), auth=("user", "correct"), timeout=5).status_code == 200

    @pytest.mark.parametrize("scheme", WEAK_HASHES)
    def test_weak_hash(self, start: Start, tier: str, scheme: str) -> None:
        running = start(password_protected(WEAK_HASHES[scheme]))

        status = requests.get(url(running.port()), auth=("user", "correct"), timeout=5).status_code

        if tier == "hardened":
            assert status == 200, running.logs()
            return
        assert status == 401
        deadline = time.monotonic() + 10
        while "password hash format is not allowed" not in running.logs():
            assert time.monotonic() < deadline, running.logs()
            time.sleep(0.2)
        assert WEAK_HASHES[scheme] not in running.logs()


def listens_on_ipv6(running_name: str) -> bool:
    """Return whether the container has a TCP socket listening on port 8080 over IPv6."""
    pid = podman_cli("inspect", "-f", "{{.State.Pid}}", running_name).stdout.strip()
    rows = (line.split() for line in Path(f"/proc/{pid}/net/tcp6").read_text().splitlines()[1:])
    return any(row[1].endswith(":1F90") and row[3] == "0A" for row in rows)


class TestWithoutIpv6:
    """A host without IPv6 does not stop the server."""

    def test_ipv6_disabled_by_sysctl(self, start: Start) -> None:
        running = start(options=("--sysctl", "net.ipv6.conf.all.disable_ipv6=1"))

        assert requests.get(url(running.port()), timeout=5).status_code == 200

    def test_kernel_without_ipv6(self, start: Start, tmp_path: Path) -> None:
        """socket(AF_INET6) fails as on a kernel booted with ipv6.disable=1."""
        profile = tmp_path / "no-ipv6.json"
        profile.write_text(
            '{"defaultAction": "SCMP_ACT_ALLOW", "syscalls": [{"names": ["socket"], "action": "SCMP_ACT_ERRNO",'
            ' "errnoRet": 97, "args": [{"index": 0, "value": 10, "op": "SCMP_CMP_EQ"}]}]}'
        )
        running = start(options=("--security-opt", f"seccomp={profile}"))

        assert requests.get(url(running.port()), timeout=5).status_code == 200


class TestUpstreamHardened:
    """Ordinary use of the upstream image; the locked tier is not a replacement for it."""

    @pytest.fixture(autouse=True)
    def hardened_only(self, tier: str) -> None:
        if tier != "hardened":
            pytest.skip("the locked tier does not promise upstream use")

    def test_cache_and_log_directories(self, start: Start) -> None:
        running = start(
            {
                CONF_D: "proxy_cache_path /var/cache/nginx/proxy keys_zone=c:1m;\n"
                + server(f"root {WEB_ROOT}; access_log /var/log/nginx/host.access.log;"),
            },
            confined=False,
        )

        assert requests.get(url(running.port()), timeout=5).status_code == 200

    def test_start_as_root(self, start: Start) -> None:
        """`--user 0` with the upstream nginx.conf, and IPv6 as upstream's listen script adds it."""
        running = start(
            {"/etc/nginx/nginx.conf": UPSTREAM_NGINX_CONF},
            options=("--user", "0"),
            confined=False,
        )

        assert requests.get(url(running.port()), timeout=5).status_code == 200
        assert listens_on_ipv6(running.name), running.logs()

    def test_start_as_root_with_the_image_configuration(self, start: Start) -> None:
        running = start(options=("--user", "0"), confined=False)

        assert requests.get(url(running.port()), timeout=5).status_code == 200

    def test_entrypoint_script_with_sed(self, start: Start, tmp_path: Path) -> None:
        script = tmp_path / "40-edit.sh"
        script.write_text("#!/bin/sh\necho before | sed s/before/edited-by-sed/\n")
        script.chmod(0o755)

        running = start(options=("-v", f"{script}:/docker-entrypoint.d/40-edit.sh:ro"))

        assert "edited-by-sed" in running.logs()

    def test_error_page(self, start: Start) -> None:
        """The 50x.html the upstream default.conf names is in the web root."""
        running = start({CONF_D: server(f"root {WEB_ROOT};")})

        assert requests.get(url(running.port(), "/50x.html"), timeout=5).status_code == 200


class TestUpstreamUse:
    """Files a user of the upstream image mounts take effect."""

    def test_mounted_access_control_is_enforced(self, start: Start) -> None:
        """A password rule in a mounted conf.d file protects the content."""
        running = start({
            CONF_D: server(f'root {WEB_ROOT}; auth_basic "private"; auth_basic_user_file /etc/nginx/htpasswd;'),
            "/etc/nginx/htpasswd": f"user:{STRONG_HASHES['sha512-crypt']}\n",
        })  # fmt: skip

        assert requests.get(url(running.port()), timeout=5).status_code == 401
        assert requests.get(url(running.port()), auth=("user", "wrong"), timeout=5).status_code == 401
        assert requests.get(url(running.port()), auth=("user", "correct"), timeout=5).status_code == 200

    def test_mounted_content_is_served(self, start: Start) -> None:
        running = start({f"{WEB_ROOT}/index.html": "content of the user\n"})

        assert requests.get(url(running.port()), timeout=5).text == "content of the user\n"

    def test_upstream_nginx_conf_runs(self, start: Start) -> None:
        """The upstream nginx.conf, mounted unchanged, serves on a read-only root."""
        running = start({
            "/etc/nginx/nginx.conf": UPSTREAM_NGINX_CONF,
            CONF_D: server(f"root {WEB_ROOT};"),
        })  # fmt: skip

        assert requests.get(url(running.port(), "/seen-in-the-log"), timeout=5).status_code == 404
        # The format of the mounted file ends with X-Forwarded-For.
        deadline = time.monotonic() + 10
        while not any("/seen-in-the-log" in line and line.endswith('"-"') for line in running.logs().splitlines()):
            assert time.monotonic() < deadline, running.logs()
            time.sleep(0.2)

    def test_ca_certificates(self, container: Container) -> None:
        """The CA bundle upstream users name in proxy_ssl_trusted_certificate is there."""
        assert "/etc/ssl/certs/ca-certificates.crt" in image_paths(container)

    def test_stop_signal(self, container: Container) -> None:
        """podman stop ends nginx gracefully, as with upstream."""
        assert container.attrs["Config"]["StopSignal"] in ("SIGQUIT", "3")


TEMPLATE = server('location / { return 200 "${GREETING}"; }')


class TestTemplates:
    """Environment variable templates of the upstream entrypoint; the locked tier has no shell."""

    @pytest.fixture(autouse=True)
    def hardened_only(self, tier: str) -> None:
        if tier != "hardened":
            pytest.skip("the locked tier has no entrypoint script")

    def test_template_is_rendered(self, start: Start) -> None:
        running = start(
            {"/etc/nginx/templates/default.conf.template": TEMPLATE},
            ("-e", "GREETING=rendered", "--tmpfs", "/etc/nginx/conf.d:mode=1777,notmpcopyup"),
        )

        assert requests.get(url(running.port()), timeout=5).text == "rendered"

    def test_unrendered_template_stops_the_container(self, start: Start) -> None:
        """A template that cannot be rendered never leaves the default configuration serving."""
        running = start(
            {"/etc/nginx/templates/default.conf.template": TEMPLATE},
            ("-e", "GREETING=rendered"),
            wait=False,
        )

        assert podman_cli("wait", running.name).stdout.strip() != "0"
        assert "not writable" in running.logs()

    def test_unreadable_template_directory_stops_the_container(self, start: Start, tmp_path: Path) -> None:
        """Rules in a directory that cannot be read are never silently left out."""
        templates = tmp_path / "templates"
        (templates / "rules").mkdir(parents=True)
        templates.chmod(0o755)
        (templates / "rules").chmod(0)
        running = start(
            options=("-v", f"{templates}:/etc/nginx/templates:ro",
                     "--tmpfs", "/etc/nginx/conf.d:mode=1777,notmpcopyup"),
            wait=False,
        )  # fmt: skip

        try:
            assert podman_cli("wait", running.name).stdout.strip() != "0"
        finally:
            (templates / "rules").chmod(0o755)

    STREAM_OPTIONS = (
        "--tmpfs", "/etc/nginx/conf.d:mode=1777,notmpcopyup",
        "--tmpfs", "/etc/nginx/stream-conf.d:mode=1777",
    )  # fmt: skip
    STREAM_TEMPLATE = {
        "/etc/nginx/templates/a.conf.stream-template": "server { listen ${STREAM_PORT}; return stream-rendered; }\n",
    }

    def test_stream_template_is_served(self, start: Start) -> None:
        running = start(
            self.STREAM_TEMPLATE,
            ("-e", "STREAM_PORT=8095", *self.STREAM_OPTIONS),
            ports=(8095,),
            wait=False,
        )

        deadline = time.monotonic() + 15
        while True:
            assert running.running(), running.logs()
            try:
                with socket.create_connection(("127.0.0.1", running.port(8095)), timeout=1) as client:
                    if client.recv(64) == b"stream-rendered":
                        break
            except OSError:
                pass
            assert time.monotonic() < deadline, running.logs()
            time.sleep(0.2)

    def test_skipped_stream_template_stops_the_container(self, start: Start) -> None:
        """A mounted nginx.conf without a stream block cannot take stream templates."""
        running = start(
            {**self.STREAM_TEMPLATE, "/etc/nginx/nginx.conf": http_config("")},
            ("-e", "STREAM_PORT=8095", *self.STREAM_OPTIONS),
            wait=False,
        )

        assert podman_cli("wait", running.name).stdout.strip() != "0"
        assert "can not modify" in running.logs()

    def test_nginx_command(self, image: str) -> None:
        """`podman run IMAGE nginx -t` works as with upstream."""
        result = podman_cli("run", "--rm", image, "nginx", "-t")

        assert result.returncode == 0, result.stderr
        assert "test is successful" in result.stderr


# Where the upstream image reads templates and entrypoint scripts.
ENTRYPOINT_INPUT = ("/etc/nginx/templates", "/docker-entrypoint.d")


@pytest.mark.parametrize("path", ENTRYPOINT_INPUT)
class TestLockedEntrypointInput:
    """locked runs no entrypoint: it does not serve on as if the mounted rules were applied."""

    @pytest.fixture(autouse=True)
    def locked_only(self, tier: str) -> None:
        if tier != "locked":
            pytest.skip("the hardened tier runs the entrypoint")

    def refused(self, start: Start, directory: Path, path: str) -> None:
        running = start(options=("-v", f"{directory}:{path}:ro"), wait=False)

        deadline = time.monotonic() + 20
        while running.running():
            assert time.monotonic() < deadline, f"The server runs:\n{running.logs()}"
            time.sleep(0.2)
        assert podman_cli("wait", running.name).stdout.strip() != "0"
        assert f"refusing to start: {path}" in running.logs()

    def test_mounted_files(self, start: Start, tmp_path: Path, path: str) -> None:
        directory = tmp_path / "input"
        directory.mkdir()
        directory.chmod(0o755)
        (directory / "rules").write_text("deny all;\n")

        self.refused(start, directory, path)

    def test_unreadable_directory(self, start: Start, tmp_path: Path, path: str) -> None:
        directory = tmp_path / "input"
        directory.mkdir()
        directory.chmod(0)
        try:
            self.refused(start, directory, path)
        finally:
            directory.chmod(0o755)

    def test_empty_directory(self, start: Start, tmp_path: Path, path: str) -> None:
        directory = tmp_path / "input"
        directory.mkdir()
        directory.chmod(0o755)

        running = start(options=("-v", f"{directory}:{path}:ro"))

        assert requests.get(url(running.port()), timeout=5).status_code == 200


class TestAliasTraversal:
    """`location /x { alias /dir/; }` serves the parent of /dir as /x../."""

    @pytest.mark.parametrize("location", ["/x", "^~ /x"])
    def test_prefix_without_slash(self, start: Start, check_config: CheckConfig, tier: str, location: str) -> None:
        body = f"location {location} {{ alias {WEB_ROOT}/; }}"

        if tier == "hardened":
            running = start({CONF_D: server(body)})
            assert requests.get(url(running.port(), "/x../html/index.html"), timeout=5).status_code == 200
        else:
            code, output = check_config(http_config(server(body)))
            assert code != 0 and "alias ends in a slash" in output, output

    @pytest.mark.parametrize(
        "location",
        [
            f"location /x/ {{ alias {WEB_ROOT}/; }}",
            f"location = /x {{ alias {WEB_ROOT}/; }}",
            f"location /x {{ alias {WEB_ROOT}; }}",
            f"location ~ ^/x/(.*)$ {{ alias {WEB_ROOT}/$1; }}",
        ],
    )
    def test_other_forms_load(self, check_config: CheckConfig, location: str) -> None:
        code, output = check_config(http_config(server(location)))

        assert code == 0, output

    def test_correct_form_serves_the_directory_only(self, start: Start) -> None:
        running = start({CONF_D: server(f"location /x/ {{ alias {WEB_ROOT}/; }}")})

        assert requests.get(url(running.port(), "/x/index.html"), timeout=5).status_code == 200
        assert requests.get(url(running.port(), "/x../html/index.html"), timeout=5).status_code == 404


def assert_stops(running: Server, named: str) -> None:
    """The container ends with an error that names what stopped it."""
    deadline = time.monotonic() + 20
    while running.running():
        assert time.monotonic() < deadline, f"The server runs:\n{running.logs()}"
        time.sleep(0.2)
    assert podman_cli("wait", running.name).stdout.strip() != "0"
    assert named in running.logs()


class TestEntrypointFailures:
    """What the entrypoint cannot read or run stops the container; it is never left out."""

    @pytest.fixture(autouse=True)
    def hardened_only(self, tier: str) -> None:
        if tier != "hardened":
            pytest.skip("the locked tier has no entrypoint script")

    @pytest.mark.parametrize("closed", ["", "more"], ids=["directory", "subdirectory"])
    def test_unreadable_entrypoint_directory(self, start: Start, tmp_path: Path, closed: str) -> None:
        scripts = tmp_path / "scripts"
        (scripts / "more").mkdir(parents=True)
        scripts.chmod(0o755)
        (scripts / "more").chmod(0o755)
        (scripts / closed).chmod(0)
        try:
            running = start(options=("-v", f"{scripts}:/docker-entrypoint.d:ro"), wait=False)
            assert_stops(running, str(Path("/docker-entrypoint.d") / closed))
        finally:
            (scripts / closed).chmod(0o755)

    def test_script_of_another_user(self, start: Start, tmp_path: Path) -> None:
        """A script with execute bits that this uid may not run, as one of root with mode 0700."""
        script = tmp_path / "40-rules.sh"
        script.write_text("#!/bin/sh\necho rules applied\n")
        script.chmod(0o700)

        running = start(options=("-v", f"{script}:/docker-entrypoint.d/40-rules.sh:ro"), wait=False)

        assert_stops(running, "/docker-entrypoint.d/40-rules.sh")

    def test_custom_template_directory(self, start: Start, tmp_path: Path) -> None:
        templates = tmp_path / "templates"
        templates.mkdir()
        templates.chmod(0o755)
        (templates / "default.conf.template").write_text(TEMPLATE)
        (templates / "default.conf.template").chmod(0o644)

        running = start(
            options=("-v", f"{templates}:/custom:ro", "-e", "NGINX_ENVSUBST_TEMPLATE_DIR=/custom",
                     "-e", "GREETING=custom", "--tmpfs", "/etc/nginx/conf.d:mode=1777,notmpcopyup"),
        )  # fmt: skip

        assert requests.get(url(running.port()), timeout=5).text == "custom"

    def test_template_directory_behind_unreadable_parent(self, start: Start, tmp_path: Path) -> None:
        parent = tmp_path / "parent"
        (parent / "templates").mkdir(parents=True)
        parent.chmod(0)
        try:
            running = start(
                options=("-v", f"{parent}:/custom:ro", "-e", "NGINX_ENVSUBST_TEMPLATE_DIR=/custom/templates",
                         "--tmpfs", "/etc/nginx/conf.d:mode=1777,notmpcopyup"),
                wait=False,
            )  # fmt: skip
            assert_stops(running, "/custom/templates")
        finally:
            parent.chmod(0o755)


def test_locked_refuses_a_custom_template_directory(start: Start, tier: str) -> None:
    if tier != "locked":
        pytest.skip("the hardened tier renders the templates")

    running = start(options=("-e", "NGINX_ENVSUBST_TEMPLATE_DIR=/custom"), wait=False)

    assert_stops(running, "refusing to start: NGINX_ENVSUBST_TEMPLATE_DIR")


class TestAliasValue:
    """An alias that reaches its trailing slash through a variable, or ends in `/.`."""

    RULES = f"set $dir {WEB_ROOT}/; "

    def test_variable_ending_in_a_slash(self, start: Start, tier: str) -> None:
        running = start({CONF_D: server(self.RULES + "location /x { alias $dir; }")})

        assert requests.get(url(running.port(), "/x/index.html"), timeout=5).status_code == 200
        response = requests.get(url(running.port(), "/x../html/index.html"), timeout=5)

        assert response.status_code == (200 if tier == "hardened" else 500), running.logs()
        if tier == "locked":
            assert "alias ends in a slash" in running.logs()

    @pytest.mark.parametrize(
        "location",
        [
            "location /x/ { alias $dir; }",
            "location /x/ { alias $dir; location ~ html$ { } }",
            f"location = /x/index.html {{ alias $dir/index.html; }}",
        ],
    )
    def test_variable_forms_that_stay_inside(self, start: Start, location: str) -> None:
        running = start({CONF_D: server(self.RULES + location)})

        assert requests.get(url(running.port(), "/x/index.html"), timeout=5).status_code == 200, running.logs()

    def test_literal_ending_in_slash_dot(self, start: Start, check_config: CheckConfig, tier: str) -> None:
        body = f"location /x {{ alias {WEB_ROOT}/.; }}"

        if tier == "hardened":
            running = start({CONF_D: server(body)})
            assert requests.get(url(running.port(), "/x./html/index.html"), timeout=5).status_code == 200
        else:
            code, output = check_config(http_config(server(body)))
            assert code != 0 and "alias ends in a slash" in output, output


ACL = "/etc/nginx/acl"

# Include pattern, file of the rule, and the directory closed to the server's uid with its mode.
CLOSED_INCLUDES = {
    "no-access": ("*.conf", "d.conf", "", 0o000),
    "search-only": ("*.conf", "d.conf", "", 0o711),
    "list-only": ("*.conf", "d.conf", "", 0o744),
    "parent": ("in/*.conf", "in/d.conf", "", 0o000),
    "wildcard-then-name": ("*/d.conf", "site/d.conf", "site", 0o000),
    "wildcard-then-wildcard": ("*/*.conf", "site/d.conf", "site", 0o000),
    "wildcard-then-name-list-only": ("*/d.conf", "site/d.conf", "site", 0o744),
}


def rule_tree(root: Path, rule: str) -> Path:
    """Create a directory readable by every uid that holds `deny all;` at rule."""
    file = root / rule
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("deny all;\n")
    file.chmod(0o644)
    for directory in (file.parent, root):
        directory.chmod(0o755)
    return root


def including(pattern: str) -> str:
    return server(f"root {WEB_ROOT}; include {ACL}/{pattern}; location / {{ }}")


class TestIncludedDirectories:
    """Rules in a directory the server cannot read are never silently left out."""

    def nginx_t(self, image: str, tmp_path: Path, pattern: str, mounts: tuple[str, ...]) -> tuple[int, str]:
        config = tmp_path / "check.conf"
        config.write_text(http_config(including(pattern)))
        config.chmod(0o644)
        result = podman_cli(
            "run", "--rm", "--read-only", "--tmpfs", "/tmp", "-v", f"{config}:/etc/check.conf:ro", *mounts,
            "--entrypoint", "/bin/nginx", image, "-t", "-c", "/etc/check.conf",
        )  # fmt: skip
        return result.returncode, result.stdout + result.stderr

    @pytest.mark.parametrize("case", CLOSED_INCLUDES)
    def test_closed_directory(self, start: Start, image: str, tmp_path: Path, case: str) -> None:
        pattern, rule, closed, mode = CLOSED_INCLUDES[case]
        acl = rule_tree(tmp_path / "acl", rule)
        (acl / closed).chmod(mode)
        mounts = ("-v", f"{acl}:{ACL}:ro")
        try:
            running = start({CONF_D: including(pattern)}, mounts, wait=False)
            assert_stops(running, ACL)
            code, output = self.nginx_t(image, tmp_path, pattern, mounts)
            assert code != 0 and ACL in output, output
        finally:
            (acl / closed).chmod(0o755)

    def test_link_to_a_closed_directory(self, start: Start, tmp_path: Path) -> None:
        secret = rule_tree(tmp_path / "secret", "d.conf")
        acl = tmp_path / "acl"
        acl.mkdir()
        acl.chmod(0o755)
        (acl / "site").symlink_to("/secret")
        secret.chmod(0)
        try:
            running = start(
                {CONF_D: including("*/d.conf")},
                ("-v", f"{acl}:{ACL}:ro", "-v", f"{secret}:/secret:ro"),
                wait=False,
            )
            assert_stops(running, f"{ACL}/site")
        finally:
            secret.chmod(0o755)

    def test_reload(self, start: Start, tmp_path: Path) -> None:
        """A reload that cannot read the rules fails and the rules in force stay."""
        acl = rule_tree(tmp_path / "acl", "d.conf")
        running = start({CONF_D: including("*.conf")}, ("-v", f"{acl}:{ACL}:ro"))
        assert requests.get(url(running.port()), timeout=5).status_code == 403
        acl.chmod(0)
        try:
            podman_cli("kill", "--signal", "HUP", running.name)
            deadline = time.monotonic() + 10
            while ACL not in running.logs():
                assert time.monotonic() < deadline, running.logs()
                time.sleep(0.2)
            time.sleep(1)
            assert requests.get(url(running.port()), timeout=5).status_code == 403
        finally:
            acl.chmod(0o755)

    @pytest.mark.parametrize(
        ("pattern", "status"),
        [("*.conf", 403), ("*/d.conf", 200), ("*.none", 200), ("none/*.conf", 200), ("none/*/d.conf", 200)],
    )
    def test_readable_or_absent(self, start: Start, tmp_path: Path, pattern: str, status: int) -> None:
        """As upstream: a pattern that matches nothing is no error."""
        acl = rule_tree(tmp_path / "acl", "d.conf")

        running = start({CONF_D: including(pattern)}, ("-v", f"{acl}:{ACL}:ro"))

        assert requests.get(url(running.port()), timeout=5).status_code == status, running.logs()


@pytest.mark.parametrize("directory", ["/custom/", "/custom///"])
def test_template_directory_with_trailing_slashes(start: Start, tmp_path: Path, tier: str, directory: str) -> None:
    if tier != "hardened":
        pytest.skip("the locked tier has no entrypoint script")
    templates = tmp_path / "templates"
    templates.mkdir()
    templates.chmod(0o755)
    (templates / "default.conf.template").write_text(server("deny all;"))
    (templates / "default.conf.template").chmod(0o644)

    running = start(
        options=("-v", f"{templates}:/custom:ro", "-e", f"NGINX_ENVSUBST_TEMPLATE_DIR={directory}",
                 "--tmpfs", "/etc/nginx/conf.d:mode=1777,notmpcopyup"),
    )  # fmt: skip

    assert requests.get(url(running.port()), timeout=5).status_code == 403, running.logs()


class TestAccessControls:
    """Security controls of nginx that both tiers keep."""

    def test_address_rule(self, start: Start) -> None:
        # `return` answers before the access rules run, so a file is served here.
        running = start({CONF_D: server(f"root {WEB_ROOT}; deny all;")})

        assert requests.get(url(running.port()), timeout=5).status_code == 403

    def test_auth_request(self, start: Start) -> None:
        running = start({
            CONF_D: server("location / { auth_request /check; } location = /check { internal; return 401; }"),
        })  # fmt: skip

        assert requests.get(url(running.port()), timeout=5).status_code == 401

    def test_secure_link(self, start: Start) -> None:
        running = start({
            CONF_D: server(
                f'root {WEB_ROOT}; location / {{ secure_link $arg_s; secure_link_md5 "$uri key";'
                ' if ($secure_link = "") { return 403; } }'
            ),
        })  # fmt: skip

        assert requests.get(url(running.port(), "/index.html?s=forged"), timeout=5).status_code == 403

    @pytest.mark.parametrize("zone", ["limit_req", "limit_conn"])
    def test_request_limit(self, start: Start, zone: str) -> None:
        rules = {
            "limit_req": "limit_req_zone $binary_remote_addr zone=a:1m rate=1r/m;\n"
            + server("location / { limit_req zone=a; }"),
            # One connection per address: the slow response holds it.
            "limit_conn": "limit_conn_zone $binary_remote_addr zone=a:1m;\n"
            + server(f"root {WEB_ROOT}; limit_conn a 1; limit_rate 8;"),
        }
        running = start({CONF_D: rules[zone]})

        with requests.Session() as first:
            held = first.get(url(running.port(), "/index.html"), stream=True, timeout=5)
            codes = [requests.get(url(running.port()), timeout=5, stream=True).status_code for _ in range(3)]
            held.close()
        assert 503 in codes, f"No request was refused: {codes}"

    def test_client_certificate(self, start: Start, certificates: dict[str, str], tmp_path: Path) -> None:
        running = start(
            {
                CONF_D: server(
                    f"{TLS_SERVER} ssl_client_certificate /etc/nginx/client.crt; ssl_verify_client on;"
                    ' location / { return 200 "in"; }',
                    "8443 ssl",
                )
                + server(""),
                **tls_files(certificates),
            },
            ports=(8080, 8443),
        )
        crt, key = tmp_path / "c.crt", tmp_path / "c.key"
        crt.write_text(certificates["client.crt"])
        key.write_text(certificates["client.key"])
        address = f"https://127.0.0.1:{running.port(8443)}/"

        assert requests.get(address, verify=False, timeout=5).status_code == 400
        assert requests.get(address, verify=False, cert=(str(crt), str(key)), timeout=5).text == "in"


class TestDefaults:
    """What a mounted configuration gets when it does not say otherwise."""

    def test_no_version_disclosure(self, start: Start) -> None:
        running = start({CONF_D: server(f"root {WEB_ROOT};")})

        response = requests.get(url(running.port(), "/missing"), timeout=5)

        assert response.headers["Server"] == "nginx"
        assert not re.search(r"nginx/\d", response.text), response.text

    def test_tls_1_2(self, start: Start, certificates: dict[str, str], tier: str) -> None:
        """A TLS server without ssl_protocols: locked speaks TLS 1.3 only."""
        running = start(
            {CONF_D: server(TLS_SERVER, "8443 ssl") + server(""), **tls_files(certificates)},
            ports=(8080, 8443),
        )

        assert handshake(running.port(8443), ssl.TLSVersion.TLSv1_3)
        assert handshake(running.port(8443), ssl.TLSVersion.TLSv1_2) == (tier == "hardened")

    def test_static_rsa_key_exchange(self, start: Start, certificates: dict[str, str], tier: str) -> None:
        """A configuration that enables TLS 1.2 gets forward secret AEAD ciphers only in locked."""
        running = start(
            {
                CONF_D: server(f"{TLS_SERVER} ssl_protocols TLSv1.2;", "8443 ssl") + server(""),
                **tls_files(certificates),
            },
            ports=(8080, 8443),
        )

        assert handshake(running.port(8443), ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-AES256-GCM-SHA384")
        assert handshake(running.port(8443), ssl.TLSVersion.TLSv1_2, "AES256-GCM-SHA384") == (tier == "hardened")
        assert handshake(running.port(8443), ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-AES256-SHA384") == (
            tier == "hardened"
        )

    def test_forged_backend_certificate(self, start: Start, certificates: dict[str, str], tier: str) -> None:
        """A backend with a certificate nobody trusts: locked refuses to talk to it."""
        backend = server(f'{TLS_SERVER} location / {{ return 200 "backend"; }}', "8443 ssl")
        trusted = "proxy_ssl_trusted_certificate /etc/nginx/server.crt; proxy_ssl_name localhost;"
        running = start({
            CONF_D: backend + server(
                "location / { proxy_pass https://127.0.0.1:8443; }"
                f" location /trusted {{ proxy_pass https://127.0.0.1:8443; {trusted} }}"
            ),
            **tls_files(certificates),
        })  # fmt: skip

        assert requests.get(url(running.port(), "/trusted"), timeout=5).text == "backend"
        expected = 200 if tier == "hardened" else 502
        assert requests.get(url(running.port()), timeout=5).status_code == expected

    def test_symlink_out_of_the_web_root(self, start: Start, tmp_path: Path, tier: str) -> None:
        content = tmp_path / "content"
        content.mkdir()
        content.chmod(0o755)
        (content / "leak").symlink_to("/etc/passwd")
        (content / "plain").write_text("a regular file\n")
        (content / "plain").chmod(0o644)
        running = start(options=("-v", f"{content}:{WEB_ROOT}:ro"))

        assert requests.get(url(running.port(), "/plain"), timeout=5).text == "a regular file\n"
        response = requests.get(url(running.port(), "/leak"), timeout=5)

        if tier == "hardened":
            assert "root:x:0:0" in response.text
        else:
            # try_files sees no file it may open: 404, or 403 without it.
            assert response.status_code in (403, 404) and "root:x" not in response.text, response.text

    def test_slow_request(self, start: Start, tier: str) -> None:
        """A client that never finishes its header: locked drops it after 10 seconds."""
        running = start({CONF_D: server("")})

        with socket.create_connection(("127.0.0.1", running.port()), timeout=16) as client:
            client.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n")
            try:
                closed = client.recv(4096) is not None
            except TimeoutError:
                closed = False
            except ConnectionResetError:
                closed = True

        assert closed == (tier == "locked")


# Directives that only add attack surface, each in the block that takes it.
SURFACE = {
    "fastcgi_pass": "server { location / { fastcgi_pass 127.0.0.1:9; } }",
    "uwsgi_pass": "server { location / { uwsgi_pass 127.0.0.1:9; } }",
    "scgi_pass": "server { location / { scgi_pass 127.0.0.1:9; } }",
    "grpc_pass": "server { location / { grpc_pass 127.0.0.1:9; } }",
    "memcached_pass": "server { location / { set $memcached_key a; memcached_pass 127.0.0.1:9; } }",
    "mp4": "server { location / { mp4; } }",
    "flv": "server { location / { flv; } }",
    "gunzip": "server { gunzip on; }",
    "autoindex": "server { autoindex on; }",
    "random_index": "server { location / { random_index on; } }",
    "stub_status": "server { location / { stub_status; } }",
    "ssi": "server { ssi on; }",
    "sub_filter": "server { sub_filter a b; }",
    "add_before_body": "server { location / { add_before_body /a; } }",
    "slice": "server { slice 1m; }",
    "empty_gif": "server { location / { empty_gif; } }",
    "userid": "server { userid on; }",
    "json_set": 'json_set $a $request_body a; server {}',
}


class TestAttackSurface:
    @pytest.mark.parametrize("directive", SURFACE)
    def test_parser_or_protocol(self, check_config: CheckConfig, tier: str, directive: str) -> None:
        code, output = check_config(http_config(SURFACE[directive]))

        if tier == "hardened":
            assert code == 0, output
        else:
            assert code != 0 and f'unknown directive "{directive}"' in output, output

    def test_http3(self, check_config: CheckConfig, certificates: dict[str, str], tier: str) -> None:
        """QUIC, a second transport with its own parsers, is not in the locked tier."""
        code, output = check_config(
            http_config("server { listen 8443 quic; ssl_certificate x.pem; ssl_certificate_key x.key; }")
        )

        assert ('requires ngx_http_v3_module' in output or "invalid parameter" in output) == (tier == "locked"), output

    def test_one_xml_library(self, container: Container, tier: str) -> None:
        """XSLT links the hardened libxml2; the image holds no other copy."""
        copies = {path.rsplit("/lib/", 1)[0] for path in image_paths(container) if "/libxml2.so." in path}

        assert len(copies) == (1 if tier == "hardened" else 0), copies

    def test_load_module(self, container: Container, check_config: CheckConfig, tier: str) -> None:
        """A configuration cannot load machine code into the locked server."""
        library = next(path for path in image_paths(container) if "libz-ng.so." in path)

        code, output = check_config(f"load_module {library};\n" + http_config(""))

        assert code != 0
        if tier == "hardened":
            assert "ngx_modules" in output, output
        else:
            assert '"load_module" is not supported' in output, output

    def test_openssl_engine(self, check_config: CheckConfig, tier: str) -> None:
        code, output = check_config("ssl_engine attic;\n" + http_config(""))

        if tier == "locked":
            assert code != 0 and "is not supported" in output, output

    def test_regex_jit(self, check_config: CheckConfig, tier: str) -> None:
        """PCRE JIT makes writable code at run time: the locked tier cannot switch it on."""
        code, output = check_config("pcre_jit on;\n" + http_config('server { location ~ "^/a+$" { } }'))

        assert code == 0, output
        assert ("JIT" in output) == (tier == "locked"), output

    def test_tools(self, image: str, tier: str) -> None:
        """Code that runs in the server finds no program to run in the locked tier."""
        result = podman_cli("run", "--rm", "--entrypoint", "/bin/cat", image, "/etc/passwd")

        assert (result.returncode == 0) == (tier == "hardened"), result.stdout + result.stderr

    def test_only_nginx_in_path(self, container: Container, tier: str) -> None:
        programs = {path for path in image_paths(container) if path.startswith("/bin/")}

        if tier == "locked":
            assert programs == {"/bin/nginx"}


class TestCompiledProtections:
    """SafeStack and CFI are read from the code, not from the build flags."""

    def binary(self, container: Container, tmp_path: Path, path: str) -> Path:
        copy = tmp_path / Path(path).name
        copy.write_bytes(read_file(container, path))
        return copy

    def symbols(self, path: Path) -> str:
        return subprocess.run(["readelf", "-W", "--dyn-syms", str(path)], capture_output=True, text=True,
                              check=True).stdout  # fmt: skip

    def test_safestack_and_cfi_in_nginx(self, container: Container, tmp_path: Path) -> None:
        nginx = self.binary(container, tmp_path, str(Path(f"/proc/{host_pid(container)}/exe").readlink()))

        assert "__safestack_init" in self.symbols(nginx)
        code = subprocess.run(["objdump", "-d", "--no-show-raw-insn", str(nginx)], capture_output=True, text=True,
                              check=True).stdout  # fmt: skip
        # A CFI check: the target's offset in the jump table, rotated and compared, then the call.
        guarded = re.findall(r"\bror\b.*\n.*\bcmp\b.*\n.*\bja", code)
        assert len(guarded) > 100, f"{len(guarded)} guarded indirect calls"

    @pytest.mark.parametrize("library", ["libssl.so.3", "libcrypto.so.3", "libpcre2-8.so.0", "libz-ng.so.2"])
    def test_safestack_in_libraries(self, container: Container, tmp_path: Path, tier: str, library: str) -> None:
        """The parsers nginx links keep their buffers apart from return addresses in locked."""
        # The dynamic loader's name of the library is a link to the versioned file.
        files = [path for path in image_paths(container) if re.search(rf"/{re.escape(library)}(\.\d+)*$", path)]
        assert files, f"{library} is not in the image"

        references = "__safestack_unsafe_stack_ptr" in self.symbols(self.binary(container, tmp_path, max(files, key=len)))

        assert references == (tier == "locked")
