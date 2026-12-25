"""Attacks on the server: each one is refused by the locked tier.

The hardened tier keeps the behaviour of the upstream image where a refusal would break it,
and these tests show that the same attack works there.
"""

import socket
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any

import podman
import pytest

from conftest import PASSWORD, Start, container_logs, exec_text, host_port, wait_until_exited, wait_until_listening
from test_core import LINE, TLS_OPTIONS, client_environment, psql, query

# A container of podman-py, which has no type information.
Container = Any

PGDATA = f"/var/lib/postgresql/{LINE['line']}/docker"


def assert_refused(tier: str, result: tuple[int, str, str], reason: str) -> None:
    """The locked tier refuses the statement for this reason; the hardened tier runs it."""
    exit_code, _, stderr = result
    if tier == "locked":
        assert exit_code != 0 and reason in stderr, f"Not refused: {exit_code} {stderr}"
    else:
        assert exit_code == 0, stderr


def assert_start(tier: str, container: Container, reason: str) -> None:
    """The locked tier exits and says why; the hardened tier serves."""
    if tier == "locked":
        assert wait_until_exited(container) == 1, container_logs(container)
        assert reason in container_logs(container), container_logs(container)
    else:
        wait_until_listening(container)


# The settings that name a command the server runs.
COMMAND_SETTINGS = [
    "archive_command",
    "restore_command",
    "archive_cleanup_command",
    "recovery_end_command",
    "ssl_passphrase_command",
]

# Settings that make the server write or read a file it is told to: the value a superuser
# sets, and the value the locked tier keeps.
FILE_SETTINGS = {
    "logging_collector": ("on", "off"),
    "log_directory": ("/var/lib/postgresql/logs", "log"),
    "external_pid_file": ("/var/lib/postgresql/pid", "/run/postgresql/postmaster.pid"),
    "ident_file": ("/var/lib/postgresql/ident", "/dev/null"),
}

# A file of the server that no session has a use for.
KEY = "/run/secrets/server.key"


# Turns the session into a replication connection to a database, which takes replication commands.
REPLICATION = "\\connect 'dbname=postgres replication=database'"


def command_of(setting: str) -> str:
    """Return a command that leaves a file when the server runs it for this setting."""
    return f"touch /var/lib/postgresql/ran-{setting}"


def appears(container: Container, path: str) -> bool:
    """Wait up to 30 seconds for the server to create a file in the container."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if exec_text(container, ["test", "-e", path])[0] == 0:
            return True
        time.sleep(1)
    return False


@pytest.fixture(scope="module")
def altered(start: Start, podman_client: podman.PodmanClient, cleanup: ExitStack) -> Container:
    """Run a server on a data directory whose superuser has set every command and file setting."""
    volume = podman_client.volumes.create(f"postgresql_test_{time.time_ns()}")
    cleanup.callback(volume.remove, force=True)
    volumes = {volume.name: {"bind": "/var/lib/postgresql", "mode": "rw"}}
    server = start(environment={"POSTGRES_PASSWORD": PASSWORD}, volumes=volumes)
    wait_until_listening(server)
    settings = {name: command_of(name) for name in COMMAND_SETTINGS} | {"archive_mode": "on"}
    settings |= {name: value for name, (value, _) in FILE_SETTINGS.items()}
    query(server, *(f"ALTER SYSTEM SET {name} = '{value}'" for name, value in settings.items()))
    server.stop(timeout=30)
    restarted = start(volumes=volumes)
    wait_until_listening(restarted)
    return restarted


@pytest.fixture(scope="module")
def keyed(start: Start, secret_certificate: list[dict[str, str | int]]) -> Container:
    """Run a server of either tier with the TLS key at its path, for attacks on server files."""
    server = start(environment={"POSTGRES_PASSWORD": PASSWORD}, secrets=secret_certificate)
    wait_until_listening(server)
    return server


class TestNetworkClient:
    """A client that reaches the port and has no login."""

    def test_plain_text_login(self, container: Container, tier: str) -> None:
        """A login without TLS sends statements and rows in clear."""
        assert_refused(tier, psql(container, "SELECT 1", pgsslmode="disable"), "no encryption")

    def test_tls_1_2(self, start: Start, secret_certificate: list[dict[str, str | int]], tier: str) -> None:
        """A client, or an attacker in the path, cannot take the session down to TLS 1.2."""
        server = start(TLS_OPTIONS, environment={"POSTGRES_PASSWORD": PASSWORD}, secrets=secret_certificate)
        wait_until_listening(server)
        result = psql(server, "SELECT 1", pgsslmode="require", pgsslmaxprotocolversion="TLSv1.2")
        assert_refused(tier, result, "protocol version")

    def test_start_without_certificate(self, start: Start, tier: str) -> None:
        """A server without a certificate does not fall back to plain text."""
        server = start(environment={"POSTGRES_PASSWORD": PASSWORD}, certificate=False)
        assert_start(tier, server, "TLS is required")

    @pytest.mark.parametrize("method", ["trust", "md5", "password"])
    def test_weak_method(self, start: Start, tier: str, method: str) -> None:
        """POSTGRES_HOST_AUTH_METHOD cannot weaken the authentication."""
        environment = {"POSTGRES_PASSWORD": PASSWORD, "POSTGRES_HOST_AUTH_METHOD": method}
        assert_start(tier, start(environment=environment), "scram-sha-256 only")

    def test_short_superuser_password(self, start: Start, tier: str) -> None:
        """A superuser password that is guessed in a few attempts is not accepted."""
        assert_start(tier, start(environment={"POSTGRES_PASSWORD": "x"}), "at least 8 characters")

    def test_guessing_is_delayed(self, container: Container, tier: str) -> None:
        """Each failed login costs the client a second."""
        started = time.monotonic()
        exit_code, _, stderr = psql(container, "SELECT 1", pgpassword="wrong-password")
        elapsed = time.monotonic() - started
        assert exit_code != 0 and "password authentication failed" in stderr, stderr
        if tier == "locked":
            assert elapsed >= 1, f"Refused after {elapsed:.2f}s"

    def test_silent_connection_is_closed(self, container: Container, tier: str) -> None:
        """A connection that never logs in does not keep its slot."""
        with socket.create_connection(("127.0.0.1", host_port(container, 5432)), timeout=20) as connection:
            try:
                closed = connection.recv(1) == b""
            except TimeoutError:
                closed = False
        assert closed == (tier == "locked")

    @pytest.mark.parametrize("host", [[], ["-h", "127.0.0.1"]], ids=["socket", "loopback"])
    def test_login_without_password(self, container: Container, tier: str, host: list[str]) -> None:
        """A process beside the server, such as one of the same pod, needs the password."""
        exit_code, output = exec_text(container, ["psql", *host, "-U", "postgres", "-w", "-Atc", "SELECT 1"])
        if tier == "locked":
            assert exit_code != 0 and "no password supplied" in output, output
        else:
            assert exit_code == 0 and output.strip() == "1", output


class TestLogin:
    """A client with a login: a superuser, as the entrypoint creates it, or a database owner."""

    @pytest.mark.parametrize("statement", ["COPY (SELECT 1) TO PROGRAM 'cat'", "COPY copied FROM PROGRAM 'id'"])
    def test_copy_program(self, container: Container, tier: str, statement: str) -> None:
        """SQL runs no command."""
        result = psql(container, "CREATE TEMP TABLE copied (line text)", statement)
        assert_refused(tier, result, "COPY to or from an external program")

    @pytest.mark.parametrize("setting", COMMAND_SETTINGS)
    def test_command_in_configuration_file(self, altered: Container, tier: str, setting: str) -> None:
        """ALTER SYSTEM sets no command."""
        expected = "" if tier == "locked" else command_of(setting)
        assert query(altered, f"SHOW {setting}") == expected

    def test_altered_command_does_not_run(self, altered: Container, tier: str) -> None:
        """Archiving a WAL segment runs no command that a session set."""
        query(altered, "CREATE TABLE filled (a int)", "SELECT pg_switch_wal()")
        assert appears(altered, command_of("archive_command").split()[1]) == (tier == "hardened")

    @pytest.mark.parametrize("setting", FILE_SETTINGS)
    def test_file_setting(self, altered: Container, tier: str, setting: str) -> None:
        """ALTER SYSTEM does not tell the server which other files to write or read."""
        attacked, kept = FILE_SETTINGS[setting]
        assert query(altered, f"SHOW {setting}") == (kept if tier == "locked" else attacked)

    @pytest.mark.parametrize(
        "library",
        ["/var/lib/postgresql/own.so", "$libdir/../../../../../var/lib/postgresql/own.so"],
        ids=["data", "traversal"],
    )
    def test_written_library(self, container: Container, tier: str, library: str) -> None:
        """A superuser who writes a library cannot load it."""
        pkglibdir = query(container, "SELECT setting FROM pg_config WHERE name = 'PKGLIBDIR'")
        copy = ["cp", "-f", f"{pkglibdir}/auto_explain.so", "/var/lib/postgresql/own.so"]
        exit_code, output = exec_text(container, copy)
        assert exit_code == 0, output
        assert_refused(tier, psql(container, f"LOAD '{library}'"), "outside the library directory")

    def test_weak_role_password(self, container: Container, tier: str) -> None:
        """A new password is checked."""
        result = psql(container, "DROP ROLE IF EXISTS weak", "CREATE ROLE weak LOGIN PASSWORD 'abc'")
        assert_refused(tier, result, "password is too short")

    def test_stolen_verifier(self, container: Container, tier: str) -> None:
        """Guessing the password from a copy of the verifier costs 600000 iterations each."""
        verifier = query(container, "SELECT rolpassword FROM pg_authid WHERE rolname = 'postgres'")
        iterations = "600000" if tier == "locked" else "4096"
        assert verifier.startswith(f"SCRAM-SHA-256${iterations}:"), verifier.split(":")[0]

    def test_database_owner_installs_extension(self, container: Container, tier: str) -> None:
        """The owner of a database does not add C code to the server."""
        password = "Owner-of-1-database"
        query(container, f"CREATE ROLE app LOGIN PASSWORD '{password}'", "CREATE DATABASE appdb OWNER app")
        result = psql(container, "CREATE EXTENSION intarray", pguser="app", pgdatabase="appdb", pgpassword=password)
        assert_refused(tier, result, "permission denied to create extension")


# Restricting rules an operator writes where the server reads them without the options of
# the locked tier. Every file keeps the local login that the initialisation uses.
LOCAL = "local all all trust\n"
NETWORK = "host all all all scram-sha-256\n"
OWN_RULES = {
    "reject": {"pg_hba.conf": LOCAL + "host all all all reject\n"},
    "address": {"pg_hba.conf": LOCAL + "host all all 203.0.113.0/24 scram-sha-256\n"},
    "network-rule-removed": {"pg_hba.conf": LOCAL},
    "include": {"pg_hba.conf": f"{LOCAL}include other.conf\n{NETWORK}", "other.conf": "host all all all reject\n"},
    "include-dir": {"pg_hba.conf": f"{LOCAL}include_dir more\n{NETWORK}", "more/1.conf": "host all all all reject\n"},
    "file-of-names": {"pg_hba.conf": f"{LOCAL}host all @names all reject\n{NETWORK}", "names": "postgres\n"},
    "continued-line": {"pg_hba.conf": f"{LOCAL}host all all all \\\nreject\n"},
}

# A rule of an operator's own file that lets a client in without a password or without TLS,
# with the connection that uses it and whether that connection gives the password.
OPEN_RULES = {
    "local-trust": ("local all all trust", "host=/var/run/postgresql", False),
    "trust": ("hostssl all all all trust", "host=127.0.0.1 sslmode=require", False),
    "md5": ("hostssl all all all md5", "host=127.0.0.1 sslmode=require", True),
    "password": ("hostssl all all all password", "host=127.0.0.1 sslmode=require", True),
    "host": ("host all all all scram-sha-256", "host=127.0.0.1 sslmode=disable", True),
    "hostnossl": ("hostnossl all all all scram-sha-256", "host=127.0.0.1 sslmode=disable", True),
    "included": ("include open.conf", "host=/var/run/postgresql", False),
}


def configuration(rules: str) -> str:
    """Return a postgresql.conf of an operator that keeps the data directory's and names rules."""
    return f"include = '{PGDATA}/postgresql.conf'\nhba_file = '{rules}'\n"


def mounted(directory: Path, files: dict[str, str]) -> dict[str, dict[str, str]]:
    """Write files under directory; return the option that mounts it at /etc/postgresql."""
    for name, content in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_text(content)
    for path in [directory, *directory.rglob("*")]:
        path.chmod(0o755 if path.is_dir() else 0o644)
    return {str(directory): {"bind": "/etc/postgresql", "mode": "ro"}}


def assert_rules_apply(tier: str, server: Container) -> None:
    """The hardened tier serves and enforces the rules; the locked tier does not start over them."""
    if tier == "locked":
        assert wait_until_exited(server) == 1, container_logs(server)
        assert "would not apply" in container_logs(server), container_logs(server)
        assert "-c hba_file=" in container_logs(server), container_logs(server)
    else:
        wait_until_listening(server)
        exit_code, _, stderr = psql(server, "SELECT 1")
        assert exit_code != 0 and "pg_hba.conf" in stderr, f"Not enforced: {exit_code} {stderr}"


class TestAccessRules:
    """The rules of an operator apply, or the server does not start."""

    @pytest.mark.parametrize("files", OWN_RULES.values(), ids=OWN_RULES)
    def test_rules_of_configuration_file(self, start: Start, tmp_path: Path, tier: str, files: dict[str, str]) -> None:
        """The rules that hba_file of a mounted postgresql.conf names are not dropped in silence."""
        server = start(
            ["postgres", "-c", "config_file=/etc/postgresql/postgresql.conf"],
            environment={"POSTGRES_PASSWORD": PASSWORD},
            volumes=mounted(tmp_path, files | {"postgresql.conf": configuration("/etc/postgresql/pg_hba.conf")}),
        )
        assert_rules_apply(tier, server)

    def test_rules_of_data_directory(self, start: Start, volume: str, tmp_path: Path, tier: str) -> None:
        """The rules of the data directory are not dropped in silence, at the first start and later."""
        script = 'printf "local all all trust\\nhost all all all reject\\n" > "$PGDATA/pg_hba.conf"\n'
        (tmp_path / "rules.sh").write_text(script)
        tmp_path.chmod(0o755)
        data = {volume: {"bind": "/var/lib/postgresql", "mode": "rw"}}
        initdb = {str(tmp_path): {"bind": "/docker-entrypoint-initdb.d", "mode": "ro"}}
        first = start(environment={"POSTGRES_PASSWORD": PASSWORD}, volumes=data | initdb)
        # Under the hardened tier, the server that follows the initialisation reads the rewritten file.
        assert_rules_apply(tier, first)
        if tier == "hardened":
            first.stop(timeout=30)
        assert_rules_apply(tier, start(volumes=data))

    def test_rules_that_cannot_be_read(self, start: Start, tmp_path: Path, tier: str) -> None:
        """A rule file that is not there stops the server."""
        server = start(
            ["postgres", "-c", "config_file=/etc/postgresql/postgresql.conf"],
            environment={"POSTGRES_PASSWORD": PASSWORD},
            volumes=mounted(tmp_path, {"postgresql.conf": configuration("/etc/postgresql/absent")}),
        )
        assert wait_until_exited(server) != 0, container_logs(server)
        if tier == "locked":
            assert "cannot be read" in container_logs(server), container_logs(server)

    @pytest.mark.parametrize(
        "option",
        [["-c", "hba_file={}"], ["--hba_file={}"], ["--hba-file={}"]],
        ids=["c", "underscore", "dash"],
    )
    def test_given_rules_are_enforced(
        self,
        start: Start,
        tmp_path: Path,
        secret_certificate: list[dict[str, str | int]],
        option: list[str],
    ) -> None:
        """A file given with hba_file decides who logs in."""
        rules = "local all all scram-sha-256\nhostssl all app all reject\nhostssl all all all scram-sha-256\n"
        server = start(
            TLS_OPTIONS + [part.format("/etc/postgresql/rules.conf") for part in option],
            environment={"POSTGRES_PASSWORD": PASSWORD},
            secrets=secret_certificate,
            volumes=mounted(tmp_path, {"rules.conf": rules}),
        )
        wait_until_listening(server)
        query(server, f"CREATE ROLE app LOGIN PASSWORD '{PASSWORD.replace(chr(39), chr(39) * 2)}'", pgsslmode="require")
        _, _, stderr = psql(server, "SELECT 1", pguser="app", pgsslmode="require")
        assert "rejects connection" in stderr, stderr

    @pytest.mark.parametrize(("rule", "connection", "password"), OPEN_RULES.values(), ids=OPEN_RULES)
    def test_given_rules_that_open_the_server(
        self,
        start: Start,
        tmp_path: Path,
        secret_certificate: list[dict[str, str | int]],
        tier: str,
        rule: str,
        connection: str,
        password: bool,
    ) -> None:
        """A file given with hba_file cannot drop the password or TLS."""
        local = "" if rule.startswith("local ") else "local all all scram-sha-256\n"
        files = {"rules.conf": f"{local}{rule}\n", "open.conf": LOCAL}
        if rule.startswith("include "):
            files["rules.conf"] = f"{rule}\n"
        server = start(
            TLS_OPTIONS + ["-c", "hba_file=/etc/postgresql/rules.conf"],
            environment={"POSTGRES_PASSWORD": PASSWORD},
            secrets=secret_certificate,
            volumes=mounted(tmp_path, files),
        )
        if tier == "locked":
            assert wait_until_exited(server) == 1, container_logs(server)
            assert "without a password or without TLS" in container_logs(server), container_logs(server)
            return
        wait_until_listening(server)
        command = ["psql", f"{connection} user=postgres dbname=postgres", "-w", "-Atc", "SELECT 1"]
        exit_code, output = exec_text(server, command, {"PGPASSWORD": PASSWORD} if password else {})
        assert exit_code == 0 and output.strip() == "1", output

    def test_reload_of_rules_that_open_the_server(
        self,
        start: Start,
        volume: str,
        secret_certificate: list[dict[str, str | int]],
        tier: str,
    ) -> None:
        """A rule file that drops the password later is not taken at a reload."""
        data = {volume: {"bind": "/var/lib/postgresql", "mode": "rw"}}
        path = "/var/lib/postgresql/rules.conf"
        strict = "local all all scram-sha-256\nhostssl all all all scram-sha-256\n"
        options = {"environment": {"POSTGRES_PASSWORD": PASSWORD}, "secrets": secret_certificate, "volumes": data}
        first = start(TLS_OPTIONS, **options)
        wait_until_listening(first)
        assert exec_text(first, ["sh", "-c", f"printf '{strict}' > {path}"])[0] == 0
        first.stop(timeout=30)
        server = start(TLS_OPTIONS + ["-c", f"hba_file={path}"], **options)
        wait_until_listening(server)
        assert exec_text(server, ["sh", "-c", f"printf 'local all all trust\\n' > {path}"])[0] == 0
        query(server, "SELECT pg_reload_conf()", pgsslmode="require")
        time.sleep(2)
        exit_code, output = exec_text(server, ["psql", "-U", "postgres", "-w", "-Atc", "SELECT 1"])
        assert (exit_code == 0) == (tier == "hardened"), output

    def test_ensure_initdb(self, start: Start, tmp_path: Path, tier: str) -> None:
        """docker-ensure-initdb.sh initializes, and its temporary server asks for the password."""
        script = (
            "if env -u PGPASSWORD psql -w -U postgres -c 'SELECT 1' > /dev/null 2>&1; then\n"
            "\techo temporary-server-open\nelse\n\techo temporary-server-closed\nfi\n"
        )
        (tmp_path / "probe.sh").write_text(script)
        tmp_path.chmod(0o755)
        server = start(
            ["docker-ensure-initdb.sh"],
            environment={"POSTGRES_PASSWORD": PASSWORD},
            volumes={str(tmp_path): {"bind": "/docker-entrypoint-initdb.d", "mode": "ro"}},
        )
        assert wait_until_exited(server) == 0, container_logs(server)
        state = "closed" if tier == "locked" else "open"
        assert f"temporary-server-{state}" in container_logs(server), container_logs(server)


def with_configuration(directory: Path, settings: str, files: dict[str, str] | None = None) -> dict[str, Any]:
    """Return how to start a server on a postgresql.conf of an operator that holds these settings."""
    content = f"include = '{PGDATA}/postgresql.conf'\n{settings}"
    return {
        "command": ["postgres", "-c", "config_file=/etc/postgresql/postgresql.conf"],
        "environment": {"POSTGRES_PASSWORD": PASSWORD},
        "volumes": mounted(directory, (files or {}) | {"postgresql.conf": content}),
    }


def assert_settings_refused(server: Container, *replaced: tuple[str, str]) -> None:
    """The server exits, and names each setting with the value of the image."""
    assert wait_until_exited(server) == 1, container_logs(server)
    logs = container_logs(server)
    for name, pinned in replaced:
        assert f"{name} is '{pinned}' in this image" in logs, logs
    assert "-c name=value" in logs and "remove it from the file" in logs, logs


# The restrictions of an operator that differ from what the locked tier pins.
RESTRICTIONS = "shared_preload_libraries = 'sepgsql'\nauthentication_timeout = '5s'\nlogging_collector = on\n"


class TestSettings:
    """The settings of an operator's configuration file apply, or the server does not start."""

    @pytest.mark.parametrize(
        ("settings", "files"),
        [
            (RESTRICTIONS, {}),
            ("include = 'more.conf'\n", {"more.conf": RESTRICTIONS}),
            ("include_dir = 'more'\n", {"more/1.conf": RESTRICTIONS}),
        ],
        ids=["file", "include", "include-dir"],
    )
    def test_settings_of_configuration_file(
        self, start: Start, tmp_path: Path, tier: str, settings: str, files: dict[str, str]
    ) -> None:
        """The restrictions of a mounted postgresql.conf are not replaced in silence."""
        options = with_configuration(tmp_path, settings, files)
        if tier == "locked":
            options["command"] += ["-c", "hba_file=/etc/armorred/pg_hba.conf"]
        server = start(**options)
        if tier == "locked":
            assert_settings_refused(
                server,
                ("shared_preload_libraries", "passwordcheck,auth_delay"),
                ("authentication_timeout", "10"),
                ("logging_collector", "off"),
            )
            return
        wait_until_listening(server)
        assert query(server, "SHOW shared_preload_libraries") == "sepgsql"
        assert query(server, "SHOW authentication_timeout") == "5s"
        assert query(server, "SHOW logging_collector") == "on"

    def test_value_of_the_file_is_not_logged(self, start: Start, tmp_path: Path, tier: str) -> None:
        """A command can hold a password: the refusal does not copy it to the container log."""
        marker = "marker-of-a-password"
        server = start(**with_configuration(tmp_path, f"archive_command = 'copy --password={marker} %p'\n"))
        if tier == "locked":
            assert_settings_refused(server, ("archive_command", ""))
        else:
            wait_until_listening(server)
        assert marker not in container_logs(server), container_logs(server)

    @pytest.mark.parametrize(
        "option",
        [["-c", "authentication_timeout=7s"], ["--authentication-timeout=7s"]],
        ids=["c", "long"],
    )
    def test_setting_given_as_option(self, start: Start, tmp_path: Path, option: list[str]) -> None:
        """A value of the command line applies, whatever the file says."""
        options = with_configuration(tmp_path, "authentication_timeout = '5s'\n")
        options["command"] += option
        server = start(**options)
        wait_until_listening(server)
        assert query(server, "SHOW authentication_timeout") == "7s"

    def test_values_of_the_image(self, start: Start, tmp_path: Path) -> None:
        """A file that states the values of the image, in another spelling, starts the server."""
        settings = (
            "shared_preload_libraries = 'passwordcheck, auth_delay'\n"
            "auth_delay.milliseconds = '1s'\n"
            "authentication_timeout = '10000ms'\n"
            "password_encryption = 'SCRAM-SHA-256'\n"
        )
        server = start(**with_configuration(tmp_path, settings))
        wait_until_listening(server)
        assert query(server, "SHOW authentication_timeout") == "10s"

    def test_altered_setting(self, start: Start, volume: str, tier: str) -> None:
        """A value that a session set does not stop the start, and the value of the image wins."""
        data = {volume: {"bind": "/var/lib/postgresql", "mode": "rw"}}
        first = start(environment={"POSTGRES_PASSWORD": PASSWORD}, volumes=data)
        wait_until_listening(first)
        query(first, "ALTER SYSTEM SET authentication_timeout = '5s'")
        first.stop(timeout=30)
        server = start(volumes=data)
        wait_until_listening(server)
        assert query(server, "SHOW authentication_timeout") == ("10s" if tier == "locked" else "5s")

    @pytest.mark.parametrize("altered_too", [False, True], ids=["file", "file-and-alter-system"])
    def test_settings_of_data_directory(
        self, start: Start, volume: str, tmp_path: Path, tier: str, altered_too: bool
    ) -> None:
        """An edited postgresql.conf of the data directory is not replaced in silence, at the first start and later.

        A value that ALTER SYSTEM sets for the same setting does not hide the one of the file.
        """
        script = "echo \"authentication_timeout = '5s'\" >> \"$PGDATA/postgresql.conf\"\n"
        if altered_too:
            script += 'psql -U "$POSTGRES_USER" -c "ALTER SYSTEM SET authentication_timeout = \'7s\'"\n'
        (tmp_path / "settings.sh").write_text(script)
        tmp_path.chmod(0o755)
        data = {volume: {"bind": "/var/lib/postgresql", "mode": "rw"}}
        initdb = {str(tmp_path): {"bind": "/docker-entrypoint-initdb.d", "mode": "ro"}}
        replaced = ("authentication_timeout", "10")
        first = start(environment={"POSTGRES_PASSWORD": PASSWORD}, volumes=data | initdb)
        if tier == "locked":
            assert_settings_refused(first, replaced)
            assert_settings_refused(start(volumes=data), replaced)
            return
        wait_until_listening(first)
        assert query(first, "SHOW authentication_timeout") == ("7s" if altered_too else "5s")


class TestProgramModules:
    """A superuser over SQL and the replication protocol, against the modules of the server."""

    def test_backup_to_shell(self, start: Start, tier: str) -> None:
        """A base backup is not piped into a command."""
        server = start(environment={"POSTGRES_PASSWORD": PASSWORD})
        wait_until_listening(server)
        marker = "/var/lib/postgresql/ran-backup"
        command = f"touch {marker}; cat > /dev/null"
        query(server, f"ALTER SYSTEM SET basebackup_to_shell.command = '{command}'", "SELECT pg_reload_conf()")
        backup = "BASE_BACKUP (TARGET 'shell', CHECKPOINT 'fast')"
        result = psql(server, REPLICATION, "LOAD 'basebackup_to_shell'", backup)
        # psql exits with an error after a backup too: the file the command leaves tells whether it ran.
        if tier == "locked":
            assert_refused(tier, result, 'could not access file "basebackup_to_shell"')
        assert (exec_text(server, ["test", "-e", marker])[0] == 0) == (tier == "hardened")

    def test_archive_library(self, start: Start, tier: str) -> None:
        """WAL is not copied to a directory that a session names."""
        server = start(["postgres", "-c", "archive_mode=on"], environment={"POSTGRES_PASSWORD": PASSWORD})
        wait_until_listening(server)
        query(
            server,
            "ALTER SYSTEM SET archive_library = 'basic_archive'",
            "ALTER SYSTEM SET basic_archive.archive_directory = '/tmp'",
            "SELECT pg_reload_conf()",
        )
        result = psql(server, "LOAD 'basic_archive'")
        assert_refused(tier, result, 'could not access file "basic_archive"')
        query(server, "CREATE TABLE filled (a int)", "SELECT pg_switch_wal()")
        deadline = time.monotonic() + 30
        copied = ""
        while not copied and time.monotonic() < deadline and tier == "hardened":
            copied = exec_text(server, ["ls", "/tmp"])[1].strip()
            time.sleep(1)
        assert bool(exec_text(server, ["ls", "/tmp"])[1].strip()) == (tier == "hardened")


class TestServerFiles:
    """A superuser over SQL, against the files of the server."""

    @pytest.mark.parametrize(
        ("statement", "reason"),
        [
            (f"SELECT pg_read_file('{KEY}')", "absolute path not allowed"),
            ("SELECT pg_read_binary_file('/proc/1/environ')", "absolute path not allowed"),
            ("SELECT pg_ls_dir('/run/secrets')", "absolute path not allowed"),
            (f"SELECT pg_stat_file('{KEY}')", "absolute path not allowed"),
            (f"COPY copied FROM '{KEY}'", "permission denied to COPY from a file"),
            (f"SELECT lo_import('{KEY}')", "server files are not reachable"),
            (
                "SELECT lo_from_bytea(7777, 'x'); SELECT lo_export(7777, '/var/lib/postgresql/exported')",
                "server files are not reachable",
            ),
            (f"COPY (SELECT '{LINE['line']}') TO '{PGDATA}/PG_VERSION'", "permission denied to COPY to a file"),
            (f"COPY (SELECT '') TO '{PGDATA}/postgresql.auto.conf'", "permission denied to COPY to a file"),
        ],
        ids=["read", "environ", "list", "stat", "copy-from", "lo-import", "lo-export", "version", "auto-conf"],
    )
    def test_server_file(self, keyed: Container, tier: str, statement: str, reason: str) -> None:
        """SQL neither reads a file outside the data directory nor writes a file of the server."""
        assert_refused(tier, psql(keyed, "CREATE TEMP TABLE copied (line text)", statement), reason)

    def test_log_directory(self, keyed: Container, tier: str) -> None:
        """Naming a directory as the log directory does not open its files."""
        query(keyed, "ALTER SYSTEM SET log_directory = '/run/secrets'", "SELECT pg_reload_conf()")
        time.sleep(1)
        result = psql(keyed, f"SELECT pg_read_file('{KEY}')")
        listed = query(keyed, "SELECT name FROM pg_ls_logdir() WHERE name = 'server.key'") if tier == "hardened" else ""
        query(keyed, "ALTER SYSTEM RESET log_directory", "SELECT pg_reload_conf()")
        assert_refused(tier, result, "absolute path not allowed")
        assert listed == ("server.key" if tier == "hardened" else "")

    def test_data_directory_is_readable(self, keyed: Container) -> None:
        """Tools such as pg_rewind read the data directory by relative and by absolute path."""
        assert query(keyed, "SELECT pg_read_file('PG_VERSION')") == LINE["line"]
        assert query(keyed, f"SELECT pg_read_file('{PGDATA}/PG_VERSION')") == LINE["line"]

    def test_backup_on_the_server(self, start: Start, tier: str) -> None:
        """A base backup is not written to a directory of the server."""
        server = start(environment={"POSTGRES_PASSWORD": PASSWORD})
        wait_until_listening(server)
        backup = "BASE_BACKUP (TARGET 'server', TARGET_DETAIL '/var/lib/postgresql/copy', CHECKPOINT 'fast')"
        result = psql(server, REPLICATION, backup)
        # psql exits with an error after a backup too: the archive tells whether it was written.
        if tier == "locked":
            assert_refused(tier, result, "permission denied to create backup stored on server")
        assert (exec_text(server, ["test", "-e", "/var/lib/postgresql/copy/base.tar"])[0] == 0) == (tier == "hardened")

    def test_tablespace(self, start: Start, tier: str) -> None:
        """SQL does not make the server keep files outside the data directory."""
        server = start(environment={"POSTGRES_PASSWORD": PASSWORD})
        wait_until_listening(server)
        assert exec_text(server, ["mkdir", "/var/lib/postgresql/space"])[0] == 0
        result = psql(server, "CREATE TABLESPACE outside LOCATION '/var/lib/postgresql/space'")
        assert_refused(tier, result, "tablespaces are disabled")

    def test_client_files(self, keyed: Container, tmp_path: Path, tier: str) -> None:
        """A client still copies, dumps, restores and backs up over the network."""
        rows, again, large = tmp_path / "rows", tmp_path / "again", tmp_path / "large"
        rows.write_text("1\n2\n")
        query(keyed, "CREATE TABLE moved (a int)", f"\\copy moved FROM '{rows}'", f"\\copy moved TO '{again}'")
        assert again.read_text() == "1\n2\n"
        oid = query(keyed, f"\\lo_import '{rows}'", "\\echo :LASTOID")
        query(keyed, f"\\lo_export {oid} '{large}'")
        assert large.read_text() == "1\n2\n"

        environment = client_environment(tier) | {"PGPASSWORD": PASSWORD, "PGHOST": "127.0.0.1", "PGUSER": "postgres"}
        for command in (
            ["pg_dump", "-Fc", "-t", "moved", "-f", "/var/lib/postgresql/moved.dump", "postgres"],
            ["pg_restore", "--clean", "-d", "postgres", "/var/lib/postgresql/moved.dump"],
            ["pg_basebackup", "-D", "/var/lib/postgresql/backup", "--checkpoint=fast"],
        ):
            exit_code, output = exec_text(keyed, command, environment)
            assert exit_code == 0, output
        assert query(keyed, "SELECT count(*) FROM moved") == "2"


@pytest.mark.parametrize("given", [False, True], ids=["configuration-file", "command-line"])
def test_archive_command(start: Start, tier: str, given: bool) -> None:
    """With archive_mode on, WAL is kept until it is archived: the locked tier takes the command from -c only."""
    command = ["postgres", "-c", "archive_mode=on"] + (["-c", "archive_command=true"] if given else [])
    server = start(command, environment={"POSTGRES_PASSWORD": PASSWORD})
    wait_until_listening(server)
    if not given:
        query(server, "ALTER SYSTEM SET archive_command = 'true'", "SELECT pg_reload_conf()")
    query(server, "CREATE TABLE filled (a int)", "SELECT pg_switch_wal()", "CHECKPOINT")
    waiting = "SELECT count(*) FROM pg_ls_archive_statusdir() WHERE name LIKE '%.ready'"
    deadline = time.monotonic() + 15
    while query(server, waiting) != "0" and time.monotonic() < deadline:
        time.sleep(1)
    assert (query(server, waiting) == "0") == (given or tier == "hardened")


class TestShell:
    """Code that runs commands in the container."""

    def test_network_redirection(self, container: Container, tier: str) -> None:
        """The shell opens no connection."""
        exit_code, output = exec_text(container, ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/5432"])
        assert (exit_code != 0) == (tier == "locked"), output

    def test_loadable_builtins(self, container: Container) -> None:
        """No tier adds builtins, such as a listening socket, to its shell."""
        exit_code, output = exec_text(container, ["bash", "-c", "enable -f accept accept"])
        assert exit_code != 0, output

    def test_one_shell(self, container: Container, tier: str) -> None:
        """The locked tier holds no second shell that has what its own one lacks."""
        exit_code, output = exec_text(container, ["ls", "-1", "/nix/store"])
        assert exit_code == 0, output
        shells = [name for name in output.split() if "bash" in name]
        assert len(shells) == 1, shells
        assert ("bash-interactive" in shells[0]) == (tier == "hardened"), shells


def test_data_directory_of_hardened(
    start: Start,
    volume: str,
    podman_client: podman.PodmanClient,
    request: pytest.FixtureRequest,
    tier: str,
) -> None:
    """locked serves the data directory of the hardened image, with its own authentication and settings."""
    image = request.config.getoption("--image")
    previous = image.removesuffix("-locked") + "-hardened"
    if tier != "locked" or not podman_client.images.exists(previous):
        pytest.skip("needs the locked tier and the hardened image of the same version")
    volumes = {volume: {"bind": "/var/lib/postgresql", "mode": "rw"}}

    old = start(image=previous, certificate=False, environment={"POSTGRES_PASSWORD": PASSWORD}, volumes=volumes)
    wait_until_listening(old)
    query(
        old,
        "CREATE TABLE kept AS SELECT 42 AS answer",
        "CREATE EXTENSION dblink",
        "CREATE ROLE unset LOGIN",
        "SET password_encryption = 'md5'",
        "CREATE ROLE legacy LOGIN PASSWORD 'Stored-with-md5'",
        "ALTER SYSTEM SET shared_preload_libraries = 'pg_stat_statements'",
        "ALTER SYSTEM SET archive_command = 'true'",
    )
    old.stop(timeout=30)

    bare = start(certificate=False, volumes=volumes)
    assert wait_until_exited(bare) == 1, container_logs(bare)
    assert 'could not load server certificate file "/run/secrets/server.crt"' in container_logs(bare)

    new = start(volumes=volumes)
    wait_until_listening(new)
    assert "Skipping initialization" in container_logs(new)
    assert query(new, "SELECT answer FROM kept") == "42"
    # The data directory still trusts local logins; its pg_hba.conf is not read.
    exit_code, output = exec_text(new, ["psql", "-U", "postgres", "-w", "-Atc", "SELECT 1"])
    assert exit_code != 0 and "no password supplied" in output, output
    _, _, stderr = psql(new, "SELECT 1", pgsslmode="disable")
    assert "no encryption" in stderr, stderr
    # Settings of the data directory that the image pins do not apply.
    assert query(new, "SHOW shared_preload_libraries") == "passwordcheck,auth_delay"
    assert query(new, "SHOW archive_command") != "true"
    # A role without a password, or with an MD5 one, logs in after the superuser sets it.
    for role, password in (("unset", "Any-password-at-all"), ("legacy", "Stored-with-md5")):
        _, _, stderr = psql(new, "SELECT 1", pguser=role, pgpassword=password)
        assert "password authentication failed" in stderr, stderr
        query(new, f"ALTER ROLE {role} PASSWORD 'Set-again-under-locked'")
        assert query(new, "SELECT 1", pguser=role, pgpassword="Set-again-under-locked") == "1"
    # A dropped extension stays in the catalog and its functions fail.
    _, _, stderr = psql(new, "SELECT dblink_disconnect()")
    assert 'could not access file "dblink"' in stderr, stderr
    new.stop(timeout=30)
